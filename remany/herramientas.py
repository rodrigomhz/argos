import importlib.util
import json
import subprocess
import sys
import threading

from remany import DATOS

CARPETA = DATOS / "herramientas"
# La ventana es un .exe de GUI (sin consola): los hijos de consola (capa, DIE, taskkill) no deben abrir una ventana negra
SIN_VENTANA = subprocess.CREATE_NO_WINDOW
# Carpeta de cada herramienta descargada → su ejecutable: la baja «remany actualiza». capa no está: viene con remAny por pip y solo se bajan sus reglas y firmas (datos_capa)
EJECUTABLES = {"die": "diec.exe", "innoextract": "innoextract.exe", "innounp": "innounp.exe"}
# Segundos que se le deja a cada una antes de darla por colgada.
# DIE (medido con notepad.exe): 0,8 s en caliente, 26 s la primera vez tras descargarla.
# capa (medido con notepad.exe): 124 s la primera vez, porque construye su caché de reglas, y 89 s en caliente. El 2026-11-04: 56 s con notepad.exe y 324 s con mstsc.exe
# (1,1 MB, 67 capacidades), que con el tope de antes (180 s) salía «tiempo agotado» y sin ninguna. Con dinámico, la ventana corre capa a la vez que lo demás
# (analisis.informes con capa_aparte), así que el tope ya no frena el informe ni la máquina aislada; la terminal sí lo espera.
# ponytail: 600 s son 1,85x lo de mstsc.exe; un ejecutable mucho mayor puede pasarse y saldría «tiempo agotado»
# defender (el escaneo de MpCmdRun) y amenaza (la consulta del nombre de la amenaza, que reintenta hasta 10 s dentro de PowerShell) no tenían tope: con el servicio de Defender colgado, remAny esperaba para siempre
# ponytail: 600 s y 120 s son márgenes a ojo, sin medir el peor caso (notepad.exe: ~1 s); un fichero enorme podría pasarse (saldría «tiempo agotado»)
ESPERA = {"capa": 600, "die": 90, "defender": 600, "amenaza": 120}
# Lo que DIE dice del fichero y remAny enseña: tipo en su JSON → etiqueta
TIPOS_DIE = {"compiler": "compilador", "language": "lenguaje", "packer": "empaquetador"}


def ruta(herramienta):
    """El ejecutable de una herramienta descargada, o None si falta. Según el zip queda en una subcarpeta, así que se busca dentro."""
    return next((CARPETA / herramienta).rglob(EJECUTABLES[herramienta]), None)


# Lo que corre dentro del Espacio aislado (hito 6): cada parte en su carpeta, con su version.txt. Va entera y en solo lectura a la máquina aislada (dinamico.py)
INVITADO = CARPETA / "invitado"
PARTES_INVITADO = ("python", "noriben", "procmon")  # Python embebible (con pyzipper), Noriben y Process Monitor
# FakeNet-NG (invitado\fakenet, opcional: solo lo usa la VM) se guarda en un zip cifrado con esta clave, que no es un secreto: el Defender del anfitrión lo
# toma por un troyano y remAny no toca su configuración (como las reglas YARA). Se abre dentro de la VM; remany/invitado/analiza.py lleva la misma
CLAVE_FAKENET = b"remany"


def datos_invitado():
    """La carpeta con las herramientas del análisis dinámico, o None si falta alguna parte: las baja «remany actualiza»."""
    return INVITADO if all((INVITADO / parte / "version.txt").is_file() for parte in PARTES_INVITADO) else None


def datos_capa():
    """(carpeta de reglas, carpeta de firmas) que baja «remany actualiza»; None si faltan. Sin firmas FLIRT capa sale con código 1."""
    carpeta = CARPETA / "capa"
    reglas, firmas = carpeta / "reglas", carpeta / "sigs"
    # La instalación cambia la carpeta entera de golpe (ver actualiza.instalar_capa): o están las dos o ninguna
    return (reglas, firmas) if reglas.is_dir() and firmas.is_dir() else None


# Los procesos que _lanzar tiene en marcha. Cerrar la ventana a medias de un análisis los corta con cortar(), y el botón «Cancelar» con cancelar(): sin eso capa seguiría hasta su tiempo máximo (600 s)
_en_marcha = set()
_cortado = False  # tras cortar() no se lanza nada más: el hilo del análisis seguiría con la herramienta siguiente (capa después de DIE) con la ventana ya cerrada
_cancelado = False  # lo mismo tras cancelar() (el usuario pulsó «Cancelar»), pero hasta reanudar(): la ventana sigue abierta y el siguiente análisis tiene que poder lanzar herramientas
_cerrojo = threading.Lock()  # protege _en_marcha, _cortado y _cancelado, y hace que «mirar _cortado y arrancar» no se cruce con cortar() ni con cancelar()


def _matar(proceso):
    # /T mata también a los procesos hijos: el python.exe de un venv de Windows es un lanzador que arranca al intérprete real como hijo
    # (medido), y matar solo al lanzador dejaría a capa corriendo
    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proceso.pid)], capture_output=True, creationflags=SIN_VENTANA)


def cortar():
    """Mata los procesos en marcha y no deja lanzar más (OSError). Es irreversible a propósito: se llama al cerrar la ventana y el proceso de remAny termina justo después."""
    global _cortado
    with _cerrojo:  # matar con el cerrojo cogido: _lanzar saca el proceso de _en_marcha con él, así que no se mata un PID que ya terminó (y podría ser de otro)
        _cortado = True
        for proceso in _en_marcha:
            _matar(proceso)


def cancelar():
    """Mata los procesos en marcha y no deja lanzar más (OSError) hasta reanudar(). Es la del botón «Cancelar»: reversible, a diferencia de cortar(), porque remAny sigue vivo."""
    global _cancelado
    with _cerrojo:  # con el cerrojo, por lo mismo que cortar()
        _cancelado = True
        for proceso in _en_marcha:
            _matar(proceso)


def reanudar():
    """Deshace cancelar(): se llama cuando el análisis cancelado ya terminó, para que el siguiente (u otra tarea, como recomponer) pueda lanzar herramientas."""
    global _cancelado
    with _cerrojo:
        _cancelado = False


def cortado():
    """True si cortar() ya se llamó: lo que siga (una recomposición, otro análisis) debe parar en el siguiente paso."""
    with _cerrojo:
        return _cortado


def _lanzar(orden, espera, env=None):
    """(código de salida, salida, errores) de la orden (lista: programa y argumentos), como proceso aparte y sin shell. TimeoutExpired si tarda más de espera.

    Por aquí pasa todo lo externo del análisis estático (capa, DIE, el escaneo de Defender y la consulta del nombre de su amenaza), para que cortar() y cancelar() lo alcancen.
    env: el entorno del proceso (None: el de remAny).
    """
    with _cerrojo:
        if _cortado:
            raise OSError("remAny se está cerrando")
        if _cancelado:
            raise OSError("análisis cancelado")
        proceso = subprocess.Popen(
            orden,  # lista y sin shell: la ruta del fichero va como argumento suelto y un nombre raro no puede colar órdenes
            # stdin vacío: una herramienta que pregunte algo (7-Zip pide la contraseña con «-p» a secas) falla en vez de esperar una respuesta que no llega
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", creationflags=SIN_VENTANA, env=env,
        )
        _en_marcha.add(proceso)
    with proceso:
        try:
            salida, errores = proceso.communicate(timeout=espera)
        except subprocess.TimeoutExpired:
            _matar(proceso)
            proceso.communicate()
            raise
        finally:
            with _cerrojo:
                _en_marcha.discard(proceso)
        return proceso.returncode, salida, errores


def _correr(herramienta, orden, resumir):
    """{"estado": "ok", ...lo que saque resumir del JSON} o, si no se pudo, {"estado": motivo, "detalle": ...}. orden None: falta la herramienta."""
    if orden is None:
        return {"estado": "no disponible", "detalle": ""}
    espera = ESPERA[herramienta]
    try:
        codigo, salida, errores = _lanzar(orden, espera)
    except subprocess.TimeoutExpired:
        return {"estado": "tiempo agotado", "detalle": f"más de {espera} s"}
    except OSError as error:  # ni arranca: p. ej. Windows lo bloquea
        return {"estado": "error", "detalle": f"no se pudo lanzar: {error}"}
    if codigo != 0:
        # DIE cuenta sus errores por la salida normal y capa por la de errores
        ultima_linea = " ".join((errores or salida).strip().splitlines()[-1:])
        return {"estado": "error", "detalle": f"código {codigo}: {ultima_linea}"}
    try:
        return {"estado": "ok", **resumir(json.loads(salida))}
    except (ValueError, KeyError, TypeError):  # no era JSON, o no tenía la forma esperada
        return {"estado": "error", "detalle": "salida inesperada"}


def _resumen_capa(salida):
    """Las capacidades que capa encontró, [(nombre, técnica ATT&CK o "")]: primero las que tienen técnica, y por nombre."""
    capacidades = []
    for regla in salida["rules"].values():
        meta = regla["meta"]
        # Los mismos descartes que hace capa (capa/render/utils.py, capability_rules): reglas de apoyo, internas o de clasificación MAEC
        if meta.get("lib") or meta.get("is_subscope_rule") or (meta.get("namespace") or "").startswith("internal/") or any(meta.get("maec", {}).values()):
            continue
        ataque = meta.get("attack") or []
        tecnica = f"{ataque[0]['id']} {ataque[0]['subtechnique'] or ataque[0]['technique']}" if ataque else ""
        capacidades.append((meta["name"], tecnica))
    # ponytail: «relevantes» = las que tienen técnica ATT&CK, y solo se muestra la primera de cada una. Mejorar: ordenar por táctica
    return {"capacidades": sorted(capacidades, key=lambda c: (c[1] == "", c[0]))}


def _resumen_die(salida):
    """Lo que DIE dice del fichero: {"detectado": {"compilador": [...], "lenguaje": [...], "empaquetador": [...]}}, listas vacías si no detecta nada."""
    resumen = {etiqueta: [] for etiqueta in TIPOS_DIE.values()}
    for deteccion in salida["detects"]:
        for valor in deteccion["values"]:
            if valor["type"] in TIPOS_DIE:
                texto = f"{valor['name']} {valor['version']}".strip() + (f" [{valor['info']}]" if valor["info"] else "")
                resumen[TIPOS_DIE[valor["type"]]].append(texto)
    return {"detectado": resumen}


def capa(fichero):
    """Qué sabe hacer un ejecutable y con qué técnica ATT&CK, según capa (Mandiant). El fichero tiene que estar en el disco."""
    datos = datos_capa()
    if datos is None or importlib.util.find_spec("capa") is None:  # sin reglas y firmas, o sin la librería (falta instalar remAny con pip)
        return _correr("capa", None, _resumen_capa)
    # Como proceso aparte (y no llamando a la librería) para poder cortarlo pasado su tiempo máximo: dentro del mismo proceso no se puede
    # ponytail: sys.executable es el python del venv. En el hito 8 (remAny empaquetado con PyInstaller) será remany.exe y «-m capa.main» no existirá: habrá que lanzarse a sí mismo con una orden interna
    # -I (aislado): sin él, «-m» busca primero en la carpeta desde la que se lanza remAny, y una carpeta capa\ plantada junto a una muestra
    # se ejecutaría en vez de la librería (comprobado). También ignora las variables PYTHON* y los paquetes del usuario
    return _correr("capa", [sys.executable, "-I", "-m", "capa.main", "-j", "-r", str(datos[0]), "-s", str(datos[1]), str(fichero)], _resumen_capa)


def die(fichero):
    """Compilador, lenguaje y empaquetador de un fichero, según Detect It Easy. El fichero tiene que estar en el disco."""
    exe = ruta("die")
    return _correr("die", None if exe is None else [str(exe), "-j", str(fichero)], _resumen_die)
