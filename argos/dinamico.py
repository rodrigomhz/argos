"""Análisis dinámico (hito 6): ejecuta la muestra en un Windows Sandbox («Espacio aislado de Windows») con Noriben y Process Monitor.

El anfitrión NUNCA descomprime la muestra: al Espacio aislado entra tal cual (el zip cifrado, o sin contraseña el fichero suelto), en una carpeta de solo lectura,
y se abre DENTRO (argos/invitado/analiza.py). Lo que vuelve por la carpeta de resultados lo ha podido escribir la propia muestra: es dato NO fiable, solo se lee como texto.

Por qué la CLI wsb.exe y no un fichero .wsb con WindowsSandbox.exe:
- `wsb start -c <xml>` devuelve el Id de la instancia, y con él `wsb list` dice si sigue viva y `wsb stop --id` para esa y no otra. Con
  un .wsb habría que descubrir cuál es la nuestra comparando la lista de antes y la de después, y dejar la configuración en un fichero.
- `wsb start` solo crea la máquina; el inicio de sesión (y con él el LogonCommand) ocurre con `wsb connect` (medido: sin él, wsb exec
  con ExistingLogin falla con «una sesión de inicio especificada no existe» y el LogonCommand no corre).
- Se paga con depender de Windows 11 24H2 o posterior (la CLI viene con ese Windows).
"""
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from argos import herramientas

CARPETA = Path.home() / "argos-datos" / "dinamico"  # un subdirectorio por análisis: es la carpeta de resultados de ese análisis
SCRIPT_INVITADO = Path(__file__).with_name("invitado") / "analiza.py"
TIEMPO = 60  # segundos que Noriben deja a Process Monitor grabando si no se pide otra cosa
TIEMPO_MINIMO, TIEMPO_MAXIMO = 10, 900  # Noriben con 0 espera a un Ctrl-C que nadie dará; y 15 minutos ya es mucho para una prueba de concepto
MARGEN = 300  # s por encima del tiempo pedido: arrancar el Espacio aislado (~30 s), descomprimir, parar Procmon y convertir el PML a CSV
GRACIA = 90  # s que se le dan al Espacio aislado para apagarse solo tras escribir fin.json (medido: ~35 s); pasado eso, Argos lo para
PAUSA = 2  # s entre comprobaciones de fin.json y de si la instancia sigue viva
MEMORIA = 4096  # MB del Espacio aislado
TOPE_LECTURA = 64 * 1024 * 1024  # un registro de Noriben mayor que esto no se lee: el que escribe ahí puede ser la muestra
TOPE_MOTIVO = 300  # caracteres del motivo que escribió el invitado
TOPE_CADENA = 500  # caracteres que se conservan de cada texto del informe de Noriben (lo ha podido escribir la muestra)
TOPE_ENTRADAS = 200  # entradas que se conservan de cada lista del informe de Noriben
# Lo que se enseña de cada tipo de evento: (nombre en el informe de Argos, clave en el JSON de Noriben, {campo de Argos: campo de Noriben})
SECCIONES = (
    ("procesos", "processes", {"pid": "child_pid", "padre": "process", "orden": "cmdline"}),
    ("ficheros", "files", {"operacion": "operation", "proceso": "process", "ruta": "path"}),
    ("registro", "registry", {"operacion": "operation", "proceso": "process", "ruta": "path", "dato": "data"}),
    ("red", "network", {"protocolo": "protocol", "direccion": "direction", "proceso": "process", "servidor": "server"}),
)

# Rutas DENTRO del Espacio aislado. La carpeta de trabajo (donde se descomprime) es local de la máquina y no se comparte con nadie
INVITADO_HERRAMIENTAS = r"C:\argos\herramientas"
INVITADO_ENTRADA = r"C:\argos\entrada"
INVITADO_RESULTADOS = r"C:\argos\resultados"
INVITADO_TRABAJO = r"C:\argos-trabajo"
# Python embebido (sin instalar nada) → el script que se copió a la carpeta de entrada. -I: sin variables PYTHON* ni carpeta actual en el path
COMANDO_INVITADO = rf"{INVITADO_HERRAMIENTAS}\python\python.exe -I {INVITADO_ENTRADA}\analiza.py {INVITADO_ENTRADA} {INVITADO_RESULTADOS}"
# Los ficheros de Argos en la carpeta de entrada: una muestra suelta con uno de estos nombres (sin mirar mayúsculas: NTFS no las distingue) los pisaría
NOMBRES_DE_ARGOS = ("analiza.py", "config.json")

# El Id del Espacio aislado que Argos tiene en marcha, y si ya no se deja arrancar otro: cortar() los usa al cerrar la ventana a medias de un análisis
_instancia = None
_cortado = False
_cerrojo = threading.Lock()  # protege _instancia y _cortado; analizar() lo tiene cogido durante «wsb start» (~5 s medido), así que cortar() nunca se cruza con una instancia a medio crear
CERRANDO = "Argos se está cerrando: no se arranca otro Espacio aislado"

SIN_SANDBOX = (
    "no está disponible el Espacio aislado de Windows (Windows Sandbox), que necesita la orden wsb.exe de Windows 11 24H2 o posterior, en edición "
    "Pro, Enterprise o Education (la Home no lo trae) y con la virtualización activada en la BIOS. Para activarlo, en una PowerShell como "
    "administrador: Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All (o en «Activar o desactivar las "
    "características de Windows», marcar «Espacio aislado de Windows») y reiniciar"
)


class ErrorDinamico(Exception):
    """No se pudo ni empezar (sin Espacio aislado, faltan herramientas...). El texto es el que se le enseña al usuario."""


def ruta_wsb():
    return shutil.which("wsb")


def _wsb(*args, espera=60):
    """(código, salida, errores) de «wsb <args>»; wsb escribe en UTF-8."""
    # ponytail: la salida de wsb no se contrasta con una versión concreta; es la 0.8.107.0 de Windows 11 26200. Si cambia su JSON, fallará _ids()
    # La salida va a ficheros y no a tuberías: «wsb connect» abre la ventana del Espacio aislado, que hereda las tuberías y las mantiene abiertas, y con
    # capture_output run() no volvería hasta que esa ventana se cierre (medido: ~1 min tras apagarse la máquina; el tiempo máximo ni se enteraba)
    with tempfile.TemporaryFile() as salida, tempfile.TemporaryFile() as errores:
        try:
            codigo = subprocess.run(
                [ruta_wsb(), *args], stdin=subprocess.DEVNULL, stdout=salida, stderr=errores, timeout=espera, creationflags=herramientas.SIN_VENTANA
            ).returncode
        except subprocess.TimeoutExpired:
            raise ErrorDinamico(f"«wsb {args[0]}» no respondió en {espera} s") from None
        except OSError as error:  # ni arranca
            raise ErrorDinamico(f"no se pudo lanzar wsb: {error}") from error
        salida.seek(0)
        errores.seek(0)
        return codigo, salida.read().decode("utf-8", errors="replace"), errores.read().decode("utf-8", errors="replace")


def _cerrar_ventana(id_):
    """Cierra la ventana (WindowsSandboxRemoteSession.exe) que abrió «wsb connect» para ESTA instancia."""
    # Al apagarse la máquina, la ventana deja un cuadro de error («El entorno remoto se está cerrando») que espera un clic (medido: 3 min sin tocarlo),
    # y Argos no puede dejarla abierta ni esperar a nadie. Se distingue por su línea de órdenes (--id <id>): otra ventana de otro Espacio aislado no se toca
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", id_):  # el Id va a un -like de PowerShell: solo un GUID
        return
    orden = (
        "Get-CimInstance Win32_Process -Filter \"Name='WindowsSandboxRemoteSession.exe'\" | "
        "Where-Object { $_.CommandLine -like \"*--id $env:ARGOS_ID*\" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
    )
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", orden], env={**os.environ, "ARGOS_ID": id_}, creationflags=herramientas.SIN_VENTANA, timeout=30)
    except (subprocess.TimeoutExpired, OSError):
        pass  # ponytail: es solo limpiar una ventana; si PowerShell no puede, la ventana queda hasta que alguien pulse «Cerrar»


def _ids():
    """Los Id de los Espacios aislados en marcha (Windows solo permite uno a la vez)."""
    codigo, salida, errores = _wsb("list", "--raw")
    if codigo != 0:
        raise ErrorDinamico(f"wsb list falló: {(errores or salida).strip()}")
    return [e["Id"] for e in json.loads(salida)["WindowsSandboxEnvironments"]]


def nueva_carpeta_resultados():
    """Una carpeta NUEVA y vacía para este análisis: CARPETA\\<marca de tiempo>. Si ya existe (dos análisis en el mismo segundo) se le añade un número."""
    marca = datetime.now().strftime("%Y%m%d-%H%M%S")
    CARPETA.mkdir(parents=True, exist_ok=True)
    for n in range(1000):
        ruta = CARPETA / (marca if n == 0 else f"{marca}-{n}")
        try:
            ruta.mkdir()  # sin exist_ok: si ya estaba, no se reutiliza (podría traer ficheros de otro análisis)
            return ruta
        except FileExistsError:
            continue
    raise ErrorDinamico(f"no se pudo crear una carpeta de resultados nueva en {CARPETA}")


def configuracion(herramientas_anfitrion, entrada, resultados):
    """El XML (formato .wsb) del Espacio aislado con lo mínimo: sin red, sin portapapeles, impresoras, audio, vídeo ni GPU, y cliente protegido.

    Carpetas compartidas: herramientas y entrada en SOLO LECTURA; resultados, escribible. ElementTree escapa los caracteres que XML no admite
    en un texto (&, <, >): una ruta rara no puede cerrar una etiqueta ni añadir otra carpeta.
    """
    raiz = ET.Element("Configuration")
    for nombre, valor in (
        ("VGpu", "Disable"), ("Networking", "Disable"), ("AudioInput", "Disable"), ("VideoInput", "Disable"),
        ("ProtectedClient", "Enable"), ("PrinterRedirection", "Disable"), ("ClipboardRedirection", "Disable"), ("MemoryInMB", str(MEMORIA)),
    ):
        ET.SubElement(raiz, nombre).text = valor
    carpetas = ET.SubElement(raiz, "MappedFolders")
    for anfitrion, invitado, solo_lectura in (
        (herramientas_anfitrion, INVITADO_HERRAMIENTAS, True), (entrada, INVITADO_ENTRADA, True), (resultados, INVITADO_RESULTADOS, False),
    ):
        carpeta = ET.SubElement(carpetas, "MappedFolder")
        ET.SubElement(carpeta, "HostFolder").text = str(anfitrion)
        ET.SubElement(carpeta, "SandboxFolder").text = invitado
        ET.SubElement(carpeta, "ReadOnly").text = "true" if solo_lectura else "false"
    ET.SubElement(ET.SubElement(raiz, "LogonCommand"), "Command").text = COMANDO_INVITADO
    return ET.tostring(raiz, encoding="unicode")


def preparar_entrada(entrada, fichero, clave, tiempo):
    """Deja en la carpeta de entrada: la muestra tal cual (copiada, no abierta: el zip CIFRADO, o con clave None el fichero suelto con su nombre), el script del invitado y config.json."""
    muestra = "muestra.zip" if clave is not None else Path(fichero).name  # el nombre de un fichero suelto ya es válido en Windows, y su extensión decide cómo se abre
    shutil.copyfile(fichero, entrada / muestra)  # primero la muestra: los ficheros de Argos se escriben después, así que nada de lo que lleve el nombre de uno los sustituye
    shutil.copyfile(SCRIPT_INVITADO, entrada / "analiza.py")
    config = {
        "muestra": muestra, "clave": clave, "tiempo": tiempo, "herramientas": INVITADO_HERRAMIENTAS, "trabajo": INVITADO_TRABAJO,
        "desechable": True,  # el script solo acepta la licencia de Procmon y apaga la máquina si se le dice que es desechable
    }
    (entrada / "config.json").write_text(json.dumps(config), encoding="utf-8")


def _leer(ruta):
    """El texto de un fichero que escribió el invitado (no fiable): solo un fichero normal (ni enlace simbólico ni carpeta) y con tope de tamaño."""
    info = ruta.lstat()  # lstat: no sigue un enlace simbólico que apunte a un fichero del anfitrión
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"{ruta.name} no es un fichero normal")
    if info.st_size > TOPE_LECTURA:
        raise OSError(f"{ruta.name} es demasiado grande ({info.st_size} bytes)")
    return ruta.read_text(encoding="utf-8-sig", errors="replace")


def _leer_fin(resultados):
    """(estado, motivo) de fin.json, o None si aún no está (o está a medias). Solo se aceptan los estados ok y error; el motivo es texto recortado."""
    try:
        fin = json.loads(_leer(resultados / "fin.json"))
        estado, motivo = fin["estado"], fin["motivo"]
        if estado in ("ok", "error") and isinstance(motivo, str):
            return estado, motivo[:TOPE_MOTIVO]
        return "error", "fin.json con un contenido que no se esperaba"
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):  # a medias, ilegible o con otra forma: la siguiente vuelta lo vuelve a intentar y, si no, tiempo agotado
        return None


def _esperar(id_, resultados, maximo):
    """(estado, motivo) del análisis: lo de fin.json, o «sin respuesta» si el Espacio aislado desapareció sin él, o «tiempo agotado»."""
    # ponytail: la carpeta de resultados es escribible desde dentro mientras corre la muestra, así que una muestra que sepa de Argos puede escribir un fin.json
    # falso antes de tiempo (Argos esperaría la gracia y pararía con los registros a medias) o llenar el disco del anfitrión. Mejorar: compartir resultados
    # solo al final con `wsb share`, o una cuota
    limite = time.monotonic() + maximo
    while time.monotonic() < limite:
        fin = _leer_fin(resultados)
        if fin:
            return fin
        if id_ not in _ids():
            # Pudo escribir fin.json y apagarse justo entre las dos comprobaciones
            return _leer_fin(resultados) or ("sin respuesta", "el Espacio aislado se cerró sin dejar fin.json")
        time.sleep(PAUSA)
    return "tiempo agotado", f"el invitado no terminó en {maximo} s"


def _parar(id_, gracia):
    """Deja `gracia` segundos a que el Espacio aislado se apague solo y, si sigue vivo, lo para. ErrorDinamico si no hay manera: nunca se deja abandonado en silencio."""
    limite = time.monotonic() + gracia
    while id_ in _ids() and time.monotonic() < limite:
        time.sleep(PAUSA)
    if id_ in _ids():
        _wsb("stop", "--id", id_)
        for _ in range(15):
            if id_ not in _ids():
                break
            time.sleep(PAUSA)
        else:
            raise ErrorDinamico(f"no se pudo parar el Espacio aislado {id_}: páralo a mano con «wsb stop --id {id_}»")
    _cerrar_ventana(id_)  # ya no hay máquina: la ventana solo queda con su cuadro de error


def cortar():
    """Para el Espacio aislado que Argos tenga en marcha y no deja arrancar otro (ErrorDinamico). Es irreversible a propósito, como herramientas.cortar:
    se llama al cerrar la ventana y el proceso de Argos termina justo después. Vuelve cuando la instancia ya no existe (o ErrorDinamico si no hubo manera)."""
    # ponytail: si la ventana se cierra justo durante «wsb connect», la ventana del Espacio aislado puede quedarse con su cuadro de error (la máquina sí se para)
    global _cortado
    with _cerrojo:  # si analizar() está en mitad de «wsb start», esto espera a que termine: la instancia que cree ya tendrá su Id apuntado y se para aquí
        _cortado = True
        id_ = _instancia
    if id_ is not None:
        _parar(id_, 0)  # sin gracia: ya no hay a quién esperar


def analizar(fichero, clave, tiempo=TIEMPO, maximo=None, aviso=None):
    """Ejecuta `fichero` en un Espacio aislado nuevo y devuelve {"resultados": carpeta, "estado": ..., "motivo": ...}.

    clave: la contraseña del zip cifrado `fichero`, que entra tal cual y se abre dentro; None si no es un zip con contraseña: entonces el fichero
    (un .exe, un .zip sin clave...) entra suelto, con su nombre, y se ejecuta tal cual.
    aviso(fase), si se da, se llama con «arrancando» (antes de «wsb start»), «ejecutando» (tras «wsb connect», ya corre la muestra) y «apagando» (antes de
    esperar a que se apague y, si no se apaga, pararlo). Si lanza una excepción, el Espacio aislado se para igualmente.
    estado: «ok» o «error» (lo dice el script del invitado en fin.json), «sin respuesta» (el Espacio aislado se cerró sin dejarlo) o
    «tiempo agotado» (pasaron tiempo + MARGEN segundos, o `maximo` si se da). ErrorDinamico si no se pudo ni arrancar o si cortar() ya se llamó.
    """
    global _instancia
    if _cortado:  # sin cerrojo: solo para fallar antes de preparar nada; la comprobación que cuenta es la de justo antes de arrancar
        raise ErrorDinamico(CERRANDO)
    if ruta_wsb() is None:
        raise ErrorDinamico(SIN_SANDBOX)
    if herramientas.datos_invitado() is None:
        raise ErrorDinamico("faltan herramientas del análisis dinámico (Python embebible, Noriben o Process Monitor): ejecuta «argos actualiza»")
    if clave is None and Path(fichero).name.lower() in NOMBRES_DE_ARGOS:
        raise ErrorDinamico(f"el fichero se llama {Path(fichero).name}, como uno de los de Argos en la carpeta de entrada del Espacio aislado: cámbiale el nombre")
    en_marcha = _ids()
    if en_marcha:  # Windows solo deja uno; el que hay no es nuestro y no se toca
        raise ErrorDinamico(f"ya hay un Espacio aislado de Windows en marcha ({en_marcha[0]}) y Windows solo permite uno: ciérralo y repite")
    resultados = nueva_carpeta_resultados()
    with tempfile.TemporaryDirectory(prefix="argos-entrada-") as entrada:  # copia de la muestra (con su clave, el zip cifrado): se borra al terminar
        preparar_entrada(Path(entrada), fichero, clave, tiempo)
        if aviso:
            aviso("arrancando")
        with _cerrojo:  # «mirar _cortado, arrancar y apuntar el Id» sin que cortar() se cruce (ver cortar)
            if _cortado:
                resultados.rmdir()
                raise ErrorDinamico(CERRANDO)
            codigo, salida, errores = _wsb("start", "--raw", "-c", configuracion(herramientas.INVITADO, entrada, resultados))
            if codigo != 0:
                resultados.rmdir()  # vacía: no se llegó a usar
                raise ErrorDinamico(f"no se pudo arrancar el Espacio aislado: {(errores or salida).strip()}. ¿Está activada la característica «Espacio aislado de Windows»?")
            id_ = _instancia = json.loads(salida)["Id"]
        gracia = 0
        try:
            codigo, salida, errores = _wsb("connect", "--id", id_, "--raw")  # abre la ventana; sin esta conexión no hay inicio de sesión y no corre el script
            if codigo != 0:
                raise ErrorDinamico(f"no se pudo conectar al Espacio aislado: {(errores or salida).strip()}")
            if aviso:
                aviso("ejecutando")
            estado, motivo = _esperar(id_, resultados, maximo or tiempo + MARGEN)
            if estado in ("ok", "error"):
                gracia = GRACIA
        finally:  # también con un error o un Ctrl-C: nunca queda una instancia abandonada
            try:
                if aviso:
                    aviso("apagando")
            finally:
                _parar(id_, gracia)
                with _cerrojo:
                    _instancia = None  # solo si se paró: si _parar no pudo, cortar() aún lo intentará al cerrar la ventana
    return {"resultados": resultados, "estado": estado, "motivo": motivo}


def informe(resultados):
    """Lo que hizo la muestra según Noriben, leído como texto: None si no hay un JSON legible; si no, un dict solo de dicts, listas, str, int y bool
    (apto para mandarse tal cual a la ventana):

    {"informe": nombre del .txt o None, "procesos": [{pid, padre, orden}], "ficheros": [{operacion, proceso, ruta}],
     "registro": [{operacion, proceso, ruta, dato}], "red": [{protocolo, direccion, proceso, servidor}], "hosts": [str],
     "totales": eventos de cada tipo que traía el JSON (todos), "de_la_muestra": cuántos eran del árbol de la muestra, "recortado": bool}

    Las listas llevan solo lo de la muestra y como mucho TOPE_ENTRADAS entradas; "recortado" dice si se recortó algún texto o alguna lista.
    """
    # Los informes los ha podido escribir la muestra: una entrada que no es un dict, o con un campo que no es un str, se descarta; no se interpreta ni se abre nada
    try:
        datos = json.loads(_leer(next(iter(sorted(resultados.glob("Noriben_*.json"))))))
        eventos = {nombre: datos[clave] for nombre, clave, _ in SECCIONES}
        if not all(isinstance(lista, list) for lista in eventos.values()):  # un str o un número también tienen len(): contaría lo que no es
            return None
    except (StopIteration, OSError, ValueError, KeyError, TypeError, RecursionError):  # RecursionError: un JSON anidado a propósito
        return None

    def texto(evento, clave):  # el str de ese campo, o None si el evento no es un dict o el campo no es un str
        valor = evento.get(clave) if isinstance(evento, dict) else None
        return valor if isinstance(valor, str) else None

    # El árbol de la muestra: sus raíces son los procesos cuya orden lleva su carpeta (la crea lanza-muestra.cmd), y de ahí todo lo que crearon
    # ponytail: se sigue por pid. Una muestra que se inyecta en otro proceso (explorer.exe...) o un pid que Windows reutilice se escapan de este filtro;
    # el informe completo de Noriben sigue teniéndolo todo. Mejorar: seguir también las inyecciones con los eventos de Process Monitor
    marca = (INVITADO_TRABAJO + "\\muestra\\").lower()
    hijos, raices = {}, set()
    for evento in eventos["procesos"]:
        padre, hijo, orden = texto(evento, "pid"), texto(evento, "child_pid"), texto(evento, "cmdline")
        if None not in (padre, hijo, orden):
            hijos.setdefault(padre, []).append(hijo)
            if marca in orden.lower():
                raices.add(hijo)
    arbol, pendientes = set(raices), list(raices)
    while pendientes:  # recorrido desde las raíces; «repetir hasta que no cambie» sería cuadrático con un informe hecho a propósito
        for hijo in hijos.get(pendientes.pop(), ()):
            if hijo not in arbol:
                arbol.add(hijo)
                pendientes.append(hijo)

    salida = {"informe": None, "totales": {}, "de_la_muestra": {}, "recortado": False}
    for nombre, _, campos in SECCIONES:
        entradas, cuenta = [], 0
        for evento in eventos[nombre]:
            pid = texto(evento, "pid")  # el de quien hizo el evento; en procesos, el padre: se quedan también los que crean las raíces
            if pid is None or not (pid in arbol or (nombre == "procesos" and texto(evento, "child_pid") in raices)):
                continue
            valores = {campo: evento.get(origen, "" if campo == "dato" else None) for campo, origen in campos.items()}  # data solo lo trae RegSetValue
            if nombre == "ficheros" and "path" not in evento and texto(evento, "from") is not None and texto(evento, "to") is not None:
                valores["ruta"] = f"{evento['from']} => {evento['to']}"  # RenameFile trae from y to, no path
            if not all(isinstance(valor, str) for valor in valores.values()):
                continue
            cuenta += 1
            if len(entradas) < TOPE_ENTRADAS:
                entradas.append({campo: valor[:TOPE_CADENA] for campo, valor in valores.items()})
                salida["recortado"] |= entradas[-1] != valores
        salida[nombre] = entradas
        salida["totales"][nombre] = len(eventos[nombre])
        salida["de_la_muestra"][nombre] = cuenta
        salida["recortado"] |= cuenta > len(entradas)

    # unique_hosts no lleva pid: son los de todo el sistema, no solo los de la muestra
    hosts = datos.get("unique_hosts")
    hosts = [host for host in hosts if isinstance(host, str)] if isinstance(hosts, list) else []
    salida["hosts"] = [host[:TOPE_CADENA] for host in hosts[:TOPE_ENTRADAS]]
    salida["recortado"] |= len(hosts) > TOPE_ENTRADAS or salida["hosts"] != hosts[:TOPE_ENTRADAS]
    informe_txt = next(iter(sorted(resultados.glob("Noriben_*.txt"))), None)
    salida["informe"] = informe_txt.name if informe_txt else None
    return salida
