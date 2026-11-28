"""Análisis dinámico (hito 6): ejecuta la muestra en un Windows Sandbox («Espacio aislado de Windows») con Noriben y Process Monitor.

El anfitrión NUNCA descomprime la muestra: al Espacio aislado entra tal cual (el zip cifrado, o sin contraseña el fichero suelto), en una carpeta de solo lectura,
y se abre DENTRO (remany/invitado/analiza.py). Lo que vuelve por la carpeta de resultados lo ha podido escribir la propia muestra: es dato NO fiable, solo se lee como texto.

Con la red apagada Process Monitor no ve las consultas DNS ni las conexiones que fallan; ETW (el seguimiento de eventos de Windows) sí. El invitado graba una sesión
ETW mientras corre la muestra y deja un etw.json compacto: informe() lo une a lo de Noriben (intentos de red) y sigue a la muestra cuando se inyecta en otro proceso.

Por qué la CLI wsb.exe y no un fichero .wsb con WindowsSandbox.exe:
- `wsb start -c <xml>` devuelve el Id de la instancia, y con él `wsb list` dice si sigue viva y `wsb stop --id` para esa y no otra. Con
  un .wsb habría que descubrir cuál es la nuestra comparando la lista de antes y la de después, y dejar la configuración en un fichero.
- `wsb start` solo crea la máquina; el inicio de sesión (y con él el LogonCommand) ocurre con `wsb connect` (medido: sin él, wsb exec
  con ExistingLogin falla con «una sesión de inicio especificada no existe» y el LogonCommand no corre).
- Se paga con depender de Windows 11 24H2 o posterior (la CLI viene con ese Windows).
"""
import bisect
import ipaddress
import itertools
import json
import math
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
from urllib.parse import urlsplit

from remany import DATOS, herramientas

CARPETA = DATOS / "dinamico"  # un subdirectorio por análisis: es la carpeta de resultados de ese análisis
# Lo que tardó cada parte de los últimos análisis en ESTE equipo (la ventana lo apunta y da con ello el «tiempo aproximado»): {"estatico": [s], "vm:noriben": [s de más
# sobre los segundos pedidos], "vm:capesolo": [...], "sandbox:noriben": [...]}, los TOPE_TIEMPOS últimos de cada uno
TIEMPOS = DATOS / "tiempos.json"
TOPE_TIEMPOS = 10
SCRIPT_INVITADO = Path(__file__).with_name("invitado") / "analiza.py"
TIEMPO = 60  # segundos que Noriben deja a Process Monitor grabando si no se pide otra cosa
MARGEN_ARRANQUE = 1.0  # s entre el CreateProcess de Procmon y el arranque de ETW del mismo proceso que aún se tienen por el mismo (medido: de -4 a +82 ms; ver informe)
TIEMPO_MINIMO, TIEMPO_MAXIMO = 10, 900  # Noriben con 0 espera a un Ctrl-C que nadie dará; y 15 minutos ya es mucho para una prueba de concepto
MARGEN = 600  # s por encima del tiempo pedido: arrancar el Espacio aislado, descomprimir, que arranque Noriben, parar Procmon y convertir el PML a CSV
# Medido con el equipo cargado: 340 s en total con tiempo 40, de ellos 210 s (3,5 min) solo hasta que arrancó Noriben (la noche anterior, ~1 min). Con 300 el límite cayó 3 s antes del fin
ARRANQUE = 180  # s máximos de «wsb start». Medido: ~24 s (start y connect) con el equipo en calma; el primero tras un rato parado pasó de 60 s (con vmwp y vmmemCmSnapshot, 880 MB, en marcha)
ESPERA_NUEVAS = 30  # s que, tras un «wsb start» sin Id, se sigue buscando la instancia que aún se esté creando, para pararla
GRACIA = 90  # s que se le dan al Espacio aislado para apagarse solo tras escribir fin.json (medido: ~35 s); pasado eso, remAny lo para
PAUSA = 2  # s entre comprobaciones de fin.json y de si la instancia sigue viva
MEMORIA = 4096  # MB del Espacio aislado
TOPE_LECTURA = 64 * 1024 * 1024  # un registro de Noriben mayor que esto no se lee: el que escribe ahí puede ser la muestra
TOPE_MOTIVO = 300  # caracteres del motivo que escribió el invitado
TOPE_CADENA = 500  # caracteres que se conservan de cada texto del informe de Noriben (lo ha podido escribir la muestra)
TOPE_ENTRADAS = 200  # entradas que se conservan de cada lista del informe de Noriben
TOPE_ETW = 2000  # entradas que se leen de cada lista de etw.json (lo escribe el invitado, o sea la muestra, si quiere)
HORA = re.compile(r"([0-9]{1,2}):([0-9]{2}):([0-9]{2})[,.]([0-9]{1,9})")  # «H:MM:SS,fffffff»: la hora local, como la escriben Noriben y el invitado
# Los campos de texto de cada lista de etw.json (además de «hora»), tal como los deja remany/invitado/analiza.py
CAMPOS_ETW = {
    "procesos": ("pid", "padre", "imagen"),
    "dns": ("pid", "nombre", "tipo", "estado"),
    "red": ("pid", "protocolo", "direccion", "estado"),
    "accesos": ("pid", "destino", "permisos"),
    "hilos_remotos": ("pid", "destino", "hilo", "inicio"),
}
# Los permisos de OpenProcess que bastan para inyectar código en otro proceso
PERMISOS_INYECCION = ((0x2, "crear hilos"), (0x8, "operar en la memoria"), (0x20, "escribir en la memoria"))
# Estados de ETW en palabras: NTSTATUS de Winsock-AFD (medidos los dos primeros) y códigos de DNS-Client (el 9701 del 3018 es que la caché no lo tiene; si sale a la red, el 3020 trae el
# de verdad, y el 9501 es una respuesta sin registros de ese tipo: medido con FakeNet-NG y un PTR); los demás salen tal cual
ESTADOS = {
    0: "éxito", 0xC000023C: "red inalcanzable", 0xC0000236: "conexión rechazada", 0xC000023D: "host inalcanzable", 0xC00000B5: "tiempo agotado",
    9701: "sin registros en la caché", 9501: "respuesta sin registros", 9003: "el nombre no existe", 1460: "tiempo agotado",
}
TIPOS_DNS = {"1": "A", "2": "NS", "5": "CNAME", "12": "PTR", "15": "MX", "16": "TXT", "28": "AAAA", "33": "SRV"}
# La red falsa de la VM: su IP (FakeNet-NG le pone ahí el DNS), la puerta de enlace, que no existe, y la IP con la que FakeNet-NG contesta a todo nombre (DNSResponse
# de su default.ini). Son del montaje, no de la muestra: ver ruido_del_montaje. vm.py usa las dos primeras
IP_RED_FALSA, PUERTA_RED_FALSA, RESPUESTA_FAKENET = "192.168.249.123", "192.168.249.254", "192.0.2.123"
# FakeNet-NG escribe su registro en texto; aquí se aíslan las consultas DNS y las peticiones HTTP, con el proceso que las hizo
FAKENET_HORA = re.compile(r"^(\d{1,2}/\d{1,2}/\d{2} \d{1,2}:\d{2}:\d{2} [AP]M)")
FAKENET_DNS = re.compile(r"\[[^\]]*DNS Server[^\]]*\]\s+Received ([A-Z]+) request for domain '([^']+)' from (\S+) \((\d+)\)")
FAKENET_PID = re.compile(r"\bpid:\s*(\d+)\s+name:\s*(\S+)")
# El nombre del proceso puede llevar espacios: «program name unknown (3792) requested TCP 192.0.2.123:443» (registro real, 2026-11-03)
FAKENET_DIVER = re.compile(r"\[[^\]]*Diverter[^\]]*\]\s+(.+?) \((\d+)\) requested (?:TCP|UDP)\s+(\S+)")
FAKENET_HTTP_START = re.compile(r"\[[^\]]*HTTPListener(\d+)[^\]]*\]\s+Received an? (\w+) request", re.I)
FAKENET_HTTP_REQ = re.compile(r"\[[^\]]*HTTPListener(\d+)[^\]]*\]\s+(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|TRACE|CONNECT)\s+(\S+)\s+HTTP/", re.I)
FAKENET_HTTP_HEADER = re.compile(r"\[[^\]]*HTTPListener(\d+)[^\]]*\]\s+([A-Za-z-]+):\s*(.*)")
# Lo que se enseña de cada tipo de evento: (nombre en el informe de remAny, clave en el JSON de Noriben, {campo de remAny: campo de Noriben})
SECCIONES = (
    ("procesos", "processes", {"pid": "child_pid", "padre": "process", "orden": "cmdline"}),
    ("ficheros", "files", {"operacion": "operation", "proceso": "process", "ruta": "path"}),
    ("registro", "registry", {"operacion": "operation", "proceso": "process", "ruta": "path", "dato": "data"}),
    ("red", "network", {"protocolo": "protocol", "direccion": "direction", "proceso": "process", "servidor": "server"}),
)
# CAPEsolo (motor opcional de la VM): el invitado deja en resultados capesolo.json, su informe reducido (ver invitado/analiza.py, reducir_capesolo), e informe() lo
# pasa a la forma del JSON de Noriben (_de_capesolo) para leerlo igual. CAPEsolo lanza la muestra desde su carpeta (C:\Users\Public\CAPEsolo\analysis\mcp_staging\...):
# esa es la marca de las raíces del árbol, como «\muestra\» con Noriben. Sus eventos (enhanced) no dicen qué proceso los hizo: van a nombre de la raíz
INFORME_CAPESOLO = "capesolo.json"
RAIZ_CAPESOLO = "\\capesolo\\analysis\\"
RAICES_REGISTRO = {"HKEY_CURRENT_USER\\": "HKCU\\", "HKEY_LOCAL_MACHINE\\": "HKLM\\", "HKEY_USERS\\": "HKU\\", "HKEY_CLASSES_ROOT\\": "HKCR\\"}  # CAPE las escribe largas; Noriben y limpieza, cortas
OPERACIONES_CAPESOLO = {("registry", "write"): "RegSetValue", ("registry", "delete"): "RegDeleteValue", ("file", "write"): "CreateFile",
                        ("file", "copy"): "CreateFile", ("file", "delete"): "DeleteFile", ("file", "move"): "RenameFile"}
# El informe de errores de Windows: un proceso que se cierra con un fallo lanza él mismo «…\WerFault.exe -u -p <su pid> -s <n>». Medido el 2026-11-13 con las 20 muestras
# de la evaluación: 3 AsyncRAT y una QuasarRAT se cierran así a los 25-56 s de arrancar (con los dos motores) y ninguno de los 5 legítimos sencillos. Ese WerFault no es la muestra: con la
# red falsa pregunta por watson.events.data.microsoft.com y ctldl.windowsupdate.com, que salían como hosts de la muestra (y la guía de limpieza decía de bloquearlos).
# informe() no lo mete en el árbol y cuenta el fallo en "fallos". Solo el de System32 o SysWOW64 y con el pid de su padre: un WerFault.exe lanzado de otra forma (el
# destino típico de un vaciado de proceso) sigue siendo de la muestra.
# ponytail: se lee de la orden, que da Noriben; CAPEsolo no lista a WerFault y con él no se ve el fallo (mejorar: que el invitado guarde la orden en etw.json)
INFORME_DE_FALLO = re.compile(r'"?(?:%WinDir%|[a-z]:\\Windows)\\(?:System32|SysWOW64)\\WerFault\.exe"?\s+-u\s+-p\s+(\d+)\b', re.I)

# Rutas DENTRO del Espacio aislado. La carpeta de trabajo (donde se descomprime) es local de la máquina y no se comparte con nadie
INVITADO_HERRAMIENTAS = r"C:\remany\herramientas"
INVITADO_ENTRADA = r"C:\remany\entrada"
INVITADO_RESULTADOS = r"C:\remany\resultados"
INVITADO_TRABAJO = r"C:\remany-trabajo"
# Las carpetas de trabajo y raíz con el nombre de cuando la app se llamaba Argos: los resultados que ya hay en DATOS / "dinamico" se grabaron con ellas dentro del Espacio
# aislado, y informe() y limpieza.guia() tienen que seguir entendiéndolos. Solo se leen: el Espacio aislado nuevo ya no las usa
INVITADO_TRABAJO_ANTES = r"C:\argos-trabajo"
INVITADO_RAIZ_ANTES = r"C:\argos"
# Python embebido (sin instalar nada) → el script que se copió a la carpeta de entrada. -I: sin variables PYTHON* ni carpeta actual en el path
COMANDO_INVITADO = rf"{INVITADO_HERRAMIENTAS}\python\python.exe -I {INVITADO_ENTRADA}\analiza.py {INVITADO_ENTRADA} {INVITADO_RESULTADOS}"
# Los ficheros de remAny en la carpeta de entrada: una muestra suelta con uno de estos nombres (sin mirar mayúsculas: NTFS no las distingue) los pisaría
NOMBRES_DE_REMANY = ("analiza.py", "config.json")

# El Id del Espacio aislado que remAny tiene en marcha, y si ya no se deja arrancar otro: cortar() los usa al cerrar la ventana a medias de un análisis
_instancia = None
_cortado = False
_cancelado = False  # lo mismo con cancelar() (el botón «Cancelar»), pero hasta reanudar(): el análisis en marcha acaba como «cancelado» y el siguiente tiene que poder arrancar
_cerrojo = threading.Lock()  # protege _instancia, _cortado y _cancelado; analizar() lo tiene cogido durante «wsb start» (de ~5 s a ARRANQUE s medidos), así que cortar() y cancelar() nunca se cruzan con una instancia a medio crear
CERRANDO = "remAny se está cerrando: no se arranca otro Espacio aislado"
CANCELADO = "cancelado por el usuario"  # el motivo del estado «cancelado» de analizar()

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


def disponible():
    """(True, "") si el análisis dinámico puede arrancar; (False, motivo) si falta el Espacio aislado o sus herramientas."""
    if ruta_wsb() is None:
        return False, SIN_SANDBOX
    if herramientas.datos_invitado() is None:
        return False, "faltan herramientas del análisis dinámico (Python embebible, Noriben o Process Monitor): ejecuta «remany actualiza»"
    return True, ""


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
    # y remAny no puede dejarla abierta ni esperar a nadie. Se distingue por su línea de órdenes (--id <id>): otra ventana de otro Espacio aislado no se toca
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", id_):  # el Id va a un -like de PowerShell: solo un GUID
        return
    orden = (
        "Get-CimInstance Win32_Process -Filter \"Name='WindowsSandboxRemoteSession.exe'\" | "
        "Where-Object { $_.CommandLine -like \"*--id $env:REMANY_ID*\" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
    )
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", orden], env={**os.environ, "REMANY_ID": id_}, creationflags=herramientas.SIN_VENTANA, timeout=30)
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


def preparar_entrada(entrada, fichero, clave, tiempo, recoger=False, argumentos=()):
    """Deja en la carpeta de entrada: la muestra tal cual (copiada, no abierta: el zip CIFRADO, o con clave None el fichero suelto con su nombre), el script del invitado y config.json."""
    muestra = "muestra.zip" if clave is not None else Path(fichero).name  # el nombre de un fichero suelto ya es válido en Windows, y su extensión decide cómo se abre
    shutil.copyfile(fichero, entrada / muestra)  # primero la muestra: los ficheros de remAny se escriben después, así que nada de lo que lleve el nombre de uno los sustituye
    shutil.copyfile(SCRIPT_INVITADO, entrada / "analiza.py")
    config = {
        "muestra": muestra, "clave": clave, "tiempo": tiempo, "herramientas": INVITADO_HERRAMIENTAS, "trabajo": INVITADO_TRABAJO,
        "desechable": True,  # el script solo acepta la licencia de Procmon y apaga la máquina si se le dice que es desechable
        "recoger": recoger, "argumentos": list(argumentos),  # argumentos: rama B, el modo silencioso de un instalador (instaladores.silencioso)  # rama B: guardar lo soltado en resultados\\soltados.zip, cifrado (invitado/analiza.py, recoger_soltados)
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
    """(estado, motivo) del análisis: lo de fin.json, o «sin respuesta» si el Espacio aislado desapareció sin él, «tiempo agotado», o «cancelado» si se llamó a cancelar()."""
    # ponytail: la carpeta de resultados es escribible desde dentro mientras corre la muestra, así que una muestra que sepa de remAny puede escribir un fin.json
    # falso antes de tiempo (remAny esperaría la gracia y pararía con los registros a medias) o llenar el disco del anfitrión. Mejorar: compartir resultados
    # solo al final con `wsb share`, o una cuota
    limite = time.monotonic() + maximo
    while time.monotonic() < limite:
        if _cancelado:  # antes que fin.json: lo que se cancela se da por cancelado aunque el invitado acabara justo entonces
            return "cancelado", CANCELADO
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
    _cerrar_ventana(id_)  # cerramos antes de apagar: si no, al perder la conexión Windows deja su cuadro de «volver a conectar»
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


def _arrancar(config, en_marcha):
    """«wsb start» y el Id de la instancia nueva. Con el cerrojo cogido. ErrorDinamico, sin dejar ninguna instancia nueva viva, si no hay Id legible."""
    try:
        codigo, salida, errores = _wsb("start", "--raw", "-c", config, espera=ARRANQUE)
    except ErrorDinamico as error:  # no respondió a tiempo (o ni arrancó): la máquina pudo crearse igualmente
        causa = str(error)
    else:
        if codigo != 0:
            raise ErrorDinamico(f"no se pudo arrancar el Espacio aislado: {(errores or salida).strip()}. ¿Está activada la característica «Espacio aislado de Windows»?")
        try:
            id_ = json.loads(salida)["Id"]
            if isinstance(id_, str) and id_:
                return id_
        except (ValueError, KeyError, TypeError):
            pass
        causa = f"«wsb start» terminó bien pero no dio el Id de la instancia: {salida.strip()[:TOPE_MOTIVO]!r}"  # !r: lo que escriba wsb no puede meter saltos de línea ni escapes
    # Sin Id nadie sabría parar la máquina que haya quedado: se buscan las instancias que no estaban antes. Una que aún se esté creando puede tardar en salir en la lista
    try:
        limite = time.monotonic() + ESPERA_NUEVAS
        while True:
            nuevas = [id_ for id_ in _ids() if id_ not in en_marcha]
            if nuevas or time.monotonic() >= limite:
                break
            time.sleep(PAUSA)
        for id_ in nuevas:
            _parar(id_, 0)  # sin gracia: nunca llegó a ejecutar nada
    except ErrorDinamico as error:  # ni siquiera se pudo mirar o parar: se cuenta también por qué se llegó aquí
        raise ErrorDinamico(f"no se pudo arrancar el Espacio aislado: {causa}. Y al buscar la instancia que pudo quedar: {error}") from None
    parada = f"; se paró la instancia {', '.join(nuevas)} que había quedado a medias" if nuevas else ""
    raise ErrorDinamico(f"no se pudo arrancar el Espacio aislado: {causa}{parada}")


def cortar():
    """Para el Espacio aislado que remAny tenga en marcha y no deja arrancar otro (ErrorDinamico). Es irreversible a propósito, como herramientas.cortar:
    se llama al cerrar la ventana y el proceso de remAny termina justo después. Vuelve cuando la instancia ya no existe (o ErrorDinamico si no hubo manera)."""
    # ponytail: si la ventana se cierra justo durante «wsb connect», la ventana del Espacio aislado puede quedarse con su cuadro de error (la máquina sí se para)
    global _cortado
    with _cerrojo:  # si analizar() está en mitad de «wsb start», esto espera a que termine: la instancia que cree ya tendrá su Id apuntado y se para aquí
        _cortado = True
        id_ = _instancia
    if id_ is not None:
        _parar(id_, 0)  # sin gracia: ya no hay a quién esperar


def cancelar():
    """Para el Espacio aislado que remAny tenga en marcha y hace que analizar() acabe como «cancelado» (y no arranque otro) hasta reanudar(). Como cortar(), pero reversible:
    es la del botón «Cancelar» y remAny sigue vivo. Vuelve cuando la instancia ya no existe (o ErrorDinamico si no hubo manera)."""
    global _cancelado
    with _cerrojo:  # si analizar() está en mitad de «wsb start», esto espera a que termine: la instancia que cree ya tendrá su Id apuntado y se para aquí
        _cancelado = True
        id_ = _instancia
    if id_ is not None:
        _parar(id_, 0)  # sin gracia: ya no hay a quién esperar


def reanudar():
    """Deshace cancelar(): se llama cuando el análisis cancelado ya acabó, para que el siguiente pueda arrancar un Espacio aislado."""
    global _cancelado
    with _cerrojo:
        _cancelado = False


def analizar(fichero, clave, tiempo=TIEMPO, maximo=None, aviso=None, recoger=False, argumentos=()):
    """Ejecuta `fichero` en un Espacio aislado nuevo y devuelve {"resultados": carpeta, "estado": ..., "motivo": ...}.

    clave: la contraseña del zip cifrado `fichero`, que entra tal cual y se abre dentro; None si no es un zip con contraseña: entonces el fichero
    (un .exe, un .zip sin clave...) entra suelto, con su nombre, y se ejecuta tal cual.
    aviso(fase), si se da, se llama con «arrancando» (antes de «wsb start»), «ejecutando» (tras «wsb connect», ya corre la muestra) y «apagando» (antes de
    esperar a que se apague y, si no se apaga, pararlo). Si lanza una excepción, el Espacio aislado se para igualmente.
    estado: «ok» o «error» (lo dice el script del invitado en fin.json), «sin respuesta» (el Espacio aislado se cerró sin dejarlo) o
    «tiempo agotado» (pasaron tiempo + MARGEN segundos, o `maximo` si se da). Si en esos dos casos fin.json aparece una vez parado el Espacio aislado (la carpeta
    compartida tarda en verse), valen su estado y su motivo, con la nota de que llegó tarde. «cancelado» si se llamó a cancelar() antes de que acabara (no arranca nada, o
    el Espacio aislado ya está parado; la carpeta de resultados se queda como está: no se borra nada). ErrorDinamico si no se pudo ni arrancar (ni parar lo que «wsb start»
    dejara a medias) o si cortar() ya se llamó.
    """
    global _instancia
    if _cortado:  # sin cerrojo: solo para fallar antes de preparar nada; la comprobación que cuenta es la de justo antes de arrancar
        raise ErrorDinamico(CERRANDO)
    if ruta_wsb() is None:
        raise ErrorDinamico(SIN_SANDBOX)
    if herramientas.datos_invitado() is None:
        raise ErrorDinamico("faltan herramientas del análisis dinámico (Python embebible, Noriben o Process Monitor): ejecuta «remany actualiza»")
    if clave is None and Path(fichero).name.lower() in NOMBRES_DE_REMANY:
        raise ErrorDinamico(f"el fichero se llama {Path(fichero).name}, como uno de los de remAny en la carpeta de entrada del Espacio aislado: cámbiale el nombre")
    en_marcha = _ids()
    if en_marcha:  # Windows solo deja uno; el que hay no es nuestro y no se toca
        raise ErrorDinamico(f"ya hay un Espacio aislado de Windows en marcha ({en_marcha[0]}) y Windows solo permite uno: ciérralo y repite")
    resultados = nueva_carpeta_resultados()
    with tempfile.TemporaryDirectory(prefix="remany-entrada-") as entrada:  # copia de la muestra (con su clave, el zip cifrado): se borra al terminar
        preparar_entrada(Path(entrada), fichero, clave, tiempo, recoger, argumentos)
        if aviso:
            aviso("arrancando")
        with _cerrojo:  # «mirar _cortado y _cancelado, arrancar y apuntar el Id» sin que cortar() ni cancelar() se crucen (ver cortar)
            if _cortado:
                resultados.rmdir()
                raise ErrorDinamico(CERRANDO)
            if _cancelado:  # cancelado antes de arrancar nada: no hay Espacio aislado que parar, y la carpeta de resultados se queda como está
                return {"resultados": resultados, "estado": "cancelado", "motivo": CANCELADO, "maquina": "sandbox", "red_falsa": False}
            try:
                id_ = _instancia = _arrancar(configuracion(herramientas.INVITADO, entrada, resultados), en_marcha)
            except ErrorDinamico:
                try:
                    resultados.rmdir()  # vacía: no se llegó a usar
                except OSError:  # p. ej. una instancia que no se pudo parar la tiene abierta: que se vea el error de verdad, no este
                    pass
                raise
        gracia = 0
        try:
            codigo, salida, errores = _wsb("connect", "--id", id_, "--raw")  # abre la ventana; sin esta conexión no hay inicio de sesión y no corre el script
            if codigo == 0:
                if aviso:
                    aviso("ejecutando")
                estado, motivo = _esperar(id_, resultados, maximo or tiempo + MARGEN)
                if estado in ("ok", "error"):
                    gracia = GRACIA
            elif _cancelado:  # cancelar() paró la instancia (recién nacida) antes de que se pudiera conectar: no es un fallo
                estado, motivo = "cancelado", CANCELADO
            else:
                raise ErrorDinamico(f"no se pudo conectar al Espacio aislado: {(errores or salida).strip()}")
        finally:  # también con un error o un Ctrl-C: nunca queda una instancia abandonada
            try:
                if aviso:
                    aviso("apagando")
            finally:
                _parar(id_, gracia)
                with _cerrojo:
                    _instancia = None  # solo si se paró: si _parar no pudo, cortar() aún lo intentará al cerrar la ventana
    if _cancelado:  # también si el invitado acabó justo antes de que llegara cancelar(): lo que se cancela se da por cancelado
        estado, motivo = "cancelado", CANCELADO
    elif estado in ("tiempo agotado", "sin respuesta"):  # la carpeta compartida puede tardar en mostrar en el anfitrión lo que el invitado ya escribió (medido: fin.json «ok» y todo lo demás a 3 s del límite)
        fin = _leer_fin(resultados)
        if fin:
            tarde = f"fin.json llegó tarde, cuando remAny ya había dado el análisis por «{estado}» ({motivo})"
            estado, motivo = fin[0], f"{fin[1]}. {tarde}" if fin[1] else tarde
    return {"resultados": resultados, "estado": estado, "motivo": motivo, "maquina": "sandbox", "red_falsa": False}


def _segundos(hora):
    """Los segundos desde medianoche de una hora «H:MM:SS,fffffff» (la local, de Noriben o de etw.json); None si no es una hora."""
    # ponytail: solo la hora del día, sin fecha: un análisis que cruce la medianoche mezcla el orden. Mejorar con la fecha en etw.json y la del nombre del informe
    m = HORA.fullmatch(hora) if isinstance(hora, str) else None
    return int(m[1]) * 3600 + int(m[2]) * 60 + int(m[3]) + int(m[4]) / 10 ** len(m[4]) if m else None


def _estado(valor):
    """Un estado de ETW (decimal «9701» o hexadecimal «0xC000023C») en palabras si es de los conocidos; si no, tal cual."""
    try:
        return ESTADOS.get(int(valor, 0), valor)
    except ValueError:
        return valor


def _ip(direccion):
    """La IP de «ip:puerto» o «[ipv6]:puerto»."""
    return direccion[1:direccion.index("]")] if direccion.startswith("[") and "]" in direccion else direccion.rsplit(":", 1)[0]


def ruido_del_montaje(host):
    """True si host (un nombre, una IP o una búsqueda inversa «d.c.b.a.in-addr.arpa») no es algo que la muestra intentara contactar: el bucle local (127.0.0.0/8,
    ::1, localhost; p. ej. el socket interno de curl) o la red falsa de la VM (IP_RED_FALSA, PUERTA_RED_FALSA, RESPUESTA_FAKENET). No sale ni en hosts_muestra ni
    en el mapa, para no ensuciarlos ni consultarlo; los intentos siguen en la lista de red."""
    # ponytail: una muestra que use un servicio en 127.0.0.1 (un proxy local, p. ej.) sale en la lista de red pero no en el mapa
    if not isinstance(host, str):
        return False
    host = host.strip().rstrip(".").lower()
    if host.endswith(".in-addr.arpa"):
        host = ".".join(reversed(host.removesuffix(".in-addr.arpa").split(".")))
    if host == "localhost":
        return True
    try:
        direccion = ipaddress.ip_address(host)
    except ValueError:
        return False
    return direccion.is_loopback or str(direccion) in (IP_RED_FALSA, PUERTA_RED_FALSA, RESPUESTA_FAKENET)


def _leer_etw(resultados):
    """(etw, estado) de etw.json, que escribió el invitado y es dato NO fiable: se valida su forma y se descarta lo que no encaje.

    etw es None si no hay nada que usar (falta, es ilegible o dice {"error": ...}); si no, un dict con las listas de CAMPOS_ETW (cada entrada con sus textos
    recortados y «seg», su hora en segundos; en accesos, «permisos» es un entero) y "recortado". estado es la frase que se le enseña al usuario.
    """
    try:
        datos = json.loads(_leer(resultados / "etw.json"))
    except FileNotFoundError:
        return None, "sin etw.json: no se grabaron los intentos de red ni las inyecciones"
    except (OSError, ValueError, RecursionError):  # RecursionError: un JSON anidado a propósito
        return None, "etw.json ilegible"
    if not isinstance(datos, dict):
        return None, "etw.json ilegible"
    if "error" in datos:
        error = datos["error"]
        return None, "no se pudo grabar: " + (error[:TOPE_CADENA] if isinstance(error, str) else "etw.json con un error que no se esperaba")
    etw = {"recortado": datos.get("recortado") is True}
    for nombre, campos in CAMPOS_ETW.items():
        lista = datos.get(nombre)
        lista = lista if isinstance(lista, list) else []
        etw["recortado"] |= len(lista) > TOPE_ETW
        etw[nombre] = []
        for entrada in lista[:TOPE_ETW]:
            valores = {campo: entrada.get(campo) for campo in campos} if isinstance(entrada, dict) else None
            seg = _segundos(entrada.get("hora")) if valores is not None else None
            if seg is None or not all(isinstance(valor, str) for valor in valores.values()):
                continue
            valores = {campo: valor[:TOPE_CADENA] for campo, valor in valores.items()}
            if nombre == "accesos":
                try:
                    valores["permisos"] = int(valores["permisos"])
                except ValueError:
                    continue
            etw[nombre].append({**valores, "seg": seg})
    n = {nombre: len(etw[nombre]) for nombre in CAMPOS_ETW}
    estado = (f"grabado en todo el sistema: {n['procesos']} procesos, {n['dns']} consultas DNS, {n['red']} intentos de conexión, "
              f"{n['hilos_remotos']} hilos remotos y {n['accesos']} aperturas de procesos con permiso para inyectar")
    if isinstance(datos.get("aviso"), str):
        estado += ". AVISO: " + datos["aviso"][:TOPE_CADENA]
    return etw, estado


def _fakenet(resultados, pids):
    """(dns, http, hosts, urls, recortado) de fakenet.log, solo lo de los pids de la muestra. Todo es texto no fiable."""
    try:
        lineas = _leer(resultados / "fakenet.log").splitlines()
    except OSError:
        return [], [], [], [], False
    dns, http, urls = [], [], []
    recortado = False
    actual = (None, None)  # (pid, proceso) del último Diverter: lo que vale si el puerto de la petición no salió en ninguno
    # Cada petición es del último proceso que el Diverter vio pedir el puerto de su oyente (HTTPListener80, HTTPListener443...), y cada oyente lleva la suya:
    # los oyentes escriben sus líneas mezcladas, y con «el último Diverter» una petición de la activación de Windows salía como de curl (registro real, 2026-11-03).
    # ponytail: dos procesos que piden el mismo puerto a la vez se pueden cruzar (el registro no trae el puerto de origen); mejorar con el pcap
    por_puerto = {}
    peticiones = {}

    def nueva(puerto, metodo, hora):
        pid, proceso = por_puerto.get(puerto, actual)
        peticiones[puerto] = {"hora": hora, "pid": pid, "proceso": proceso, "metodo": metodo, "host": None, "ruta": None, "agente": None,
                              "esquema": "https" if puerto == "443" else "http"}

    def cerrar(puerto):
        nonlocal recortado
        peticion = peticiones.pop(puerto, None)
        if peticion is None:
            return
        if peticion["pid"] in pids and peticion["metodo"] and peticion["ruta"]:
            ruta = peticion["ruta"]
            host = peticion["host"]
            if ruta.startswith(("http://", "https://")):
                partes = urlsplit(ruta)
                host = partes.hostname or host
                ruta = partes.path + ("?" + partes.query if partes.query else "")
                peticion["esquema"] = partes.scheme
            if host:
                url = f"{peticion['esquema']}://{host}{ruta}"
                urls.append(url[:TOPE_CADENA])
                peticion["url"] = url[:TOPE_CADENA]
            peticion["host"] = None if host is None else host[:TOPE_CADENA]
            peticion["ruta"] = ruta[:TOPE_CADENA]
            peticion["agente"] = None if peticion["agente"] is None else peticion["agente"][:TOPE_CADENA]
            if len(http) < TOPE_ENTRADAS:
                http.append(peticion)
            else:
                recortado = True

    for linea in lineas:
        hora = FAKENET_HORA.match(linea)
        hora = hora.group(1) if hora else None
        consulta = FAKENET_DNS.search(linea)
        if consulta:
            tipo, dominio, proceso, pid = consulta.group(1), consulta.group(2), consulta.group(3), consulta.group(4)
            if pid in pids:
                if len(dns) < TOPE_ENTRADAS:
                    dns.append({"hora": hora, "pid": pid, "proceso": proceso[:TOPE_CADENA], "dominio": dominio[:TOPE_CADENA], "tipo": tipo})
                else:
                    recortado = True
        cambio = FAKENET_PID.search(linea)
        if cambio:
            actual = (cambio.group(1), cambio.group(2))
        cambio = FAKENET_DIVER.search(linea)
        if cambio:
            actual = (cambio.group(2), cambio.group(1))
            por_puerto[cambio.group(3).rsplit(":", 1)[-1]] = actual
        inicio = FAKENET_HTTP_START.search(linea)
        if inicio:
            cerrar(inicio.group(1))
            nueva(inicio.group(1), inicio.group(2).upper(), hora)
        pedido = FAKENET_HTTP_REQ.search(linea)
        if pedido:
            puerto = pedido.group(1)
            if puerto in peticiones and peticiones[puerto]["ruta"] is not None:  # cada línea de petición es una petición nueva (la de «Received» no trae ruta)
                cerrar(puerto)
            if puerto not in peticiones:
                nueva(puerto, pedido.group(2).upper(), hora)
            peticiones[puerto]["metodo"] = pedido.group(2).upper()
            peticiones[puerto]["ruta"] = pedido.group(3)
        cabecera = FAKENET_HTTP_HEADER.search(linea)
        if cabecera and cabecera.group(1) in peticiones:
            campo, valor = cabecera.group(2).lower(), cabecera.group(3).strip()
            if campo == "host":
                peticiones[cabecera.group(1)]["host"] = valor
            elif campo == "user-agent":
                peticiones[cabecera.group(1)]["agente"] = valor
    for puerto in list(peticiones):
        cerrar(puerto)
    hosts = [entrada["dominio"] for entrada in dns] + [entrada["host"] for entrada in http if entrada.get("host")]
    return dns, http, hosts, urls, recortado

def _leer_tiempos():
    try:
        datos = json.loads(TIEMPOS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: [x for x in v if isinstance(x, int)] for k, v in datos.items() if isinstance(v, list)} if isinstance(datos, dict) else {}


def apuntar_tiempo(parte, segundos):
    """Apunta lo que tardó una parte («estatico», o «maquina:motor» con los segundos de más sobre los pedidos). Lo que no se pueda escribir se pierde: es solo una estimación."""
    datos = _leer_tiempos()
    datos[parte] = (datos.get(parte, []) + [max(0, round(segundos))])[-TOPE_TIEMPOS:]
    try:
        TIEMPOS.parent.mkdir(parents=True, exist_ok=True)
        temporal = TIEMPOS.with_suffix(".tmp")
        temporal.write_text(json.dumps(datos), encoding="utf-8")
        os.replace(temporal, TIEMPOS)
    except OSError:
        pass


def tiempos():
    """{parte: [mediana en segundos, cuántas medidas]} de lo apuntado en este equipo; sin una parte, aún no hay medidas de ella."""
    return {k: [sorted(v)[len(v) // 2], len(v)] for k, v in _leer_tiempos().items() if v}


def _de_capesolo(datos):
    """capesolo.json (lo escribe el invitado: dato no fiable) con la forma del JSON de Noriben: {"processes", "files", "registry", "network"}. Lo que no tiene la
    forma esperada se salta; informe() descarta además cualquier campo que no sea un str."""
    # ponytail: ficheros, registro y red van a nombre de la raíz (CAPEsolo solo vigila la muestra y lo que ella crea o inyecta, pero enhanced no trae el pid).
    # Mejorar: sacarlos de las llamadas (calls) de cada proceso, que el invitado hoy no guarda
    procesos = [p for p in datos.get("procesos", ()) if isinstance(p, dict)] if isinstance(datos.get("procesos"), list) else []
    nombres = {str(p.get("process_id")): str(p.get("process_name")) for p in procesos}
    salida = {"processes": [], "files": [], "registry": [], "network": [], "unique_hosts": []}
    for p in procesos:
        padre = str(p.get("parent_id"))
        salida["processes"].append({"pid": padre, "process": nombres.get(padre, f"pid {padre}"), "child_pid": str(p.get("process_id")),
                                    "cmdline": p.get("orden") or p.get("module_path")})
    raiz = next((p for p in procesos if str(p.get("parent_id")) not in nombres), None)
    if raiz is None:
        return salida
    base = {"pid": str(raiz.get("process_id")), "process": str(raiz.get("process_name"))}
    for evento in datos.get("eventos") if isinstance(datos.get("eventos"), list) else ():
        if not isinstance(evento, dict) or not isinstance(evento.get("data"), dict):
            continue
        operacion, d = OPERACIONES_CAPESOLO.get((evento.get("object"), evento.get("event"))), evento["data"]
        if operacion is None:
            continue
        if evento["object"] == "registry":
            ruta = d.get("regkey")
            if isinstance(ruta, str):
                largo = next((r for r in RAICES_REGISTRO if ruta.upper().startswith(r)), None)
                ruta = RAICES_REGISTRO[largo] + ruta[len(largo):] if largo else ruta
            salida["registry"].append({**base, "operation": operacion, "path": ruta, "data": d.get("content") or ""})
        elif operacion == "RenameFile":
            salida["files"].append({**base, "operation": operacion, "from": d.get("from"), "to": d.get("to")})
        else:
            salida["files"].append({**base, "operation": operacion, "path": d.get("file")})
    red = datos.get("red") if isinstance(datos.get("red"), dict) else {}
    for protocolo in ("tcp", "udp"):
        for c in red.get(protocolo) if isinstance(red.get(protocolo), list) else ():
            if isinstance(c, dict) and isinstance(c.get("dst"), str):
                salida["network"].append({**base, "protocol": protocolo.upper(), "direction": "salida", "server": f"{c['dst']}:{c.get('dport')}"})
    for c in red.get("dns") if isinstance(red.get("dns"), list) else ():
        if isinstance(c, dict) and isinstance(c.get("request"), str):
            salida["network"].append({**base, "protocol": "DNS", "direction": "consulta", "server": c["request"]})
    return salida


def firmas_capesolo(resultados):
    """Las firmas de comportamiento de CAPEsolo ([{"nombre", "descripcion", "gravedad"}], como mucho TOPE_ENTRADAS) o [] si no hay capesolo.json legible. Solo informan:
    el veredicto no las cuenta (son de CAPE, no reglas de remAny)."""
    try:
        firmas = json.loads(_leer(resultados / INFORME_CAPESOLO)).get("firmas")
    except (OSError, ValueError, AttributeError, RecursionError):
        return []
    return [{"nombre": f["name"][:TOPE_CADENA], "descripcion": f["description"][:TOPE_CADENA], "gravedad": str(f.get("severity"))[:10]}
            for f in (firmas if isinstance(firmas, list) else [])[:TOPE_ENTRADAS]
            if isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("description"), str)]


def informe(resultados):
    """Lo que hizo la muestra según Noriben y ETW, leído como texto: None si no hay un JSON de Noriben legible; si no, un dict solo de dicts, listas, str, int y bool
    (apto para mandarse tal cual a la ventana):

    {"informe": nombre del .txt o None, "procesos": [{pid, padre, orden}], "ficheros": [{operacion, proceso, ruta}],
     "registro": [{operacion, proceso, ruta, dato}], "red": [{protocolo, direccion, proceso, servidor}], "hosts": [str], "hosts_muestra": [str],
     "totales": eventos de cada tipo que traía el JSON (todos), "de_la_muestra": cuántos eran del árbol de la muestra, "recortado": bool,
     "etw": frase sobre lo que grabó ETW (o por qué no hay nada), "fallos": cuántos procesos de la muestra se cerraron con un fallo (ver INFORME_DE_FALLO)}

    Las listas llevan solo lo de la muestra y como mucho TOPE_ENTRADAS entradas; "recortado" dice si se recortó algún texto o alguna lista.
    Con etw.json, la muestra se sigue también por las inyecciones y se suman sus intentos de red:
    - procesos: una entrada por inyección ("INYECCIÓN: hilo remoto en…": un hilo creado por un proceso del árbol en otro) y por apertura sospechosa
      ("INDICIO: abrió…": OpenProcess con permiso para inyectar, a un proceso de fuera del árbol y sin hilo remoto). Van las primeras.
    - red: {"protocolo": TCP, UDP o DNS, "direccion": "intento", "proceso": nombre, "servidor": "203.0.113.5:443 (red inalcanzable)"}.
    - hosts: los nombres DNS y las IP de esos intentos, tras los de Noriben (que son de todo el sistema).
    - hosts_muestra: lo que tocó SOLO la muestra, sin repetir: los nombres DNS y las IP (sin puerto) de sus intentos de ETW, por hora, y los servidores de red de
      Noriben que son de ella. Con los mismos topes que hosts.
    """
    # Los informes los ha podido escribir la muestra: una entrada que no es un dict, o con un campo que no es un str, se descarta; no se interpreta ni se abre nada
    try:
        noriben = sorted(resultados.glob("Noriben_*.json"))
        datos = json.loads(_leer(noriben[0])) if noriben else _de_capesolo(json.loads(_leer(resultados / INFORME_CAPESOLO)))
        eventos = {nombre: datos[clave] for nombre, clave, _ in SECCIONES}
        if not all(isinstance(lista, list) for lista in eventos.values()):  # un str o un número también tienen len(): contaría lo que no es
            return None
    except (StopIteration, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):  # RecursionError: un JSON anidado a propósito; AttributeError: un capesolo.json que no es un objeto
        return None
    etw, estado_etw = _leer_etw(resultados)

    def texto(evento, clave):  # el str de ese campo, o None si el evento no es un dict o el campo no es un str
        valor = evento.get(clave) if isinstance(evento, dict) else None
        return valor if isinstance(valor, str) else None

    # Los pid se reciclan (dentro del Espacio aislado, enseguida: se vio reutilizado el 8, y el 3900 pasó de python.exe a WmiPrvSE.exe), así que un pid no dice de qué
    # proceso se habla: hace falta también la hora. ETW trae el arranque de cada proceso: arranques[pid] son las horas (en orden) a las que arrancó ese pid, e imagenes[pid]
    # el ejecutable de cada arranque. La «instancia» de un pid a una hora es el último arranque a esa hora o antes (-inf si ETW no vio ninguno)
    arranques, imagenes = {}, {}
    for proceso in sorted(etw["procesos"], key=lambda p: p["seg"]) if etw else ():
        arranques.setdefault(proceso["pid"], []).append(proceso["seg"])
        imagenes.setdefault(proceso["pid"], []).append(proceso["imagen"])

    def instancia(pid, hora):
        # Sin hora (CAPEsolo no las da), el último arranque de ese pid durante la grabación: el de la muestra y sus hijos, que arrancaron mientras grababa ETW.
        # Con -inf, como antes del 2026-11-12, la raíz no casaba con su arranque en ETW y nada de lo que vio ETW (DNS, conexiones) contaba como de la muestra
        if hora is None:
            return arranques[pid][-1] if arranques.get(pid) else -math.inf
        i = bisect.bisect_right(arranques.get(pid, ()), hora)
        return arranques[pid][i - 1] if i else -math.inf

    def arranque_de(pid, hora):  # la instancia del proceso que Noriben vio crear a esa hora: su arranque de ETW más cercano, si hay uno a menos de MARGEN_ARRANQUE
        if hora is None:
            return instancia(pid, hora)
        lista = arranques.get(pid, ())
        i = bisect.bisect_left(lista, hora)
        cerca = [a for a in lista[max(i - 1, 0):i + 1] if abs(a - hora) <= MARGEN_ARRANQUE]  # solo los dos vecinos: recorrer la lista sería cuadrático con un informe hostil
        return min(cerca, key=lambda a: abs(a - hora)) if cerca else instancia(pid, hora)

    # El árbol de la muestra: sus raíces son los procesos cuya orden lleva su carpeta (la crea lanza-muestra.cmd), y de ahí todo lo que crearon, según Noriben y según
    # ETW (a Procmon se le escapan procesos). Sus nodos son instancias, (pid, arranque), no pids: un pid que Windows dé después a otro proceso no es de la muestra.
    # arbol: pid → {arranque: desde cuándo (segundos) cuenta lo que hizo; -inf si desde que arrancó, y un proceso al que se inyectó, desde que se le inyectó}
    # Procmon apunta el CreateProcess unos ms antes o después del arranque que ve ETW (2026-11-27: de 4 ms antes a 82 ms después). Con «el último arranque a esa hora o
    # antes», una raíz apuntada antes caía en la instancia anterior de su pid y nada de lo que hizo la muestra contaba: 3 de 7 ejecutables del banco de juegos salían
    # «sin indicios» con 0 ficheros de la muestra. El hijo de un CreateProcess es el arranque de ETW más cercano dentro de MARGEN_ARRANQUE (arranque_de).
    # ponytail: los procesos que cree uno inyectado no entran (se podrían seguir desde su hora de inyección). El informe completo de Noriben sigue teniéndolo todo
    marcas = tuple((carpeta + "\\muestra\\").lower() for carpeta in (INVITADO_TRABAJO, INVITADO_TRABAJO_ANTES)) + (() if noriben else (RAIZ_CAPESOLO,))
    arbol, hijos, raices, pendientes = {}, {}, set(), []  # hijos: instancia del padre → las de sus hijos
    informes_de_fallo, fallos = set(), set()  # los WerFault que Windows lanzó por el fallo de su padre (INFORME_DE_FALLO) y los procesos del árbol que se cerraron así

    def incluir(pid, arranque, desde):  # mete la instancia en el árbol, con la hora más temprana que se le conozca; True si era nueva
        instancias = arbol.setdefault(pid, {})
        nueva = arranque not in instancias
        instancias[arranque] = min(desde, instancias.get(arranque, desde))
        return nueva

    for evento in eventos["procesos"]:
        padre, hijo, orden = texto(evento, "pid"), texto(evento, "child_pid"), texto(evento, "cmdline")
        if None not in (padre, hijo, orden):
            hora = _segundos(texto(evento, "timestamp"))  # la del CreateProcess de Noriben
            nodo = (hijo, arranque_de(hijo, hora))
            hijos.setdefault((padre, instancia(padre, hora)), []).append(nodo)
            fallo = INFORME_DE_FALLO.match(orden)
            if fallo and fallo[1] == padre:
                informes_de_fallo.add(nodo)
            if any(marca in orden.lower() for marca in marcas):
                raices.add(hijo)
                if incluir(*nodo, -math.inf):
                    pendientes.append(nodo)
    for proceso in etw["procesos"] if etw else ():  # el arranque de ETW
        hijos.setdefault((proceso["padre"], instancia(proceso["padre"], proceso["seg"])), []).append((proceso["pid"], proceso["seg"]))
    while pendientes:  # recorrido desde las raíces; «repetir hasta que no cambie» sería cuadrático con un informe hecho a propósito
        cerrado = pendientes.pop()
        for nodo in hijos.get(cerrado, ()):
            if nodo in informes_de_fallo:  # no entra en el árbol (lo que haga no es de la muestra), salvo que después le inyecten
                fallos.add(cerrado)
            elif incluir(*nodo, -math.inf):
                pendientes.append(nodo)
    nacidos = set(arbol)  # los pids que tuvieron un proceso del árbol de procesos (aún sin inyecciones)

    def pertenece(pid, hora):  # ¿lo que hizo `pid` a esa hora (segundos desde medianoche, o None) es de la muestra?
        instancias = arbol.get(pid)
        if instancias is None:
            return False
        if hora is None:  # sin hora no se sabe de qué instancia es: solo vale si el pid tuvo un proceso del árbol de procesos (uno inyectado cuenta desde su hora)
            return pid in nacidos
        return instancias.get(instancia(pid, hora), math.inf) <= hora

    # Lo de ETW
    hallazgos, intentos, hosts_etw, adicionales = [], [], [], {}  # intentos: (hora, entrada de «red», host) de lo que intentó la muestra según ETW
    if etw:
        # ETW solo trae pids; los nombres salen de su arranque de procesos y, si el pid no arrancó durante la grabación, de lo que Noriben vio hacer a ese pid
        de_noriben = {}  # pid → [(hora, proceso)] por hora
        for lista in eventos.values():
            for evento in lista:
                pid, proceso = texto(evento, "pid"), texto(evento, "process")
                if pid is not None and proceso is not None:
                    hora = _segundos(texto(evento, "timestamp"))
                    de_noriben.setdefault(pid, []).append((-math.inf if hora is None else hora, proceso))
        for lista in de_noriben.values():
            lista.sort(key=lambda visto: visto[0])

        def ejecutable(pid, hora):  # el ejecutable de ese pid a esa hora: el del último arranque a esa hora o antes; si no, lo que Noriben le vio hacer; si no, None
            i = bisect.bisect_right(arranques.get(pid, ()), hora)
            if i:
                return imagenes[pid][i - 1]
            visto = de_noriben.get(pid)  # el último a esa hora o antes, y si Noriben solo lo vio después, el primero
            return visto[max(bisect.bisect_right(visto, hora, key=lambda v: v[0]) - 1, 0)][1] if visto else None

        def quien(pid, hora):
            return ejecutable(pid, hora) or "desconocido"

        # Inyecciones: cada hilo remoto de un proceso del árbol (a la hora en que ya lo era) en otro. Si el destino no estaba en el árbol, entra desde esa hora y,
        # como puede inyectar a su vez, se mira por hora: quien inyecta ya estaba en el árbol cuando lo hace, así que un encadenamiento (A a B, B a C) se resuelve en
        # una sola vuelta y sin «repetir hasta que no cambie», que con un etw.json hecho a propósito sería cuadrático
        vistos = set()
        for hilo in sorted(etw["hilos_remotos"], key=lambda h: h["seg"]):
            creador, destino, seg = hilo["pid"], hilo["destino"], hilo["seg"]
            if creador == destino or not pertenece(creador, seg):
                continue
            if (creador, destino) not in vistos:  # una entrada por pareja, aunque sea contra un hijo de la muestra (lo típico: crear el proceso e inyectarle)
                vistos.add((creador, destino))
                hallazgos.append({"pid": destino, "padre": quien(creador, seg), "orden": (
                    f"INYECCIÓN: hilo remoto en {quien(destino, seg)} (pid {destino}) desde {quien(creador, seg)} (pid {creador}), inicio {hilo['inicio']}")})
            if not pertenece(destino, seg):
                incluir(destino, instancia(destino, seg), seg)
        # Indicios: abrir un proceso de fuera del árbol con permiso para inyectar y no llegar a crearle un hilo (y no entra en el árbol)
        abiertos = {}  # (origen, destino) → (permisos, la primera hora)
        for acceso in etw["accesos"]:
            origen, destino, seg = acceso["pid"], acceso["destino"], acceso["seg"]
            if origen != destino and destino not in arbol and any(acceso["permisos"] & bit for bit, _ in PERMISOS_INYECCION) and pertenece(origen, seg):
                permisos, primera = abiertos.get((origen, destino), (0, seg))
                abiertos[(origen, destino)] = (permisos | acceso["permisos"], min(primera, seg))
        for (origen, destino), (permisos, seg) in abiertos.items():
            permiso = ", ".join(palabras for bit, palabras in PERMISOS_INYECCION if permisos & bit)
            hallazgos.append({"pid": destino, "padre": quien(origen, seg), "orden": f"INDICIO: abrió {quien(destino, seg)} (pid {destino}) con permiso de {permiso} ({permisos:#x})"})
        # Los intentos de red del árbol, por hora
        for conexion in etw["red"]:
            if pertenece(conexion["pid"], conexion["seg"]):
                resultado = f" ({_estado(conexion['estado'])})" if conexion["estado"] else ""
                intentos.append((conexion["seg"], {"protocolo": conexion["protocolo"], "direccion": "intento", "proceso": ejecutable(conexion["pid"], conexion["seg"]) or f"pid {conexion['pid']}",
                                                   "servidor": conexion["direccion"] + resultado}, _ip(conexion["direccion"])))
                hosts_etw.append(_ip(conexion["direccion"]))
        for consulta in etw["dns"]:
            if pertenece(consulta["pid"], consulta["seg"]):
                resultado = f" ({_estado(consulta['estado'])})" if consulta["estado"] else ""
                intentos.append((consulta["seg"], {"protocolo": "DNS", "direccion": "intento", "proceso": ejecutable(consulta["pid"], consulta["seg"]) or f"pid {consulta['pid']}",
                                                   "servidor": f"{consulta['nombre']} ({TIPOS_DNS.get(consulta['tipo'], 'tipo ' + consulta['tipo'])}){resultado}"}, consulta["nombre"]))
                hosts_etw.append(consulta["nombre"])
        intentos.sort(key=lambda intento: intento[0])
        # En los totales entra todo lo que vio ETW de cada tipo (de todo el sistema), igual que todos los eventos de Noriben
        adicionales = {"procesos": len(etw["hilos_remotos"]) + len(etw["accesos"]), "red": len(etw["red"]) + len(etw["dns"])}
    extras = {"procesos": hallazgos, "red": [intento for _, intento, _ in intentos]}  # lo que no viene de Noriben, con los campos de remAny
    hosts_noriben = []  # los servidores de red de Noriben que son de la muestra (los apunta propios)

    def propios(nombre, campos):  # los eventos de Noriben de la muestra, con los campos de remAny
        for evento in eventos[nombre]:
            pid = texto(evento, "pid")  # el de quien hizo el evento; en procesos, el padre: se quedan también los que crean las raíces
            if pid is None or not (pertenece(pid, _segundos(texto(evento, "timestamp"))) or (nombre == "procesos" and texto(evento, "child_pid") in raices)):
                continue
            valores = {campo: evento.get(origen, "" if campo == "dato" else None) for campo, origen in campos.items()}  # data solo lo trae RegSetValue
            if nombre == "ficheros" and "path" not in evento and texto(evento, "from") is not None and texto(evento, "to") is not None:
                valores["ruta"] = f"{evento['from']} => {evento['to']}"  # RenameFile trae from y to, no path
            if all(isinstance(valor, str) for valor in valores.values()):
                if nombre == "red":
                    hosts_noriben.append(_ip(valores["servidor"]))
                yield valores

    salida = {"informe": None, "totales": {}, "de_la_muestra": {}, "recortado": bool(etw and etw["recortado"]), "etw": estado_etw}
    for nombre, _, campos in SECCIONES:
        entradas, cuenta = [], 0
        for valores in itertools.chain(extras.get(nombre, ()), propios(nombre, campos)):
            cuenta += 1
            if len(entradas) < TOPE_ENTRADAS:
                entradas.append({campo: valor[:TOPE_CADENA] for campo, valor in valores.items()})
                salida["recortado"] |= entradas[-1] != valores
        salida[nombre] = entradas
        salida["totales"][nombre] = len(eventos[nombre]) + adicionales.get(nombre, 0)
        salida["de_la_muestra"][nombre] = cuenta
        salida["recortado"] |= cuenta > len(entradas)

    # unique_hosts no lleva pid: son los de todo el sistema, no solo los de la muestra. Detrás, los nombres e IP de los intentos de la muestra que vio ETW
    hosts = datos.get("unique_hosts")
    hosts = [host for host in hosts if isinstance(host, str)] if isinstance(hosts, list) else []
    conocidos = set(hosts)
    hosts += [host for host in dict.fromkeys(hosts_etw) if host and host not in conocidos]
    salida["hosts"] = [host[:TOPE_CADENA] for host in hosts[:TOPE_ENTRADAS]]
    salida["recortado"] |= len(hosts) > TOPE_ENTRADAS or salida["hosts"] != hosts[:TOPE_ENTRADAS]
    # FakeNet-NG solo está en la VM: añade las consultas DNS y las peticiones HTTP que sí llegaron a su red falsa.
    dns_f, http_f, hosts_f, urls_f, recortado_f = _fakenet(resultados, set(arbol))
    salida["fakenet"] = {"dns": dns_f, "http": http_f}
    salida["urls_muestra"] = list(dict.fromkeys(url[:TOPE_CADENA] for url in urls_f))[:TOPE_ENTRADAS]
    salida["recortado"] |= recortado_f or len(urls_f) > TOPE_ENTRADAS
    # hosts_muestra: solo los de la muestra, sin repetir y en orden: los intentos de ETW por hora, los servidores de Noriben y los de FakeNet.
    tocados = [host for host in [*(host for _, _, host in intentos), *hosts_noriben, *hosts_f] if host and not ruido_del_montaje(host)]
    muestra = list(dict.fromkeys(host[:TOPE_CADENA] for host in tocados))
    salida["hosts_muestra"] = muestra[:TOPE_ENTRADAS]
    salida["recortado"] |= len(muestra) > TOPE_ENTRADAS or any(len(host) > TOPE_CADENA for host in tocados)
    informe_txt = next(iter(sorted(resultados.glob("Noriben_*.txt"))), None)
    salida["informe"] = informe_txt.name if informe_txt else None if noriben else INFORME_CAPESOLO
    salida["firmas_capesolo"] = [] if noriben else firmas_capesolo(resultados)  # para las reglas CAPE-* del veredicto (2026-11-12)
    salida["fallos"] = len(fallos)  # el veredicto lo cuenta en lo no comprobado: quien se cierra solo puede no haber llegado a hacer nada (2026-11-13)
    return salida
