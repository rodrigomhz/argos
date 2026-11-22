"""Corre DENTRO del Espacio aislado de Windows (o de una VM): descomprime la muestra (o, sin contraseña, la copia tal cual), la ejecuta con Noriben y Process Monitor
y deja en la carpeta de resultados los registros de Noriben, un etw.json con lo que vio ETW (intentos de red e inyecciones) y un fin.json con el estado.

Uso: python analiza.py <carpeta de entrada> <carpeta de resultados>

Lo lanza remany/dinamico.py desde el anfitrión, pero no depende de él ni de ningún otro módulo de remAny: solo la biblioteca estándar y
pyzipper, que viene en la carpeta de herramientas. Por eso vale igual para el Espacio aislado que para la VM de VMware (otro lanzador,
mismo script). La carpeta de entrada lleva config.json y el zip CIFRADO (solo lectura); la de resultados es lo único que sale hacia fuera.

ETW (el seguimiento de eventos que trae Windows) graba lo que Process Monitor no ve con la red apagada: las consultas DNS y los intentos de conexión
(medido: solo ETW los ve, aunque fallen al instante), y los hilos remotos y las aperturas de procesos que delatan una inyección.
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime
from pathlib import Path

# Lo único que se copia a resultados: los registros de texto de Noriben (y etw.json, que se escribe aparte). Nunca el .pml (el binario de Procmon), ni el .etl, ni la muestra, ni nada que ella suelte
# ponytail: el CSV de Procmon pesó 6,6 MB en 50 s de una máquina sin hacer nada; con una muestra ruidosa serán cientos. Sin tope: mejorar con uno de tamaño al copiar
REGISTROS = ("Noriben_*.txt", "Noriben_*.csv", "Noriben_*.json", "Noriben_*.log")
ARRANQUE_PROCMON = 20  # s que se suman a la cuenta de Noriben: Procmon tarda en empezar a grabar (medido ~6 s en el Espacio aislado)
MARGEN_NORIBEN = 240  # s por encima de esa cuenta: pararlo, convertir el PML a CSV y analizarlo
# Lo que se hace con cada clave de config.json (si falta o no es de ese tipo, se dice antes de empezar y no a mitad de la ejecución).
# clave puede ser null: la muestra no es un zip con contraseña y se copia tal cual en vez de descomprimirse
CLAVES = {"muestra": str, "clave": (str, type(None)), "tiempo": int, "herramientas": str, "trabajo": str, "desechable": bool}
# «argumentos» (opcional, rama B): lo que se pasa a la muestra al lanzarla, p. ej. el modo silencioso de un instalador. Va dentro de un .cmd, así que solo se
# admiten opciones sencillas («/VERYSILENT», «-s»): nada que cmd pueda interpretar
ARGUMENTO = re.compile(r"[/-][A-Za-z0-9_-]{1,40}")
MOTORES = ("noriben", "capesolo")  # «motor» (opcional, por defecto noriben): capesolo solo en la instantánea de la VM que lo tiene instalado (vm.preparar_capesolo)
# CAPEsolo (CAPESandbox/CAPEsolo, sin licencia declarada: lo baja el usuario si lo acepta) en su modo sin interfaz. Copia la muestra a su carpeta, la lanza y deja ahí report.json
CAPESOLO = Path(r"C:\Python312\Scripts\CAPEsolo.exe")
INFORME_CAPESOLO = Path(r"C:\Users\Public\CAPEsolo\analysis\report.json")
MARGEN_CAPESOLO = 600  # s por encima del tiempo pedido: CAPEsolo procesa al acabar (medido: 98 s en total con notepad.exe y 60 s)
TOPE_CAPESOLO = 2000  # entradas de cada lista que se guardan de su informe; sus llamadas a la API (calls) no se guardan: son la parte grande

# Rama B (recomponer ejecutando): con «recoger» en config.json, al acabar se guardan los ejecutables que aparecieron desde que arrancó la muestra (lo que
# soltó o instaló) en resultados\soltados.zip, CIFRADO con CLAVE_SOLTADOS: el anfitrión los lee en memoria y verifica cada uno por la firma de su fabricante,
# como la recomposición estática. Bajo Windows solo se mira Windows\Temp: el resto lo escriben Process Monitor y el propio Windows, y un instalador
# legítimo deja lo suyo en Program Files, ProgramData o el perfil del usuario
CLAVE_SOLTADOS = b"infected"
TOPE_SOLTADOS = 300  # ejecutables que se guardan como mucho
TOPE_BYTES_SOLTADOS = 1024 ** 3  # entre todos
TOPE_SOLTADO = 512 * 1024 ** 2  # cada uno
TOPE_SEGUNDOS_RECOGER = 300  # ponytail: recorrer Program Files del Espacio aislado (el del anfitrión, en solo lectura) es lo lento; sin medir

# ETW: sesión de logman con estos 4 proveedores (fichero -pf: «logman create trace» solo admite un -p) y palabra clave 0x30 en Kernel-Process (proceso e hilo)
PROVEEDORES_ETW = (
    '"Microsoft-Windows-DNS-Client" 0xFFFFFFFFFFFFFFFF 0xFF',
    '"Microsoft-Windows-Winsock-AFD" 0xFFFFFFFFFFFFFFFF 0xFF',
    '"Microsoft-Windows-Kernel-Audit-API-Calls" 0xFFFFFFFFFFFFFFFF 0xFF',
    '"Microsoft-Windows-Kernel-Process" 0x30 0xFF',
)
SESION_ETW = "remany"
SISTEMA32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"  # con ruta completa: el logman que corre no es uno que alguien dejara en la carpeta de trabajo
ETW_ESPERA = 60  # s para logman (medido: instantáneo)
ETW_ESPERA_TRACERPT = 120  # s para convertir el .etl a XML (medido: 0,23 s con 0,9 MB y <0,5 s con 9 MB)
ETW_TOPE_LISTA = 2000  # entradas de cada lista de etw.json; pasado esto, "recortado": true
ETW_TOPE_CADENA = 500  # caracteres de cada texto de etw.json: lo ha podido escribir la muestra (vía un proveedor falso)
ETW_TOPE_XML = 256 * 1024 * 1024  # un XML mayor que esto no se lee (ponytail: tampoco hay tope para el tamaño del .etl; mejorar con «logman -max»)
ETW_ACCESO = 0x2 | 0x8 | 0x20  # permisos de OpenProcess que sirven para inyectar: crear hilos, operar en la memoria y escribir en ella
NS_ETW = "{http://schemas.microsoft.com/win/2004/08/events/event}"
# FakeNet-NG (solo en la VM): su zip cifrado (herramientas\fakenet\fakenet.zip) se abre con la clave de remany/herramientas.py CLAVE_FAKENET, que no es un
# secreto (solo esconde el zip del Defender del anfitrión). Su registro y su pcap se copian a resultados: son de la red falsa, dato no fiable como lo demás
FAKENET_CLAVE = b"remany"
FAKENET_LISTO = "Capturing traffic to"  # lo que apunta su Diverter al empezar a desviar y grabar el tráfico (README de FakeNet-NG)
FAKENET_ARRANQUE = 60  # s máximos hasta que lo apunta
FAKENET_MAC_PUERTA = "02-00-00-00-00-01"  # MAC inventada (con el bit de «administrada localmente») para la puerta de enlace, que no existe: ver fijar_puerta
FAKENET_PARADA = 30  # s que se le dejan antes de matarlo: FakeNet-NG 3.5 tarda en volcar el pcap al cerrar con Ctrl-C
# Un proceso aparte manda Ctrl-C a la consola de FakeNet-NG; así el script principal no toca su propia consola (dio WinError 6)
FAKENET_CTRL_C = (
    "import ctypes, sys\n"
    "k = ctypes.windll.kernel32\n"
    "try:\n"
    "    k.FreeConsole()\n"
    "    if not k.AttachConsole(int(sys.argv[1])):\n"
    "        sys.exit(2)\n"
    "    k.SetConsoleCtrlHandler(None, True)\n"
    "    ok = bool(k.GenerateConsoleCtrlEvent(0, 0))\n"
    "    k.FreeConsole()\n"
    "    sys.exit(0 if ok else 3)\n"
    "except OSError:\n"
    "    sys.exit(4)\n"
)
HORA_ETW = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T([0-9]{2}:[0-9]{2}:[0-9]{2})\.([0-9]{7})")  # SystemTime de tracerpt: la hora local es buena (el desfase «+01:59» no)


class Fallo(Exception):
    """Algo que se sabe explicar: el texto va tal cual a fin.json."""


def marca(consola, texto):
    """Apunta en consola.txt la hora local y la fase (`[remany 15:40:08] Noriben lanzado`): para ver la próxima vez qué tarda. Nunca lanza: sin esto el análisis vale igual."""
    # Medido con el equipo cargado: 3,5 min desde que el anfitrión conectó hasta que arrancó Noriben (la noche anterior, 1 min), y no se sabía en qué se fue
    try:
        with consola.open("a", encoding="utf-8") as f:
            f.write(f"[remany {datetime.now():%H:%M:%S}] {texto}\n")
    except OSError:
        pass


def leer_config(entrada):
    config = json.loads((entrada / "config.json").read_text(encoding="utf-8"))
    for clave, tipos in CLAVES.items():
        if clave not in config or not isinstance(config[clave], tipos):  # config.get daría None a una clave que falta, y «clave» admite None
            nombres = " o ".join(t.__name__ for t in (tipos if isinstance(tipos, tuple) else (tipos,)))
            raise Fallo(f"config.json: falta «{clave}» o no es de tipo {nombres}")
    argumentos = config.get("argumentos", [])
    if not isinstance(argumentos, list) or len(argumentos) > 8 or not all(isinstance(a, str) and ARGUMENTO.fullmatch(a) for a in argumentos):
        raise Fallo("config.json: «argumentos» tiene que ser una lista de opciones sencillas (/OPCION o -opcion)")
    if config.get("motor", "noriben") not in MOTORES:
        raise Fallo(f"config.json: «motor» tiene que ser {' o '.join(MOTORES)}")
    return config


def reducir_capesolo(informe):
    """De report.json de CAPEsolo, lo que lee remAny (dinamico._de_capesolo): procesos sin sus llamadas, eventos (enhanced), red y firmas, cada lista con tope."""
    def lista(valor):
        return valor[:TOPE_CAPESOLO] if isinstance(valor, list) else []

    comportamiento = informe.get("behavior") if isinstance(informe.get("behavior"), dict) else {}
    red = informe.get("network") if isinstance(informe.get("network"), dict) else {}
    procesos = [{**{k: p.get(k) for k in ("process_id", "parent_id", "process_name", "module_path")},
                 "orden": (p.get("environ") or {}).get("CommandLine") if isinstance(p.get("environ"), dict) else None}
                for p in lista(comportamiento.get("processes")) if isinstance(p, dict)]
    return {"procesos": procesos, "eventos": lista(comportamiento.get("enhanced")), "red": {k: lista(red.get(k)) for k in ("dns", "tcp", "udp", "http")},
            "firmas": [{k: f.get(k) for k in ("name", "description", "severity")} for f in lista(informe.get("signatures")) if isinstance(f, dict)]}


def ejecutar_capesolo(muestra, tiempo, consola, resultados):
    """CAPEsolo --headless-analyze sobre la muestra; su informe reducido va a resultados\\capesolo.json y lo que escribe por consola, a capesolo-salida.txt. Devuelve su código."""
    marca(consola, "CAPEsolo lanzado")
    try:
        r = subprocess.run([str(CAPESOLO), "--headless-analyze", str(muestra), "--timeout", str(tiempo), "--enforce-timeout", "--headless-json"],
                           capture_output=True, text=True, errors="replace", timeout=tiempo + MARGEN_CAPESOLO)
        codigo, salida = r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        codigo, salida = None, f"CAPEsolo no terminó en {tiempo + MARGEN_CAPESOLO} s"
    (resultados / "capesolo-salida.txt").write_text(salida[:20000], encoding="utf-8")  # el principio: job_id y state; detrás repite el informe entero
    if INFORME_CAPESOLO.with_name("analysis.log").is_file():  # su registro (inyección, paquete): la VM vuelve a «limpia» y sin él no se sabe por qué no vio nada
        shutil.copyfile(INFORME_CAPESOLO.with_name("analysis.log"), resultados / "capesolo-analysis.log")
    if INFORME_CAPESOLO.is_file():
        reducido = reducir_capesolo(json.loads(INFORME_CAPESOLO.read_text(encoding="utf-8", errors="replace")))
        (resultados / "capesolo.json").write_text(json.dumps(reducido, ensure_ascii=False), encoding="utf-8")
        # Sin ningún proceso, su monitor no se enganchó a la muestra (2026-11-12, con dos instaladores): el informe no dice qué hizo y no vale como «sin indicios»
        if codigo == 0 and not reducido["procesos"]:
            raise Fallo("CAPEsolo no vio ningún proceso de la muestra: su monitor no se enganchó y su informe no dice qué hizo (está en capesolo-analysis.log)")
    return codigo


def aceptar_eula():
    """Process Monitor no arranca sin aceptar la licencia de Sysinternals (Noriben no pasa /AcceptEula): se anota en el registro de ESTA máquina."""
    import winreg  # solo en Windows

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Sysinternals\Process Monitor") as clave:
        winreg.SetValueEx(clave, "EulaAccepted", 0, winreg.REG_DWORD, 1)


def raices_soltados():
    """Las carpetas donde se busca lo soltado: el perfil, Public, ProgramData, Program Files (las dos) y Windows\\Temp."""
    entorno = os.environ
    raices = [entorno.get(n) for n in ("USERPROFILE", "PUBLIC", "ProgramData", "ProgramFiles", "ProgramFiles(x86)")]
    raices.append(str(Path(entorno.get("SystemRoot", r"C:\Windows")) / "Temp"))
    return [Path(r) for r in dict.fromkeys(raices) if r]


def copia_de_windows(nombre, contenido, sistema=None):
    """True si `contenido` es idéntico al fichero del mismo nombre en System32 o SysWOW64: una copia de Windows que la muestra dejó junto a sí (para cargar
    la suya en su lugar, p. ej.). Está firmada por Microsoft y saldría «verificada», pero no es ningún programa recuperado."""
    raiz = Path(sistema or os.environ.get("SystemRoot", r"C:\Windows"))
    for carpeta in ("System32", "SysWOW64"):
        original = raiz / carpeta / nombre
        try:
            if original.stat().st_size == len(contenido) and original.read_bytes() == contenido:
                return True
        except OSError:
            continue
    return False


def recoger_soltados(inicio, excluir, ignorar, resultados, raices=None, sistema=None):
    """Guarda en resultados\\soltados.zip (AES, CLAVE_SOLTADOS) los ejecutables (MZ) creados o cambiados desde `inicio` (time.time()) bajo `raices`, sin
    entrar en las carpetas de `excluir` (las de remAny y sus herramientas) y sin los de huella en `ignorar` (la muestra misma). Dentro del zip, cada uno va
    con su ruta sin la unidad. Se escribe aparte y se renombra: el anfitrión nunca lee uno a medias. Devuelve cuántos guardó."""
    import pyzipper  # en la carpeta de herramientas, como para el zip de la muestra

    fuera = [os.path.normcase(str(e)) for e in excluir]
    vistos, total, guardados = set(ignorar), 0, 0
    limite = time.monotonic() + TOPE_SEGUNDOS_RECOGER
    temporal = resultados / "soltados.zip.tmp"
    with pyzipper.AESZipFile(temporal, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(CLAVE_SOLTADOS)
        for raiz in raices if raices is not None else raices_soltados():
            for carpeta, subcarpetas, ficheros in os.walk(raiz):
                actual = os.path.normcase(carpeta)
                if any(actual == f or actual.startswith(f + os.sep) for f in fuera) or time.monotonic() > limite or guardados >= TOPE_SOLTADOS:
                    subcarpetas.clear()
                    continue
                for nombre in ficheros:
                    ruta = Path(carpeta) / nombre
                    try:
                        datos = ruta.stat()
                        if max(datos.st_ctime, datos.st_mtime) < inicio or not 64 <= datos.st_size <= TOPE_SOLTADO:
                            continue
                        with ruta.open("rb") as f:
                            if f.read(2) != b"MZ":
                                continue
                            contenido = b"MZ" + f.read()
                    except OSError:  # Defender lo borró, o está abierto en exclusiva
                        continue
                    huella = hashlib.sha256(contenido).hexdigest()
                    if huella in vistos or total + len(contenido) > TOPE_BYTES_SOLTADOS or guardados >= TOPE_SOLTADOS or copia_de_windows(nombre, contenido, sistema):
                        continue
                    vistos.add(huella)
                    total += len(contenido)
                    guardados += 1
                    z.writestr(ruta.as_posix().split(":", 1)[-1].lstrip("/"), contenido)
    os.replace(temporal, resultados / "soltados.zip")
    return guardados


def descomprimir(zip_cifrado, clave, destino):
    """Extrae el zip de la muestra (AES o ZipCrypto) a destino y devuelve la ruta de su único fichero."""
    import pyzipper

    try:
        with pyzipper.AESZipFile(zip_cifrado) as z:
            z.extractall(destino, pwd=clave.encode())  # extractall quita las rutas con «..» o unidad: un nombre del atacante no sale de destino
    except RuntimeError:  # pyzipper lo lanza con la contraseña mala o vacía
        raise Fallo("contraseña incorrecta") from None
    except pyzipper.BadZipFile:  # ojo: no es zipfile.BadZipFile, pyzipper lleva su propia copia
        raise Fallo("el fichero no es un zip válido o está roto") from None
    # ponytail: un zip de un solo fichero. Con varios (exe + dll) habría que elegir cuál se ejecuta; llegará con el análisis de los resultados
    ficheros = [f for f in destino.rglob("*") if f.is_file()]
    if len(ficheros) != 1:
        raise Fallo(f"el zip debe llevar un solo fichero y trae {len(ficheros)}")
    return ficheros[0]


def copiar_muestra(fichero, destino):
    """Sin contraseña la muestra no es un zip cifrado, sino el fichero suelto: se copia tal cual a destino y devuelve su ruta."""
    destino.mkdir(parents=True, exist_ok=True)
    return Path(shutil.copyfile(fichero, destino / fichero.name))  # con su nombre: su extensión decide cómo la abre Windows


def escribir_lanzador(trabajo, procmon, muestra, argumentos=()):
    """Un .cmd que espera a que Process Monitor esté grabando y solo entonces lanza la muestra; es lo que se le da a Noriben en --cmd."""
    # Noriben lanza la muestra 3 s después de arrancar Procmon, y Procmon tarda más en empezar a grabar (medido en el Espacio aislado: ~6 s): una muestra
    # corta, como un .cmd que escribe un fichero, terminaba antes de que hubiera nada grabando y el informe salía sin ella. «procmon /WaitForIdle» espera
    # a la otra instancia, la que lanzó Noriben. De paso, el .cmd entrecomilla la ruta de la muestra, que --cmd de Noriben no admite con espacios
    ruta = trabajo / "lanza-muestra.cmd"
    # chcp 65001: cmd lee el .cmd en la página de códigos OEM y un nombre con tildes (UTF-8 aquí) saldría roto; % se duplica porque cmd lo expande
    ruta.write_bytes(f'@echo off\r\nchcp 65001 > nul\r\n"{procmon}" /WaitForIdle\r\nstart "" /wait "{str(muestra).replace("%", "%%")}"{"".join(" " + a for a in argumentos)}\r\n'.encode("utf-8"))
    # ponytail: Noriben parte --cmd con shlex sin comillas, así que la ruta de ESTE .cmd no puede llevar espacios (en el invitado es C:\remany-trabajo\...)
    if " " in str(ruta):
        raise Fallo(f"la carpeta de trabajo lleva espacios y Noriben no los admite: {trabajo}")
    return ruta


def ejecutar_noriben(herramientas, muestra, tiempo, trabajo, salida, argumentos=()):
    """Noriben lanza la muestra y deja a Process Monitor grabando; escribe sus informes en salida. Devuelve su código de salida."""
    noriben = next((herramientas / "noriben").rglob("Noriben.py"), None)
    procmon = next((herramientas / "procmon").rglob("Procmon.exe"), None)
    if noriben is None or procmon is None:
        raise Fallo("faltan Noriben o Process Monitor en la carpeta de herramientas")
    salida.mkdir()  # Noriben solo crea una carpeta de profundidad: la padre (trabajo) ya existe
    lanzador = escribir_lanzador(trabajo, procmon, muestra, argumentos)
    marca(trabajo / "consola.txt", "Noriben lanzado")
    # La cuenta de Noriben empieza antes de que Procmon grabe: se le suma ARRANQUE_PROCMON para que la muestra tenga sus `tiempo` segundos
    espera = tiempo + ARRANQUE_PROCMON
    # Noriben busca Procmon.exe en el PATH y junto a sí mismo; -X utf8 (y no PYTHONUTF8, que -I ignora) para que imprimir el nombre de la muestra no lo tumbe
    entorno = {**os.environ, "PATH": str(procmon.parent) + os.pathsep + os.environ.get("PATH", "")}
    orden = [sys.executable, "-I", "-X", "utf8", str(noriben), "--cmd", str(lanzador), "--timeout", str(espera), "--output", str(salida), "--headless", "--json"]
    with (trabajo / "consola.txt").open("ab") as consola:  # ab: delante lleva ya las marcas de hora
        try:
            return subprocess.run(orden, cwd=trabajo, env=entorno, stdout=consola, stderr=subprocess.STDOUT, timeout=espera + MARGEN_NORIBEN).returncode
        except subprocess.TimeoutExpired:
            raise Fallo(f"Noriben no terminó en {espera + MARGEN_NORIBEN} s") from None


def ejecutar_etw(orden, espera=ETW_ESPERA, cwd=None):
    """Corre logman o tracerpt y devuelve lo que escribió (en una línea). Fallo, con lo que dijo, si no arranca, tarda más de `espera` s o termina con un código distinto de 0."""
    programa = Path(orden[0]).stem
    try:
        r = subprocess.run(orden, capture_output=True, stdin=subprocess.DEVNULL, timeout=espera, cwd=cwd)
    except subprocess.TimeoutExpired:
        raise Fallo(f"{programa} no terminó en {espera} s") from None
    except OSError as error:
        raise Fallo(f"no se pudo lanzar {programa}: {error}") from error
    salida = " ".join((r.stdout + r.stderr).decode("oem", errors="replace").split())  # la consola de Windows escribe en la página de códigos OEM
    if r.returncode != 0:
        raise Fallo(f"{programa} terminó con código {r.returncode}: {salida[-ETW_TOPE_CADENA:]}")
    return salida


def iniciar_etw(trabajo):
    """Deja grabando la sesión ETW (en trabajo\\remany_000001.etl) antes de que corra la muestra. Devuelve None, o lo que falló: sin ETW el análisis sigue."""
    try:
        proveedores = trabajo / "proveedores-etw.txt"
        proveedores.write_text("\n".join(PROVEEDORES_ETW) + "\n", encoding="ascii")
        logman = str(SISTEMA32 / "logman.exe")
        ejecutar_etw([logman, "create", "trace", SESION_ETW, "-ow", "-o", str(trabajo / "remany.etl"), "-nb", "16", "256", "-bs", "1024", "-pf", str(proveedores)])
        ejecutar_etw([logman, "start", SESION_ETW])
    except (Fallo, OSError) as error:
        return str(error)
    return None


def leer_etw(xml):
    """El contenido de etw.json a partir del XML de tracerpt: procesos, DNS, red, accesos entre procesos e hilos remotos de TODO el sistema (no sabe cuál es la
    muestra: el anfitrión se queda con el árbol de la muestra). Las horas son las locales, «HH:MM:SS,fffffff» como las de Noriben. Todo texto sale recortado.

    {"procesos": [{pid, padre, imagen, hora}], "dns": [{pid, nombre, tipo, estado, hora}], "red": [{pid, protocolo, direccion, estado, hora}],
     "accesos": [{pid, destino, permisos, hora}], "hilos_remotos": [{pid, destino, hilo, inicio, hora}], "recortado": bool}; pid es siempre el de quien lo hizo.
    """
    tamano = xml.stat().st_size
    if tamano > ETW_TOPE_XML:
        raise Fallo(f"el XML de tracerpt es demasiado grande ({tamano} bytes)")
    datos = {"procesos": [], "dns": [], "red": [], "accesos": [], "hilos_remotos": [], "recortado": False}
    arrancados, con_hilo = set(), set()  # pids que se vieron arrancar, y los que ya tuvieron un hilo: el primero lo crea el padre y no es remoto
    esperando = {}  # consultas DNS y conexiones TCP a la espera de su resultado (otro evento)

    def poner(lista, entrada, espera=None):
        """La entrada (con sus textos recortados) en su lista y, si se da `espera`, a la espera de su resultado; None si la lista está llena."""
        if len(datos[lista]) >= ETW_TOPE_LISTA:
            datos["recortado"] = True
            return None
        entrada = {k: v[:ETW_TOPE_CADENA] for k, v in entrada.items()}
        datos[lista].append(entrada)
        if espera:
            esperando[espera] = entrada
        return entrada

    for _, evento in ET.iterparse(xml, events=("end",)):
        if evento.tag != NS_ETW + "Event":
            continue
        try:
            sistema = evento.find(NS_ETW + "System")
            proveedor = sistema.find(NS_ETW + "Provider").get("Name")
            if proveedor is None:  # la cabecera de la traza, que solo lleva el GUID
                continue
            clave = (proveedor.removeprefix("Microsoft-Windows-"), int(sistema.findtext(NS_ETW + "EventID")))
            pid = sistema.find(NS_ETW + "Execution").get("ProcessID")  # el que ejecuta; en DNS-Client es el de Dnscache y el de la consulta va en ClientPID
            m = HORA_ETW.match(sistema.find(NS_ETW + "TimeCreated").get("SystemTime"))
            hora = f"{m[1]},{m[2]}"
            d = {x.get("Name"): (x.text or "").strip() for x in evento.iter(NS_ETW + "Data")}
            if clave == ("Kernel-Process", 1):  # arranca un proceso
                arrancados.add(d["ProcessID"])
                con_hilo.discard(d["ProcessID"])  # un pid reutilizado vuelve a tener un primer hilo
                poner("procesos", {"pid": d["ProcessID"], "padre": d["ParentProcessID"], "imagen": d["ImageName"].rsplit("\\", 1)[-1], "hora": hora})
            elif clave == ("Kernel-Process", 3):  # arranca un hilo
                destino = d["ProcessID"]
                if destino in arrancados and destino not in con_hilo:
                    con_hilo.add(destino)
                elif pid not in (destino, "4"):  # ni el propio proceso ni System (pid 4)
                    poner("hilos_remotos", {"pid": pid, "destino": destino, "hilo": d["ThreadID"], "inicio": d["Win32StartAddr"], "hora": hora})
            elif clave == ("DNS-Client", 3016):  # consulta
                poner("dns", {"pid": d["ClientPID"], "nombre": d["QueryName"], "tipo": d["QueryType"], "estado": "", "hora": hora}, ("dns", d["ClientPID"], d["QueryName"], d["QueryType"]))
            elif clave == ("DNS-Client", 3018):  # resultado de la consulta a la caché
                clave_consulta = ("dns", d["ClientPID"], d["QueryName"], d["QueryType"])
                consulta = esperando.get(clave_consulta)
                if consulta is None:  # la consulta empezó antes de la traza
                    consulta = poner("dns", {"pid": d["ClientPID"], "nombre": d["QueryName"], "tipo": d["QueryType"], "estado": "", "hora": hora}, clave_consulta)
                if consulta is not None:
                    consulta["estado"] = d["Status"][:ETW_TOPE_CADENA]
                    if d["Status"] != "9701":  # 9701 = NoRecords: puede resolverse después por la red; se espera al 3020
                        esperando.pop(clave_consulta, None)
            elif clave == ("DNS-Client", 3020):  # respuesta real de la red: manda sobre el NoRecords de la caché
                nombre, tipo = d["QueryName"], d["QueryType"]
                pid_cliente = d.get("ClientPID", pid)
                estado = (d.get("Status") or d.get("QueryStatus") or "")[:ETW_TOPE_CADENA]
                consulta = esperando.pop(("dns", pid_cliente, nombre, tipo), None)
                if consulta is None:  # versiones sin ClientPID: la consulta pendiente más reciente con ese nombre y tipo
                    for pendiente in reversed(list(esperando)):
                        if pendiente[0] == "dns" and pendiente[2] == nombre and pendiente[3] == tipo:
                            consulta = esperando.pop(pendiente)
                            break
                if consulta is None:
                    consulta = poner("dns", {"pid": pid_cliente, "nombre": nombre, "tipo": tipo, "estado": "", "hora": hora})
                if consulta is not None:
                    consulta["estado"] = estado
            elif clave == ("Winsock-AFD", 1018):  # connect; la dirección es ip:puerto
                poner("red", {"pid": pid, "protocolo": "TCP", "direccion": d["Address"], "estado": "", "hora": hora}, ("tcp", pid, d["Endpoint"]))
            elif clave == ("Winsock-AFD", 1017):  # lo que devolvió ese connect
                conexion = esperando.pop(("tcp", pid, d["Endpoint"]), None)
                if conexion is not None:
                    conexion["estado"] = d["Status"][:ETW_TOPE_CADENA]
            elif clave == ("Winsock-AFD", 1007) and d["EnterExit"] == "1":  # UDP: lo que devolvió el envío
                nuevo = {"pid": pid, "protocolo": "UDP", "direccion": d["Address"], "estado": d["Status"], "hora": hora}
                # un envío deja dos eventos de salida seguidos y casi iguales (medido): el repetido no se apunta
                # ponytail: tampoco se cuentan los reintentos iguales y seguidos; mejorar con un contador
                if not (datos["red"] and all(datos["red"][-1][k] == nuevo[k][:ETW_TOPE_CADENA] for k in ("pid", "protocolo", "direccion", "estado"))):
                    poner("red", nuevo)
            elif clave == ("Kernel-Audit-API-Calls", 5):  # OpenProcess
                if int(d["DesiredAccess"]) & ETW_ACCESO and d["TargetProcessId"] != pid:
                    poner("accesos", {"pid": pid, "destino": d["TargetProcessId"], "permisos": d["DesiredAccess"], "hora": hora})
        except (AttributeError, KeyError, TypeError, ValueError):
            pass  # ponytail: un evento que no tiene la forma que se espera se salta; mejorar contándolos si alguna vez falta algo importante
        finally:
            evento.clear()
    return datos


def parar_etw(trabajo, resultados, error):
    """Para la sesión ETW, la convierte a XML y deja en resultados SOLO etw.json (ni el .etl ni el XML). `error` es lo que falló al iniciarla, o None.
    Nunca lanza por ETW: va en un finally y sin ella el análisis vale igual. Lo que salga mal queda en consola.txt y como {"error": ...} en etw.json."""
    aviso = None
    try:
        if error is None:
            try:
                ejecutar_etw([str(SISTEMA32 / "logman.exe"), "stop", SESION_ETW])
            except Fallo as fallo:
                # con permisos de administrador la muestra puede haber parado la sesión (como puede matar Procmon): el .etl solo tiene lo de antes
                aviso = f"no se pudo parar la sesión ETW (¿la paró la muestra?): faltarán eventos. {fallo}"
            etl = sorted(trabajo.glob("remany_*.etl"))
            if not etl:
                raise Fallo("logman no dejó el .etl")
            xml = trabajo / "remany.xml"
            ejecutar_etw([str(SISTEMA32 / "tracerpt.exe"), str(etl[-1]), "-o", str(xml), "-of", "XML", "-y"], ETW_ESPERA_TRACERPT, trabajo)  # cwd: tracerpt deja un summary.txt
            datos = leer_etw(xml)
            if aviso:
                datos["aviso"] = aviso[:ETW_TOPE_CADENA]
        else:
            datos = {"error": error}
    except Exception as fallo:  # noqa: BLE001 - ver el docstring
        datos = {"error": (str(fallo) if isinstance(fallo, Fallo) else f"{type(fallo).__name__}: {fallo}")[:ETW_TOPE_CADENA]}
    marca(trabajo / "consola.txt", "ETW parado y convertido" if "error" not in datos else "ETW sin datos")
    nota = datos.get("error") or datos.get("aviso")
    if nota:
        with (trabajo / "consola.txt").open("a", encoding="utf-8") as consola:
            consola.write(f"\n[remany] ETW: {nota}\n")
    (resultados / "etw.json").write_text(json.dumps(datos), encoding="utf-8")


def fijar_puerta():
    """Entrada ARP fija para la puerta de enlace de la ruta por defecto. En el segmento aislado nadie la contesta y, sin eso, lo que va a una IP de fuera no llega
    a salir: FakeNet-NG apuntaba «Failed calling GetBestInterface» e ICMP «host inalcanzable», y no veía ni una petición; con ella, sí (medido en la VM el
    2026-11-03). Devuelve lo que pasó, para consola.txt; nunca lanza."""
    hecho, texto = _powershell("$r = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction Stop | Select-Object -First 1; "
                               "Remove-NetNeighbor -IPAddress $r.NextHop -Confirm:$false -ErrorAction SilentlyContinue; "
                               f"New-NetNeighbor -IPAddress $r.NextHop -InterfaceIndex $r.ifIndex -LinkLayerAddress {FAKENET_MAC_PUERTA} -State Permanent -ErrorAction Stop | Out-Null; "
                               "$r.NextHop")
    return f"ARP fijo para la puerta de enlace {texto[:60]}" if hecho else f"sin ARP fijo para la puerta de enlace: {texto}"


def _powershell(orden):
    """(True, lo que escribió) o (False, el motivo, en una línea) de una orden del PowerShell de System32; nunca lanza."""
    try:
        r = subprocess.run([str(SISTEMA32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", orden],
                           capture_output=True, text=True, errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, str(error)
    if r.returncode != 0:
        return False, " ".join((r.stderr or r.stdout).split())[:200]
    return True, r.stdout.strip()


def iniciar_fakenet(herramientas, trabajo):
    """Abre el zip cifrado de FakeNet-NG en trabajo\\fakenet y lo arranca en segundo plano. Vuelve con el proceso cuando ya desvía el tráfico; Fallo si no."""
    import pyzipper  # en la carpeta de herramientas, como para el zip de la muestra

    carpeta = trabajo / "fakenet"
    try:
        with pyzipper.AESZipFile(herramientas / "fakenet" / "fakenet.zip") as cifrado:
            cifrado.setpassword(FAKENET_CLAVE)
            interior = cifrado.read(cifrado.namelist()[0])
        with zipfile.ZipFile(io.BytesIO(interior)) as z:
            z.extractall(carpeta)  # el zip de la release fijada: su huella se comprobó al bajarlo
        exe = next(carpeta.rglob("fakenet.exe"))
    except (OSError, RuntimeError, ValueError, IndexError, StopIteration, zipfile.BadZipFile, pyzipper.BadZipFile) as error:
        raise Fallo(f"no se pudo abrir FakeNet-NG: {error}") from error
    registro = trabajo / "fakenet.log"
    flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    proceso = subprocess.Popen([str(exe), "-l", str(registro)], cwd=exe.parent,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
    if flags:
        proceso._consola_fakenet = True
    limite = time.monotonic() + FAKENET_ARRANQUE
    while time.monotonic() < limite:
        if proceso.poll() is not None:
            raise Fallo(f"FakeNet-NG se cerró al arrancar (código {proceso.returncode}): {ultima_linea(registro)}")
        if registro.is_file() and FAKENET_LISTO in registro.read_text(encoding="utf-8", errors="replace"):
            return proceso
        time.sleep(1)
    matar(proceso)
    raise Fallo(f"FakeNet-NG no empezó a desviar el tráfico en {FAKENET_ARRANQUE} s: {ultima_linea(registro)}")



def parar_fakenet(proceso, trabajo, resultados):
    """Para FakeNet-NG (3.5 no tiene fichero de parada: se cierra con Ctrl-C), copia a resultados su registro y el pcap y devuelve lo que pasó, para consola.txt."""
    como = "FakeNet-NG parado a la fuerza (el pcap puede estar a medias)"
    try:
        if getattr(proceso, "_consola_fakenet", False) and subprocess.run(
            [sys.executable, "-I", "-c", FAKENET_CTRL_C, str(proceso.pid)], capture_output=True, timeout=15
        ).returncode == 0:
            try:
                proceso.wait(timeout=FAKENET_PARADA)
                como = "FakeNet-NG parado"
            except subprocess.TimeoutExpired:
                matar(proceso)
        else:
            matar(proceso)
    except (OSError, subprocess.TimeoutExpired):
        matar(proceso)
    for fichero in (trabajo / "fakenet.log", *(trabajo / "fakenet").rglob("packets_*.pcap")):
        if fichero.is_file():
            shutil.copyfile(fichero, resultados / fichero.name)
    return como


def matar(proceso):
    # /T: fakenet.exe es un lanzador de PyInstaller que arranca al programa de verdad como hijo
    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proceso.pid)], capture_output=True, check=False)


def ultima_linea(fichero):
    """La última línea de un registro de texto (sin las marcas de hora de remAny), o «» si no existe."""
    if not fichero.is_file():
        return ""
    lineas = [linea for linea in fichero.read_text(encoding="utf-8", errors="replace").strip().splitlines() if not linea.startswith("[remany ")]  # sin nuestras marcas de hora
    return " ".join(lineas[-1:])


def analizar(config, entrada, resultados):
    herramientas, trabajo = Path(config["herramientas"]), Path(config["trabajo"])
    consola = trabajo / "consola.txt"
    sys.path.insert(0, str(herramientas / "python" / "Lib" / "site-packages"))  # pyzipper y Cryptodome, copiados ahí por «remany actualiza»
    trabajo.mkdir(parents=True, exist_ok=True)
    marca(consola, "config leída")
    if config["desechable"]:
        aceptar_eula()
    if config["clave"] is None:
        muestra = copiar_muestra(entrada / config["muestra"], trabajo / "muestra")
    else:
        muestra = descomprimir(entrada / config["muestra"], config["clave"], trabajo / "muestra")
    marca(consola, "muestra preparada")
    salida = trabajo / "salida"
    # FakeNet-NG solo si lo pide el lanzador (la VM, que tiene la tarjeta del segmento aislado) en una máquina desechable: cambia la red de toda la máquina.
    # Si no arranca, el análisis sigue como sin él: la muestra no recibe respuestas, y el motivo queda en consola.txt
    fakenet = None
    capesolo = config.get("motor", "noriben") == "capesolo"
    motor = "CAPEsolo" if capesolo else "Noriben"
    if config["desechable"] and config.get("red_falsa") is True:
        marca(consola, fijar_puerta())
        try:
            fakenet = iniciar_fakenet(herramientas, trabajo)
            marca(consola, "FakeNet-NG iniciado")
        except Fallo as error:
            marca(consola, f"FakeNet-NG no iniciado: {error}")
    # Como el EULA de Procmon y el apagado, la sesión ETW (de toda la máquina) solo se abre en una máquina desechable: a mano en el anfitrión no se toca
    error_etw = iniciar_etw(trabajo) if config["desechable"] else "no se graba ETW fuera de una máquina desechable"
    marca(consola, "ETW iniciado" if error_etw is None else "ETW no iniciado")
    inicio = time.time()  # lo soltado es lo que aparezca desde aquí (recoger_soltados)
    try:
        if capesolo:  # el mismo ETW y la misma red falsa alrededor; solo cambia quién ejecuta y vigila la muestra
            codigo = ejecutar_capesolo(muestra, config["tiempo"], consola, resultados)
        else:
            codigo = ejecutar_noriben(herramientas, muestra, config["tiempo"], trabajo, salida, config.get("argumentos", []))  # apunta «Noriben lanzado» justo antes de lanzarlo
    finally:  # también si el motor falla o se cuelga: lo que haya llegado a escribir ayuda a ver qué pasó
        ultima = ultima_linea(consola)  # antes de que ETW anote nada ahí: es el motivo si el motor falló
        marca(consola, f"{motor} terminado")
        parar_etw(trabajo, resultados, error_etw)
        if fakenet:
            marca(consola, parar_fakenet(fakenet, trabajo, resultados))
        if config.get("recoger") is True:  # también si el motor falló: lo que soltara la muestra antes ya está en el disco
            try:
                with muestra.open("rb") as f:
                    propia = hashlib.file_digest(f, "sha256").hexdigest()
                n = recoger_soltados(inicio, (trabajo, herramientas, entrada, resultados, entrada.parent), {propia}, resultados)
                marca(consola, f"recogidos {n} ejecutables soltados")
            except Exception as error:  # sin lo soltado el análisis vale igual: se dice y se sigue
                marca(consola, f"no se pudo recoger lo soltado: {type(error).__name__}: {error}")
        copiar_registros(salida, trabajo / "consola.txt", resultados)
    if codigo != 0:
        raise Fallo(f"{motor} terminó con código {codigo}: {ultima}")
    if capesolo:
        if not (resultados / "capesolo.json").is_file():
            raise Fallo("CAPEsolo terminó sin dejar su informe (report.json)")
        return
    if not list(resultados.glob("Noriben_*.txt")):
        raise Fallo("Noriben terminó sin dejar su informe de texto")


def copiar_registros(salida, consola, resultados):
    """Copia a resultados los informes de Noriben (REGISTROS) y su salida por consola; solo ficheros normales, y por nombre."""
    if consola.is_file():
        shutil.copyfile(consola, resultados / consola.name)
    for patron in REGISTROS:
        for fichero in salida.glob(patron):
            if fichero.is_file():
                shutil.copyfile(fichero, resultados / fichero.name)


def escribir_fin(resultados, estado, motivo):
    """fin.json es lo último que se escribe: el anfitrión espera a que exista. Se escribe aparte y se renombra para que no lo lea a medias."""
    temporal = resultados / "fin.json.tmp"
    temporal.write_text(json.dumps({"estado": estado, "motivo": motivo}), encoding="utf-8")
    os.replace(temporal, resultados / "fin.json")


def apagar():
    subprocess.run(["shutdown", "/s", "/t", "0"], check=False)


def main(entrada, resultados):
    entrada, resultados = Path(entrada), Path(resultados)
    apagar_al_final = False
    try:
        config = leer_config(entrada)
        # «apagar» (opcional): la VM de VMware manda false, porque sus resultados salen copiándolos con vmrun antes de volver a su instantánea
        apagar_al_final = config["desechable"] and config.get("apagar", True) is True
        analizar(config, entrada, resultados)
        estado, motivo = "ok", ""
    except Fallo as error:
        estado, motivo = "error", str(error)
    except Exception as error:  # lo no previsto también se cuenta: el anfitrión lo lee en fin.json en vez de esperar al tiempo máximo
        estado, motivo = "error", f"{type(error).__name__}: {error}"
    if (resultados / "consola.txt").is_file():  # solo si Noriben llegó a correr: si no, resultados lleva solo fin.json
        marca(resultados / "consola.txt", "fin")  # en la copia de resultados, que se hizo antes: así se ve lo que tardó copiar
    escribir_fin(resultados, estado, motivo)
    # Solo se apaga una máquina que el lanzador declaró desechable: ejecutado a mano en el anfitrión, esto no lo apaga
    if apagar_al_final:
        apagar()
    return 0 if estado == "ok" else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("uso: analiza.py <carpeta de entrada> <carpeta de resultados>")
    sys.exit(main(*sys.argv[1:]))




