"""Abrir un instalador (NSIS, autoextraíble de 7-Zip, WinRAR o zip, cabinet) con el 7-Zip instalado en el equipo, para «remany recompone --abrir».

7-Zip abre cualquier ejecutable como tipo «PE» (sus secciones) y, si reconoce dentro un instalador, encadena: «PE -> Nsis». Por eso se mira el ÚLTIMO
«Type =» de la cabecera de «7z l -slt»: solo si es uno de TIPOS el ejecutable es un instalador. Inno Setup no lo abre 7-Zip: hasta el 6.0 lo abre innoextract
(la 1.9, la última, no sabe más) y del 6.1 en adelante innounp (2026-11-23; la 2.71.4 sabe hasta el 7.1.1); los dos los baja «remany actualiza».
"""
import contextlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

import pefile

from remany import estatico, herramientas, identificacion

TIPOS = {"Nsis", "7z", "Rar", "Rar5", "Cab", "zip"}
CFB = bytes.fromhex("d0cf11e0a1b11ae1")  # un fichero compuesto de OLE: un MSI (o un documento antiguo, que 7-Zip no da como MSI)
# Sin tope fijo (2026-11-24; antes, 2 GiB y 500 ficheros puestos a ojo): lo que se saca tiene que caber en el disco de la carpeta temporal dejando HOLGURA libre, que es
# lo que de verdad rompe una bomba de descompresión, y la herramienta tiene ESPERA s más uno por cada VELOCIDAD bytes de lo que saca. Lo sacado se lee de uno en uno
HOLGURA = 2 * 1024 ** 3
ESPERA = 600  # ponytail: margen a ojo, sin medir el peor caso
VELOCIDAD = 20 * 1024 ** 2  # ponytail: 20 MB/s, por lo bajo y sin medir; un disco muy lento con un paquete enorme podría necesitar más
# «-p» a secas NO es «sin contraseña»: 7-Zip la pide por la consola y, si lo de dentro va cifrado, se queda esperando. Con una contraseña que no es la de
# nadie, uno cifrado falla en el acto (y el resto se abre igual)
SIN_CLAVE = "-premany-sin-clave"


class ErrorInstalador(Exception):
    """Es un instalador pero no se pudo abrir: el mensaje sale tal cual."""


class ContenedorCifrado(ErrorInstalador):
    """El contenedor va cifrado con su propia contraseña y no se dio, o no es esa: quien llama la puede pedir (la ventana enseña un campo)."""


def _clave_7z(clave):
    """El argumento de la contraseña para 7-Zip: la del contenedor (la que manda el atacante aparte, en el correo) o, sin ella, SIN_CLAVE. 7-Zip parte su
    línea de órdenes él mismo: con la 25.01 unas comillas en la contraseña no cuelan otra opción (probado el 2026-11-24), pero la contraseña puede llegar del
    texto de un correo (el MCP), así que no se admiten comillas dobles ni caracteres de control. Una «\\» al final con espacios llegaría doblada (las comillas
    que pone subprocess): tampoco."""
    if clave is None:
        return SIN_CLAVE
    if not clave or '"' in clave or clave.endswith("\\") or any(ord(c) < 32 for c in clave):
        raise ErrorInstalador("la contraseña del contenedor no puede ir vacía, llevar comillas dobles ni caracteres de control, ni acabar en «\\»")
    return f"-p{clave}"


def _cifrado(tipo, clave):
    if clave is None:
        return f"el contenedor ({tipo}) va cifrado con su propia contraseña, que no es la del zip de la muestra: sin ella no se puede abrir"
    return f"la contraseña del contenedor ({tipo}) no es esa"


def siete():
    """La ruta del 7z.exe instalado, o None. remAny no lo descarga: es el de https://7-zip.org (la orden de consola 7z.exe, no 7za ni 7zr, que no abren NSIS)."""
    instalado = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "7-Zip" / "7z.exe"
    return str(instalado) if instalado.is_file() else shutil.which("7z")


def _es_pe(datos):
    try:
        pefile.PE(data=datos, fast_load=True)
        return True
    except pefile.PEFormatError:
        return False


def _cabeza(datos, n):
    """Los primeros n bytes de unos bytes o de un identificacion.Grande."""
    if isinstance(datos, identificacion.Grande):
        with datos.abrir() as f:
            return f.read(n)
    return datos[:n]


def _parece_pe(cabeza):
    """Si unos bytes empiezan como un ejecutable de Windows (MZ y la firma PE donde dice su cabecera): para lo que no cabe en memoria y no se le puede dar a pefile."""
    if len(cabeza) < 64 or cabeza[:2] != b"MZ":
        return False
    pe = int.from_bytes(cabeza[60:64], "little")
    return cabeza[pe:pe + 4] == b"PE\0\0"


def _pe(datos):
    """Si unos bytes, o un identificacion.Grande, son un ejecutable de Windows."""
    return _parece_pe(_cabeza(datos, 64 * 1024)) if isinstance(datos, identificacion.Grande) else _es_pe(datos)


def _orden(*argumentos, espera=ESPERA):
    try:
        return herramientas._lanzar([siete(), *argumentos], espera)
    except subprocess.TimeoutExpired:
        raise ErrorInstalador(f"7-Zip tardó más de {espera} s") from None
    except OSError as error:  # ni arranca, o se canceló o se cerró la ventana
        raise ErrorInstalador(f"no se pudo lanzar 7-Zip: {error}") from None


def _zip_pegado(datos):
    """Lo que lleva el zip pegado al final de un ejecutable (un autoextraíble de zip, o un lanzador que lleva su carga en un zip), leído en memoria: [(ruta dentro,
    bytes)] de todos sus ficheros si lleva algún ejecutable; None si no hay zip, está cifrado, no cabe en memoria o no lleva ninguno. zipfile lee el directorio del
    final, así que es el ÚLTIMO zip pegado (7-Zip abriría el primero que encuentre, que puede ser el del propio lanzador); y no abre una bomba de ficheros que se pisan."""
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            ficheros = [i for i in z.infolist() if not i.is_dir()]
            if not ficheros or any(i.flag_bits & 1 for i in ficheros) or not identificacion.cabe_en_memoria(sum(i.file_size for i in ficheros)):
                return None
            contenido = [(i.filename, z.read(i)) for i in ficheros]
    except (zipfile.BadZipFile, NotImplementedError, OSError, EOFError, RuntimeError):  # no es un zip, o usa un método que zipfile no sabe
        return None
    return contenido if any(_es_pe(d) for _, d in contenido) else None


# La marca que deja Inno Setup en su instalador: «Inno Setup Setup Data (6.1.0)»
INNO = re.compile(rb"Inno Setup Setup Data \(([\d.]+)\)")


# Rama B (recompone --ejecutar): un instalador lanzado sin más se queda en su primera pantalla, esperando un «Siguiente» que nadie pulsa (2026-11-22: un
# ArcaneStealer de Inno Setup 6.7 en la VM solo soltó su desempaquetador). Con su modo silencioso instala solo, como en un despliegue
SILENCIOSO = {"Inno Setup": ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"], "NSIS": ["/S"]}


def silencioso(datos):
    """(tipo, argumentos) del modo silencioso si `datos` (o un identificacion.Grande: sus primeros 64 MB) es un instalador Inno Setup o NSIS que lo admite; (None,
    []) si no."""
    datos = _cabeza(datos, 64 * 1024 ** 2) if isinstance(datos, identificacion.Grande) else datos
    if INNO.search(datos):
        return "Inno Setup", SILENCIOSO["Inno Setup"]
    if b"Nullsoft Install System" in datos or b"NullsoftInst" in datos:
        return "NSIS", SILENCIOSO["NSIS"]
    return None, []


def _comprobar_disco(total, que):
    """ErrorInstalador si sacar `total` bytes no cabe en el disco de la carpeta temporal dejando HOLGURA libre."""
    libre = shutil.disk_usage(tempfile.gettempdir()).free
    if total + HOLGURA > libre:
        raise ErrorInstalador(f"lo que lleva el {que} ocuparía {total / 1024 ** 3:.1f} GB al sacarlo y en el disco de la carpeta temporal hay {libre / 1024 ** 3:.1f} GB "
                              f"libres (se dejan {HOLGURA // 1024 ** 3} GB de margen): no cabe")


@contextlib.contextmanager
def _en_disco(datos, nombre):
    """La ruta de unos bytes en el disco: la copia temporal del análisis (estatico.copia_temporal: la puerta de Defender) o, si es un identificacion.Grande que ya
    está en el disco, el propio fichero (no se escribe nada; y un instalador partido en varios .bin necesita los suyos al lado)."""
    if isinstance(datos, identificacion.Grande) and datos.ruta is not None:
        yield Path(datos.ruta)
    else:
        with estatico.copia_temporal(datos, nombre) as ruta:
            yield ruta


@contextlib.contextmanager
def _carpeta_temporal():
    """Una carpeta temporal para lo que se saca, que se borra siempre. Antes, la puerta de Defender: escribir lo de dentro en el disco es lo que haría que Windows
    lo enviase a Microsoft con el envío automático activado."""
    puerta = estatico._puerta()
    if puerta:
        raise estatico.SinCopia(puerta, estatico.motivo_puerta(puerta))
    with tempfile.TemporaryDirectory(prefix="remany-dentro-", ignore_cleanup_errors=True) as carpeta:
        yield Path(carpeta)


@contextlib.contextmanager
def _sacado(datos, nombre, tipo, orden, que):
    """Saca lo que lleva con orden(ruta, destino) → (código, salida, errores) y, mientras dura el with, da (tipo, piezas, bloqueados): piezas, [(ruta dentro,
    cargar)], con cargar() → sus bytes (o un identificacion.Grande si no caben en memoria), para leerlas de una en una; bloqueados, [rutas dentro] de lo que Defender
    borró o bloqueó al sacarlo. Cada pieza lleva un tercer dato: si es un ejecutable de Windows (por sus primeros bytes). Todo va a carpetas temporales que se borran al
    salir. que: «instalador» o «contenedor», para los mensajes."""
    with contextlib.ExitStack() as pila:
        try:
            ruta = pila.enter_context(_en_disco(datos, nombre))
            destino = pila.enter_context(_carpeta_temporal())
        except estatico.SinCopia as error:
            raise ErrorInstalador(f"no se puede comprobar si es un {que}: {error.motivo}") from None
        codigo, salida, errores = orden(ruta, destino)
        if codigo != 0:
            ultima = " ".join((errores or salida).strip().splitlines()[-1:])
            if not any(p.is_file() for p in destino.rglob("*")):
                raise ErrorInstalador(f"no se pudo sacar lo que lleva el {que} ({tipo}): código {codigo}: {ultima}")
            # Sacó algo y falló en uno (innoextract con un Inno Setup viejo, Defender que bloquea un fichero): vale lo sacado, y el tipo lo dice
            tipo = f"{tipo} (a medias: {ultima})"
        piezas, bloqueados = [], []
        for fichero in sorted(p for p in destino.rglob("*") if p.is_file()):
            dentro = fichero.relative_to(destino).as_posix()
            try:
                with fichero.open("rb") as f:  # Defender lo borró o lo bloquea nada más sacarlo: no se conserva
                    es_pe = _parece_pe(f.read(4096))
            except OSError:
                bloqueados.append(dentro)
                continue
            piezas.append((dentro, lambda fichero=fichero: identificacion.cargar(fichero), es_pe))
        yield tipo, piezas, bloqueados


def _espera_inno(ruta):
    """El tiempo de innoextract o innounp: ESPERA más lo que tardaría en sacar unas cinco veces lo que ocupa el instalador (ponytail: a ojo, sin medir)."""
    return ESPERA + 5 * os.path.getsize(ruta) // VELOCIDAD


def _innoextract(ruta, destino):
    # --silent: sin barra de progreso; -d: la carpeta de salida (innoextract ya quita «..» de las rutas)
    espera = _espera_inno(ruta)
    try:
        return herramientas._lanzar([herramientas.ruta("innoextract"), "--silent", "--extract", "-d", str(destino), "--", str(ruta)], espera)
    except subprocess.TimeoutExpired:
        raise ErrorInstalador(f"innoextract tardó más de {espera} s") from None
    except OSError as error:
        raise ErrorInstalador(f"no se pudo lanzar innoextract: {error}") from None


# Una línea del listado de «innounp -v»: «   7348848  2025-11-24 14:30     {app}\WizTree.exe»
LINEA_INNOUNP = re.compile(r"^\s*\d+\s+\d{4}-\d\d-\d\d \d\d:\d\d\s+(.+?)\s*$", re.M)
TRAMO_FUERA = re.compile(r"(^|[\\/\s])\.\.([\\/]|\s*$)", re.M)  # «..» como trozo de una ruta, en cualquier línea del listado
INNOUNP_COMUN = ["-b", "-h", "-o", "-u"]  # por lotes (no pide contraseña ni pregunta), sin cabecera ni colores, y en UTF-8


def _innounp(ruta, destino):
    """innounp abre los Inno Setup 6.1 en adelante, que innoextract 1.9 no sabe. innoextract limpia las rutas con «..»; de innounp no consta, así que primero se
    lista y, si alguna ruta se saldría de destino (con «..» o absoluta), no se saca nada. Un «..» como trozo de ruta se busca en TODA la salida, también en una línea
    con otro formato que el esperado; y un listado del que no se entiende ninguna línea tampoco se saca (2026-11-23)."""
    exe = herramientas.ruta("innounp")
    espera = _espera_inno(ruta) if os.path.exists(ruta) else ESPERA
    try:
        codigo, salida, errores = herramientas._lanzar([exe, "-v", *INNOUNP_COMUN, str(ruta)], espera)
        if codigo != 0:
            return codigo, salida, errores
        nombres = LINEA_INNOUNP.findall(salida)
        if not nombres:
            raise ErrorInstalador("no se entiende el listado de innounp: no se saca nada")
        if fuera := TRAMO_FUERA.search(salida):
            raise ErrorInstalador(f"una ruta del instalador se saldría de su carpeta ({fuera.group(0).strip()}): no se saca nada")
        for nombre in nombres:
            if ".." in re.split(r"[\\/]", nombre) or re.match(r"[a-zA-Z]:|[\\/]", nombre):
                raise ErrorInstalador(f"una ruta del instalador se saldría de su carpeta ({nombre}): no se saca nada")
        return herramientas._lanzar([exe, "-x", *INNOUNP_COMUN, "-q", "-y", f"-d{destino}", str(ruta)], espera)
    except subprocess.TimeoutExpired:
        raise ErrorInstalador(f"innounp tardó más de {espera} s") from None
    except OSError as error:
        raise ErrorInstalador(f"no se pudo lanzar innounp: {error}") from None


# Contenedores que no son un ejecutable y que 7-Zip abre: imágenes de disco (ISO, UDF, FAT, NTFS, VHD...), 7z, RAR y cabinet. Es como llega hoy mucho malware: una
# imagen con un acceso directo, una DLL y un programa legítimo que la carga. Se mira el ÚLTIMO «Type =» de «7z l», como con los instaladores
CONTENEDORES = {"Iso", "Udf", "7z", "Rar", "Rar5", "Cab", "FAT", "NTFS", "MBR", "GPT", "VHD", "VHDX", "Split", "zip"}
CIFRADO = re.compile(r"Can not open encrypted archive|Wrong password|encrypted archive", re.I)


@contextlib.contextmanager
def contenedor(datos, nombre, clave=None):
    """Mientras dura el with: (tipo, piezas, bloqueados) de TODOS los ficheros de un contenedor que abre 7-Zip (ver _sacado: se leen de uno en uno), o None si no lo
    es (un ejecutable es instalador()) o no hay 7-Zip. ErrorInstalador si lo es pero no se pudo abrir (o lo de dentro no cabe en el disco); ContenedorCifrado si va
    cifrado con su propia contraseña y no se dio `clave`, o no es esa. datos: bytes o un identificacion.Grande."""
    if _pe(datos) or siete() is None:
        yield None
        return
    contrasena = _clave_7z(clave)
    try:
        with _en_disco(datos, nombre) as ruta:
            codigo, salida, errores = _orden("l", "-slt", contrasena, "--", str(ruta))
    except estatico.SinCopia as error:
        raise ErrorInstalador(f"no se puede comprobar si es un contenedor: {error.motivo}") from None
    cabecera, _, lista = salida.partition("\n----------\n")
    tipos = re.findall(r"^Type = (.+)$", cabecera, re.M)
    # Un 7z o RAR cifrado con su propia contraseña (la que el atacante manda aparte en el correo): con la cabecera cifrada 7-Zip ni lo lista (y, con una
    # contraseña mala, tampoco); sin cifrar la cabecera, lo lista pero lo lleva «Encrypted = +». 2026-11-22: 6 de 8 7z y un RAR de MalwareBazaar, así. Sin esa
    # contraseña no se puede abrir: se pide (2026-11-24: 7 de los 34 contenedores del banco)
    if CIFRADO.search(salida + (errores or "")) or clave is None and re.search(r"^Encrypted = \+$", lista, re.M):
        raise ContenedorCifrado(_cifrado(tipos[-1] if tipos else "7z o RAR", clave))
    if codigo != 0 or not tipos or tipos[-1] not in CONTENEDORES:
        yield None
        return
    if "Compound" in tipos and re.search(r"^Extension = msi$", cabecera, re.M):  # 7-Zip abre el cabinet de un MSI por su cuenta: es el MSI lo que se abrió
        tipos.append("MSI")
    total = sum(int(n) for n in re.findall(r"^Size = (\d+)$", lista, re.M))
    _comprobar_disco(total, f"contenedor ({tipos[-1]})")
    espera = ESPERA + total // VELOCIDAD

    def sacar(ruta, destino):
        codigo, salida, errores = _orden("x", "-y", "-aou", contrasena, f"-o{destino}", "--", str(ruta), espera=espera)
        if codigo != 0 and CIFRADO.search(salida + (errores or "")):  # con la cabecera sin cifrar, la contraseña mala solo se ve al sacar
            raise ContenedorCifrado(_cifrado(tipos[-1], clave))
        return codigo, salida, errores
    with _sacado(datos, nombre, tipos[-1], sacar, "contenedor") as abierto:
        yield abierto


def abrir_contenedor(datos, nombre, clave=None):
    """Como contenedor(), pero leído entero a memoria: (tipo, [(ruta dentro, bytes)] de todos sus ficheros, [los que Defender bloqueó al sacarlos]) o None. Para lo
    pequeño y las pruebas; la recomposición usa contenedor(), que lee de uno en uno."""
    with contenedor(datos, nombre, clave) as abierto:
        return None if abierto is None else (abierto[0], [(dentro, cargar()) for dentro, cargar, _ in abierto[1]], abierto[2])


def inno_con(version):
    """Con qué se abre un Inno Setup de esa versión («6.7.0»): del 6.1 en adelante, innounp (innoextract 1.9 no los sabe); los anteriores, innoextract, el
    probado en los bancos. Sin innounp, innoextract (y su error). None si no hay ninguno de los dos."""
    nuevo = tuple(int(n) for n in version.split(".")[:2] if n.isdigit()) >= (6, 1)
    return "innounp" if nuevo and herramientas.ruta("innounp") else "innoextract" if herramientas.ruta("innoextract") else None


@contextlib.contextmanager
def instalador(datos, nombre):
    """Mientras dura el with: (tipo, piezas, bloqueados) de TODO lo que lleva un instalador que abren 7-Zip, innoextract o innounp (ver _sacado: se lee de uno en
    uno), o None si no es un ejecutable (ni un MSI), no es un instalador o falta la herramienta. ErrorInstalador si lo es pero no se pudo abrir. datos: bytes o un
    identificacion.Grande (que se abre desde su sitio, sin copiarlo)."""
    # Un MSI no es un ejecutable sino un fichero compuesto de OLE: 7-Zip lo reconoce («Type = Compound», «Extension = msi», por su contenido y no por el
    # nombre) y saca los ficheros que instala con su nombre, abriendo él mismo el cabinet de dentro (2026-11-23: un MSI de este equipo, gh.exe firmado)
    msi = _cabeza(datos, 8) == CFB
    if not msi and not _pe(datos):
        yield None
        return
    pegado = None if msi or isinstance(datos, identificacion.Grande) else _zip_pegado(datos)
    if pegado:
        yield "zip", [(dentro, lambda contenido=contenido: contenido, _es_pe(contenido)) for dentro, contenido in pegado], []
        return
    # La marca de Inno Setup va al principio de sus datos: en uno que no cabe en memoria se busca en sus primeros 64 MB
    inno = None if msi else INNO.search(_cabeza(datos, 64 * 1024 ** 2) if isinstance(datos, identificacion.Grande) else datos)
    if inno:
        version = inno.group(1).decode()
        orden = {"innounp": _innounp, "innoextract": _innoextract}.get(inno_con(version))
        if orden:
            with _sacado(datos, nombre, f"Inno Setup {version}", orden, "instalador") as abierto:
                yield abierto
            return
    if siete() is None:
        yield None
        return
    try:
        with _en_disco(datos, nombre) as ruta:
            codigo, salida, _ = _orden("l", "-slt", SIN_CLAVE, "--", str(ruta))  # uno cifrado falla en vez de preguntar
    except estatico.SinCopia as error:
        raise ErrorInstalador(f"no se puede comprobar si es un instalador: {error.motivo}") from None
    cabecera, _, lista = salida.partition("\n----------\n")
    tipos = re.findall(r"^Type = (.+)$", cabecera, re.M)
    if msi and "Compound" in tipos and re.search(r"^Extension = msi$", cabecera, re.M):
        tipos.append("MSI")
    if codigo != 0 or not tipos or tipos[-1] not in TIPOS | ({"MSI"} if msi else set()):
        yield None
        return
    total = sum(int(n) for n in re.findall(r"^Size = (\d+)$", lista, re.M))
    _comprobar_disco(total, f"instalador ({tipos[-1]})")
    espera = ESPERA + total // VELOCIDAD
    # -aou: dos ficheros con el mismo nombre (NSIS los repite) no se pisan; 7-Zip ya quita «..» y unidades de las rutas al sacarlos
    with _sacado(datos, nombre, tipos[-1], lambda ruta, destino: _orden("x", "-y", "-aou", SIN_CLAVE, f"-o{destino}", "--", str(ruta), espera=espera),
                 "instalador") as abierto:
        yield abierto


def abrir(datos, nombre):
    """Como instalador(), pero leído a memoria y solo con los ejecutables: (tipo, [(ruta dentro, bytes)] de los ejecutables (PE) que lleva, [rutas del resto; lo
    que bloqueó Defender, con su motivo]) o None. Para lo pequeño y las pruebas; la recomposición usa instalador(), que lee de uno en uno y lo da todo."""
    with instalador(datos, nombre) as abierto:
        if abierto is None:
            return None
        tipo, piezas, bloqueados = abierto
        ejecutables, resto = [], []
        for dentro, cargar, _ in piezas:
            contenido = cargar()
            if not isinstance(contenido, identificacion.Grande) and _es_pe(contenido):
                ejecutables.append((dentro, contenido))
            else:
                resto.append(dentro)
        return tipo, ejecutables, resto + [f"{bloqueado} (Defender lo bloqueó al sacarlo)" for bloqueado in bloqueados]
