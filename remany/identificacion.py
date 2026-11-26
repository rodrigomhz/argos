import ctypes
import hashlib
import itertools
import os
from pathlib import Path

import pyzipper
from magika import Magika

from remany import listas

# Sin topes fijos (2026-11-24, Calvo: «quiero poder analizar cualquier cosa»; antes, 500 ficheros y 1 GiB por zip). Se protege lo que una bomba zip rompe de verdad,
# la memoria: los ficheros se leen de uno en uno, y cada uno entero solo si cabe con holgura en la memoria libre (la mitad); si no, sale como Grande y de él solo se
# calcula la huella, leyéndolo por trozos. Y no se abre lo que solo puede ser una bomba: ficheros que se pisan (dicen ocupar, comprimidos, más que el zip entero: la
# bomba «plana» de Fifield; zipfile se protege de ella desde Python 3.12, pero pyzipper, que es el que abre los zips cifrados, no) o uno que no cabe en memoria y
# se comprime más de lo que se comprime ningún fichero de verdad. zipfile no da más bytes de los declarados (y comprueba el CRC)
RELACION_BOMBA = 1100  # DEFLATE no pasa de ~1032:1


class ZipBomba(ValueError):
    """El zip solo puede ser una bomba: no se abre. El mensaje es para el usuario."""


class Grande:
    """Un fichero que no se lee entero porque no cabe en memoria: tamano y abrir(), que da un objeto de fichero para leerlo por trozos (la huella); ruta, si está
    en el disco (en una carpeta, o lo que sacó 7-Zip), para lo que sabe leerlo de ahí sin cargarlo entero (Defender, YARA)."""

    def __init__(self, tamano, abrir, ruta=None):
        self.tamano, self.abrir, self.ruta = tamano, abrir, ruta


class _Memoria(ctypes.Structure):  # MEMORYSTATUSEX
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong)] + [(campo, ctypes.c_ulonglong) for campo in (
        "ullTotalPhys", "ullAvailPhys", "ullTotalPageFile", "ullAvailPageFile", "ullTotalVirtual", "ullAvailVirtual", "ullAvailExtendedVirtual")]


def memoria_libre():
    """Bytes de memoria física libres ahora mismo."""
    estado = _Memoria(dwLength=ctypes.sizeof(_Memoria))
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(estado))
    return estado.ullAvailPhys


def cabe_en_memoria(tamano):
    """Si un fichero de `tamano` bytes se puede leer entero: con la mitad de la memoria libre de holgura (al recomponer hay alguna copia más)."""
    return tamano <= memoria_libre() // 2


# Qué se mira a fondo en un paquete (un zip, una carpeta, lo que saca 7-Zip): lo que se ejecuta o lo abre algo que ejecuta (programas, scripts que lanza Windows,
# accesos directos, instaladores, contenedores, documentos), por su contenido y no por su extensión. Lo demás (imágenes, sonido, vídeo, fuentes, texto, datos sin
# formato conocido: casi todo un juego) no se ejecuta solo: su huella contra las listas y YARA, sin Defender, DIE, EMBER ni capa por fichero (2026-11-24: CS2 son
# 3.199 ficheros, de ellos 102 ejecutables; a ~2 s por fichero a fondo serían casi dos horas)
A_FONDO_GRUPOS = {"executable", "archive", "document"}
A_FONDO_TIPOS = {
    "lnk", "msix", "chm", "hlp", "internetshortcut", "winregistry", "outlook", "pickle",
    "batch", "powershell", "vba", "vbe", "hta", "javascript", "jnlp", "autoit", "autohotkey", "python", "html", "mht",
    "scriptwsf", "ole", "ooxml", "img", "vhd", "udf", "wim", "nupkg", "mst", "rdp",
    "rtf",  # el exploit del editor de ecuaciones viaja en RTF
}
# Y por su extensión, aunque por dentro parezcan texto o XML: los que Windows (o Excel) ejecuta o abre con algo que ejecuta, usados en ataques reales
A_FONDO_EXTENSIONES = {
    "sct", "inf", "scf", "iqy", "slk", "url", "library-ms", "search-ms", "settingcontent-ms", "appref-ms", "application", "msc", "diagcab", "xll", "wll", "reg",
    "lnk", "pif", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "py", "pyw", "msi", "msp", "mst",
    "exe", "dll", "sys", "scr", "cpl", "ocx", "com", "drv", "efi",
    "doc", "docx", "docm", "dot", "dotm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "rtf", "pdf", "one", "chm", "hlp", "mht", "mhtml", "htm", "html",
}
# Un paquete con hasta A_FONDO_TODO ficheros (el zip de una muestra) se mira entero a fondo, como siempre; con más (un juego), el reparto de arriba
A_FONDO_TODO = 50


def a_fondo(nombre, datos, tipo):
    """Si un fichero de un paquete grande se analiza a fondo. tipo: la salida de Magika para esos bytes. Un script (A_FONDO_TIPOS) solo si lleva la extensión con la
    que Windows lo ejecuta: un shader GLSL (.frag, .vert) le parece JavaScript a Magika, y en un juego hay cientos (2026-11-25, Wallpaper Engine: hasta 32 s cada uno)."""
    extension = nombre.rpartition("/")[2].rpartition(".")[2].lower() if "." in nombre.rpartition("/")[2] else ""
    if datos[:2] == b"MZ" or tipo.group in A_FONDO_GRUPOS or extension in A_FONDO_EXTENSIONES:
        return True
    return str(tipo.label) in A_FONDO_TIPOS and extension in tipo.extensions


def _bloques(f):
    while bloque := f.read(1024 * 1024):
        yield bloque


def _huellas(bloques):
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    # Un solo recorrido para las dos huellas
    for bloque in bloques:
        sha256.update(bloque)
        sha1.update(bloque)
    return sha256.hexdigest(), sha1.hexdigest()


# Extensiones que para Windows son lo mismo. Magika da una sola («DOS batch file» → ["bat"]) y un .cmd saldría como «extensión que engaña» (medido con argos-prueba.cmd).
# ponytail: solo el caso medido; otro par (p. ej. jpg/jpeg) se mide y se añade aquí cuando salga
EQUIVALENTES = {"bat": "cmd", "cmd": "bat"}


def _extensiones_esperadas(tipo):
    """Las extensiones de Magika para este tipo y sus equivalentes (sin repetir)."""
    return tipo.extensions + [EQUIVALENTES[e] for e in tipo.extensions if e in EQUIVALENTES and EQUIVALENTES[e] not in tipo.extensions]


# En un paquete grande (un juego) la extensión «engaña» solo si sirve para esconder algo: un ejecutable de Windows con una extensión que no es de ejecutable (una carga
# guardada como .dat o .jpg, que otro componente carga luego), o un script o documento con la extensión de un formato que da confianza (factura.pdf que es un script).
# Los juegos llevan extensiones propias (.frag, .vert, .pak, .vpk, .asi) que Magika no conoce, o confunde (un shader GLSL le parece JavaScript), y no engañan a
# nadie: 2026-11-24, 1.890 falsas alarmas de 5.664 ficheros en Wallpaper Engine. Un fichero suelto o lo que va directamente en el zip
# cifrado de una muestra sigue con la regla estricta; una carpeta o lo de un zip sin contraseña, aunque sean pequeños, con esta (analisis.informes)
EXTENSIONES_PE = {"exe", "dll", "sys", "scr", "cpl", "ocx", "drv", "efi", "mui", "ax", "pyd", "node", "asi", "bpl", "dpl", "com", "acm", "winmd", "xll", "wll", "tsp",
                  "ime", "rll", "mun", "tlb", "olb", "api", "flt", "8bf", "vst", "vst3", "aex"}  # ponytail: las medidas; la que salga de otro juego, aquí
EXTENSIONES_DE_CONFIANZA = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "txt", "csv", "jpg", "jpeg", "png", "gif", "bmp", "tif",
                            "tiff", "webp", "svg", "mp3", "mp4", "wav", "avi", "mkv", "mov", "wmv", "zip", "rar", "7z", "iso", "htm", "html"}


# Lo que remAny no sabe abrir y es típico de los repacks de juegos (2026-11-25): un instalador Inno Setup que al instalar descomprime, con su ISDone o su unarc,
# archivos FreeArc (.bin, .arc) con el juego. remAny abre el Inno Setup, pero no lo de esos archivos: si no se dice, «sin indicios» se leería como «limpio»
FIRMAS_SIN_ABRIR = ((b"ArC\x01", "comprimido con FreeArc, el formato de los repacks de juegos, que remAny no abre: lo que lleva dentro (lo que se instalaría) no se ha mirado"),)
NOMBRES_REPACK = {"unarc.dll", "isdone.dll"}


def sin_abrir(nombre, cabeza):
    """Qué no se ha podido mirar de un fichero de un repack (ver FIRMAS_SIN_ABRIR), o None. cabeza: sus primeros bytes."""
    for firma, texto in FIRMAS_SIN_ABRIR:
        if cabeza.startswith(firma):
            return texto
    if nombre.replace("\\", "/").rpartition("/")[2].lower() in NOMBRES_REPACK:
        return "desempaquetador de un repack: al instalar descomprime archivos (FreeArc y otros) que remAny no abre, así que lo que instale no se ha mirado"
    return None


# Datos que Magika pone en el grupo «code» pero que nada ejecuta: un .txt que es un CSV (la base de mandos de SDL que llevan los juegos de Ren'Py, 2026-11-26) no
# esconde nada
SOLO_DATOS = {"csv", "tsv", "json", "yaml", "toml"}


def _engana_en_paquete(extension, tipo, cabeza):
    """Si la extensión de un fichero de un paquete grande sirve para esconder algo (ver EXTENSIONES_PE)."""
    if cabeza[:2] == b"MZ":
        return extension not in EXTENSIONES_PE
    if str(tipo.label) in SOLO_DATOS:
        return False
    if tipo.group in ("executable", "code", "document", "application", "archive") or str(tipo.label) in A_FONDO_TIPOS:
        return extension in EXTENSIONES_DE_CONFIANZA
    return False


# Un zip hecho en un Mac lleva, por cada fichero, su «._nombre» (AppleDouble: los metadatos de macOS, en __MACOSX/). Magika lo ve como «Apple property list» y su
# extensión (.png, .txt) no le cuadra, pero Windows no lo abre como lo que dice su nombre: 2026-11-26, 100 falsas alarmas en un juego de Ren'Py al abrir su zip
APPLEDOUBLE = b"\x00\x05\x16\x07"


def _ficha(huella256, huella1, tamano, tipo, nombre, cabeza=b"", paquete_grande=False):
    """Lo igual para un fichero del disco y para unos bytes: tipo, aviso de extensión y listas. cabeza: sus primeros bytes; paquete_grande: el aviso de extensión de un
    paquete grande (_engana_en_paquete)."""
    extension = Path(nombre).suffix.lower().lstrip(".")
    esperadas = _extensiones_esperadas(tipo)
    appledouble = Path(nombre).name.startswith("._") and cabeza.startswith(APPLEDOUBLE)
    engana = bool(esperadas) and extension not in esperadas and not appledouble
    return {
        "sha256": huella256,
        "sha1": huella1,
        "bytes": tamano,
        "tipo": f"{tipo.description} ({tipo.group})",
        "extension_engana": engana and (not paquete_grande or _engana_en_paquete(extension, tipo, cabeza)),
        "extensiones_esperadas": esperadas,
        "malwarebazaar": listas.en_malwarebazaar(huella256),
        "circl": listas.en_circl(huella1),
        "sin_abrir": sin_abrir(nombre, cabeza),
    }


def identificar(ruta):
    ruta = Path(ruta)
    with ruta.open("rb") as f:
        cabeza = f.read(1024 * 1024)
        huella256, huella1 = _huellas(itertools.chain([cabeza], _bloques(f)))
    tipo = Magika().identify_path(ruta).output
    return _ficha(huella256, huella1, ruta.stat().st_size, tipo, ruta.name, cabeza[:8])


def _tamano(fichero):
    """Bytes de un fichero del disco o de un objeto de fichero en memoria (io.BytesIO)."""
    if hasattr(fichero, "seek"):
        donde = fichero.tell()
        tamano = fichero.seek(0, os.SEEK_END)
        fichero.seek(donde)
        return tamano
    return os.path.getsize(fichero)


def abrir_zip(ruta_zip, clave):
    """(el zip abierto, con la clave puesta; [ZipInfo] de sus ficheros), tras comprobar que no es una bomba: ZipBomba, antes de leer nada, si solo puede serlo. Lo
    cierra quien lo use (es un gestor de contexto)."""
    tamano_zip = _tamano(ruta_zip)
    z = pyzipper.AESZipFile(ruta_zip)
    try:
        z.setpassword(clave.encode())
        ficheros = [info for info in z.infolist() if not info.is_dir()]
        if sum(info.compress_size for info in ficheros) > tamano_zip:
            raise ZipBomba("los ficheros del zip dicen ocupar, comprimidos, más que el zip entero: se pisan unos a otros, que es como se hace una bomba zip; no se abre")
        for info in ficheros:
            veces = info.file_size // max(info.compress_size, 1)
            if veces > RELACION_BOMBA and not cabe_en_memoria(info.file_size):
                raise ZipBomba(f"un fichero del zip diría que ocupa {info.file_size / 1024 ** 3:.1f} GB descomprimido, {veces} veces más que comprimido: ningún fichero de "
                               "verdad se comprime tanto, es una bomba zip; no se abre")
    except BaseException:
        z.close()
        raise
    return z, ficheros


def leer_miembro(z, info):
    """Los bytes de un fichero de un zip abierto o, si no cabe en memoria, un Grande que lo lee por trozos (mientras el zip siga abierto)."""
    return z.read(info) if cabe_en_memoria(info.file_size) else Grande(info.file_size, lambda: z.open(info))


def miembros_zip(ruta_zip, clave):
    """(nombre dentro del zip, bytes) de cada fichero del zip, uno a uno: nada se escribe al disco y solo hay uno en memoria a la vez. Uno que no cabe en memoria
    sale como Grande, sin leer (su abrir() vale mientras se recorre). ZipBomba, antes de leer nada, si el zip solo puede ser una bomba."""
    z, ficheros = abrir_zip(ruta_zip, clave)
    with z:
        for info in ficheros:
            yield info.filename, leer_miembro(z, info)


def cargar(fichero):
    """Los bytes de un fichero del disco o, si no cabe en memoria, un Grande que lo lee de su sitio."""
    tamano = fichero.stat().st_size
    return fichero.read_bytes() if cabe_en_memoria(tamano) else Grande(tamano, lambda: fichero.open("rb"), fichero)


def ficheros_carpeta(carpeta):
    """[(ruta dentro de la carpeta, con «/»; Path)] de los ficheros de la carpeta y sus subcarpetas, en orden. No sigue enlaces ni uniones (llevarían fuera de la
    carpeta, o a dar vueltas)."""
    raiz, ficheros = Path(carpeta), []
    for actual, subcarpetas, nombres in os.walk(raiz):
        subcarpetas[:] = sorted(d for d in subcarpetas if not os.path.islink(os.path.join(actual, d)) and not os.path.isjunction(os.path.join(actual, d)))
        for nombre in sorted(nombres):
            fichero = Path(actual, nombre)
            if not fichero.is_symlink():
                ficheros.append((fichero.relative_to(raiz).as_posix(), fichero))
    return ficheros


def miembros_carpeta(carpeta, omitidos=None, lista=None):
    """(ruta dentro de la carpeta; bytes o Grande) de cada fichero de la carpeta y sus subcarpetas (ficheros_carpeta, o `lista` si ya se tiene), de uno en uno. Lo
    que no se puede leer (en uso, sin permiso) no sale: va a `omitidos`, si se da, con su motivo."""
    for dentro, fichero in ficheros_carpeta(carpeta) if lista is None else lista:
        try:
            datos = cargar(fichero)
        except OSError as error:
            if omitidos is not None:
                omitidos.append((dentro, error.strerror or str(error)))
            continue
        yield dentro, datos


def identificar_datos(datos, nombre, magika, paquete_grande=False):
    """La misma ficha que identificar(), para unos bytes que ya están en memoria. paquete_grande: el aviso de extensión de un paquete grande."""
    huella256, huella1 = _huellas([datos])
    tipo = magika.identify_bytes(datos).output
    return _ficha(huella256, huella1, len(datos), tipo, nombre, datos[:8], paquete_grande)


def identificar_grande(grande, nombre, magika, paquete_grande=False):
    """La misma ficha, para un Grande: la huella, leyéndolo por trozos, y el tipo por su primer MB (Magika mira el principio y el final de un fichero)."""
    with grande.abrir() as f:
        cabeza = f.read(1024 * 1024)
        huella256, huella1 = _huellas(itertools.chain([cabeza], _bloques(f)))
    return _ficha(huella256, huella1, grande.tamano, magika.identify_bytes(cabeza).output, nombre, cabeza[:8], paquete_grande)


def identificar_zip(ruta_zip, clave):
    """[(nombre dentro del zip, ficha)] de cada fichero del zip."""
    magika = Magika()
    return [(nombre, identificar_grande(datos, nombre, magika) if isinstance(datos, Grande) else identificar_datos(datos, nombre, magika))
            for nombre, datos in miembros_zip(ruta_zip, clave)]
