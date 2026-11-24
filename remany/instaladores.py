"""Abrir un instalador (NSIS, autoextraíble de 7-Zip, WinRAR o zip, cabinet) con el 7-Zip instalado en el equipo, para «remany recompone --abrir».

7-Zip abre cualquier ejecutable como tipo «PE» (sus secciones) y, si reconoce dentro un instalador, encadena: «PE -> Nsis». Por eso se mira el ÚLTIMO
«Type =» de la cabecera de «7z l -slt»: solo si es uno de TIPOS el ejecutable es un instalador. Inno Setup no lo abre 7-Zip: hasta el 6.0 lo abre innoextract
(la 1.9, la última, no sabe más) y del 6.1 en adelante innounp (2026-11-23; la 2.71.4 sabe hasta el 7.1.1); los dos los baja «remany actualiza».
"""
import io
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

import pefile

from remany import estatico, herramientas

TIPOS = {"Nsis", "7z", "Rar", "Rar5", "Cab", "zip"}
CFB = bytes.fromhex("d0cf11e0a1b11ae1")  # un fichero compuesto de OLE: un MSI (o un documento antiguo, que 7-Zip no da como MSI)
# ponytail: tope a ojo para no llenar el disco con una bomba de descompresión; uno legítimo mayor saldría como error. Medirlo si estorba
LIMITE = 2 * 1024 ** 3
ESPERA = 600  # ponytail: margen a ojo, sin medir el peor caso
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


def _orden(*argumentos):
    try:
        return herramientas._lanzar([siete(), *argumentos], ESPERA)
    except subprocess.TimeoutExpired:
        raise ErrorInstalador(f"7-Zip tardó más de {ESPERA} s") from None
    except OSError as error:  # ni arranca, o se canceló o se cerró la ventana
        raise ErrorInstalador(f"no se pudo lanzar 7-Zip: {error}") from None


def _zip_pegado(datos):
    """El zip pegado al final de un ejecutable (un autoextraíble de zip, o un lanzador que lleva su carga en un zip), leído en memoria: ("zip", ejecutables,
    resto) si lleva algún ejecutable; None si no hay zip, está cifrado o no lleva ninguno. zipfile lee el directorio del final, así que es el ÚLTIMO zip pegado
    (7-Zip abriría el primero que encuentre, que puede ser el del propio lanzador)."""
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            ficheros = [i for i in z.infolist() if not i.is_dir()]
            if not ficheros or any(i.flag_bits & 1 for i in ficheros) or sum(i.file_size for i in ficheros) > LIMITE:
                return None
            contenido = [(i.filename, z.read(i)) for i in ficheros]
    except (zipfile.BadZipFile, NotImplementedError, OSError, EOFError, RuntimeError):  # no es un zip, o usa un método que zipfile no sabe
        return None
    ejecutables = [(n, d) for n, d in contenido if _es_pe(d)]
    return ("zip", ejecutables, [n for n, d in contenido if not _es_pe(d)]) if ejecutables else None


# La marca que deja Inno Setup en su instalador: «Inno Setup Setup Data (6.1.0)»
INNO = re.compile(rb"Inno Setup Setup Data \(([\d.]+)\)")


# Rama B (recompone --ejecutar): un instalador lanzado sin más se queda en su primera pantalla, esperando un «Siguiente» que nadie pulsa (2026-11-22: un
# ArcaneStealer de Inno Setup 6.7 en la VM solo soltó su desempaquetador). Con su modo silencioso instala solo, como en un despliegue
SILENCIOSO = {"Inno Setup": ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"], "NSIS": ["/S"]}


def silencioso(datos):
    """(tipo, argumentos) del modo silencioso si `datos` es un instalador Inno Setup o NSIS que lo admite; (None, []) si no."""
    if INNO.search(datos):
        return "Inno Setup", SILENCIOSO["Inno Setup"]
    if b"Nullsoft Install System" in datos or b"NullsoftInst" in datos:
        return "NSIS", SILENCIOSO["NSIS"]
    return None, []


def _sacar(datos, nombre, tipo, orden, todos=False):
    """Saca lo que lleva el instalador con orden(ruta, destino) → (código, salida, errores) en la copia temporal del análisis, y lo lee a memoria.
    todos: (tipo, [(ruta dentro, bytes)] de TODOS los ficheros, [los que Defender bloqueó]) en vez de solo los ejecutables (un contenedor)."""
    try:
        with estatico.copia_temporal(datos, nombre) as ruta:
            destino = ruta.parent / "dentro"
            codigo, salida, errores = orden(ruta, destino)
            if codigo != 0:
                ultima = " ".join((errores or salida).strip().splitlines()[-1:])
                if not destino.is_dir() or not any(p.is_file() for p in destino.rglob("*")):
                    raise ErrorInstalador(f"no se pudo sacar lo que lleva el {'contenedor' if todos else 'instalador'} ({tipo}): código {codigo}: {ultima}")
                # Sacó algo y falló en uno (innoextract con un Inno Setup viejo, Defender que bloquea un fichero): vale lo sacado, y el tipo lo dice
                tipo = f"{tipo} (a medias: {ultima})"
            ejecutables, resto = [], []
            for fichero in sorted(p for p in destino.rglob("*") if p.is_file()):
                dentro = fichero.relative_to(destino).as_posix()
                try:
                    contenido = fichero.read_bytes()
                except OSError:  # Defender lo borró nada más sacarlo: no se conserva
                    resto.append(f"{dentro} (Defender lo bloqueó al sacarlo)" if not todos else dentro)
                    continue
                if todos:
                    ejecutables.append((dentro, contenido))
                elif _es_pe(contenido):
                    ejecutables.append((dentro, contenido))
                else:
                    resto.append(dentro)
            return tipo, ejecutables, resto
    except estatico.SinCopia as error:
        raise ErrorInstalador(f"no se puede comprobar si es un instalador: {error.motivo}") from None


def _innoextract(ruta, destino):
    # --silent: sin barra de progreso; -d: la carpeta de salida (innoextract ya quita «..» de las rutas); ESPERA como con 7-Zip
    try:
        return herramientas._lanzar([herramientas.ruta("innoextract"), "--silent", "--extract", "-d", str(destino), "--", str(ruta)], ESPERA)
    except subprocess.TimeoutExpired:
        raise ErrorInstalador(f"innoextract tardó más de {ESPERA} s") from None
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
    try:
        codigo, salida, errores = herramientas._lanzar([exe, "-v", *INNOUNP_COMUN, str(ruta)], ESPERA)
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
        return herramientas._lanzar([exe, "-x", *INNOUNP_COMUN, "-q", "-y", f"-d{destino}", str(ruta)], ESPERA)
    except subprocess.TimeoutExpired:
        raise ErrorInstalador(f"innounp tardó más de {ESPERA} s") from None
    except OSError as error:
        raise ErrorInstalador(f"no se pudo lanzar innounp: {error}") from None


# Contenedores que no son un ejecutable y que 7-Zip abre: imágenes de disco (ISO, UDF, FAT, NTFS, VHD...), 7z, RAR y cabinet. Es como llega hoy mucho malware: una
# imagen con un acceso directo, una DLL y un programa legítimo que la carga. Se mira el ÚLTIMO «Type =» de «7z l», como con los instaladores
CONTENEDORES = {"Iso", "Udf", "7z", "Rar", "Rar5", "Cab", "FAT", "NTFS", "MBR", "GPT", "VHD", "VHDX", "Split", "zip"}
TOPE_FICHEROS = 500  # los que se sacan de un contenedor como mucho
CIFRADO = re.compile(r"Can not open encrypted archive|Wrong password|encrypted archive", re.I)


def abrir_contenedor(datos, nombre, clave=None):
    """(tipo, [(ruta dentro, bytes)] de todos sus ficheros, [los que Defender bloqueó al sacarlos]) si `datos` es un contenedor que abre 7-Zip (y no un
    ejecutable: eso es abrir()); None si no lo es o no hay 7-Zip. ErrorInstalador si lo es pero no se pudo abrir; ContenedorCifrado si va cifrado con su
    propia contraseña y no se dio `clave`, o no es esa."""
    if _es_pe(datos) or siete() is None:
        return None
    contrasena = _clave_7z(clave)
    try:
        with estatico.copia_temporal(datos, nombre) as ruta:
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
        return None
    if "Compound" in tipos and re.search(r"^Extension = msi$", cabecera, re.M):  # 7-Zip abre el cabinet de un MSI por su cuenta: es el MSI lo que se abrió
        tipos.append("MSI")
    total = sum(int(n) for n in re.findall(r"^Size = (\d+)$", lista, re.M))
    cuantos = len(re.findall(r"^Path = ", lista, re.M))
    if total > LIMITE or cuantos > TOPE_FICHEROS:
        raise ErrorInstalador(f"el contenedor ({tipos[-1]}) diría que lleva {cuantos} ficheros y {total} bytes, más del tope: no se abre")

    def sacar(ruta, destino):
        codigo, salida, errores = _orden("x", "-y", "-aou", contrasena, f"-o{destino}", "--", str(ruta))
        if codigo != 0 and CIFRADO.search(salida + (errores or "")):  # con la cabecera sin cifrar, la contraseña mala solo se ve al sacar
            raise ContenedorCifrado(_cifrado(tipos[-1], clave))
        return codigo, salida, errores
    return _sacar(datos, nombre, tipos[-1], sacar, todos=True)


def inno_con(version):
    """Con qué se abre un Inno Setup de esa versión («6.7.0»): del 6.1 en adelante, innounp (innoextract 1.9 no los sabe); los anteriores, innoextract, el
    probado en los bancos. Sin innounp, innoextract (y su error). None si no hay ninguno de los dos."""
    nuevo = tuple(int(n) for n in version.split(".")[:2] if n.isdigit()) >= (6, 1)
    return "innounp" if nuevo and herramientas.ruta("innounp") else "innoextract" if herramientas.ruta("innoextract") else None


def abrir(datos, nombre):
    """(tipo, [(ruta dentro, bytes)] de los ejecutables (PE) que lleva, [rutas del resto]) si 7-Zip lo abre como instalador; None si no es un ejecutable,
    no es un instalador o falta la herramienta que lo abre (7-Zip, o innoextract para Inno Setup). ErrorInstalador si lo es pero no se pudo abrir.

    Necesita el instalador en el disco: va a la copia temporal del análisis (estatico.copia_temporal: la misma puerta de Defender, y su carpeta se borra
    siempre), y lo de dentro se saca en esa misma carpeta, se lee a memoria y se borra con ella.
    """
    # Un MSI no es un ejecutable sino un fichero compuesto de OLE: 7-Zip lo reconoce («Type = Compound», «Extension = msi», por su contenido y no por el
    # nombre) y saca los ficheros que instala con su nombre, abriendo él mismo el cabinet de dentro (2026-11-23: un MSI de este equipo, gh.exe firmado)
    msi = datos[:8] == CFB
    if not _es_pe(datos) and not msi:
        return None
    pegado = None if msi else _zip_pegado(datos)
    if pegado:
        return pegado
    inno = None if msi else INNO.search(datos)
    if inno:
        version = inno.group(1).decode()
        orden = {"innounp": _innounp, "innoextract": _innoextract}.get(inno_con(version))
        if orden:
            return _sacar(datos, nombre, f"Inno Setup {version}", orden)
    if siete() is None:
        return None
    try:
        with estatico.copia_temporal(datos, nombre) as ruta:
            codigo, salida, _ = _orden("l", "-slt", SIN_CLAVE, "--", str(ruta))  # uno cifrado falla en vez de preguntar
    except estatico.SinCopia as error:
        raise ErrorInstalador(f"no se puede comprobar si es un instalador: {error.motivo}") from None
    cabecera, _, lista = salida.partition("\n----------\n")
    tipos = re.findall(r"^Type = (.+)$", cabecera, re.M)
    if msi and "Compound" in tipos and re.search(r"^Extension = msi$", cabecera, re.M):
        tipos.append("MSI")
    if codigo != 0 or not tipos or tipos[-1] not in TIPOS | ({"MSI"} if msi else set()):
        return None
    total = sum(int(n) for n in re.findall(r"^Size = (\d+)$", lista, re.M))
    if total > LIMITE:
        raise ErrorInstalador(f"el instalador ({tipos[-1]}) diría que lleva {total} bytes, más del tope de {LIMITE}: no se abre")
    # -aou: dos ficheros con el mismo nombre (NSIS los repite) no se pisan; 7-Zip ya quita «..» y unidades de las rutas al sacarlos
    return _sacar(datos, nombre, tipos[-1], lambda ruta, destino: _orden("x", "-y", "-aou", SIN_CLAVE, f"-o{destino}", "--", str(ruta)))
