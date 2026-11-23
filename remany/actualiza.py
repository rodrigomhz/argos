import csv
import functools
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import namedtuple
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from pathlib import Path

import capa.version
import pyzipper

from remany import DATOS, clave_de_api, ember, estatico, herramientas, listas
from remany.estatico import CLAVE_REGLAS, REGLAS, REGLAS_ASSET, REGLAS_ZIP

# La última versión publicada de YARA Forge (paquete "core"), por la API de GitHub y sin cuenta
API_YARA_FORGE = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
# Detect It Easy (horsicq, MIT), también de su repositorio oficial
API_DIE = "https://api.github.com/repos/horsicq/DIE-engine/releases/latest"
# El nombre del zip de Windows cambia con la versión: die_win64_portable_3.21_x64.zip (3.x) o die_win64_4.0.0.zip (4.x)
ZIP_DIE = r"die_win64_(?:portable_)?[\d.]+(?:_x64)?\.zip"
# innoextract abre los instaladores Inno Setup para «recompone --abrir» (7-Zip no sabe)
API_INNOEXTRACT = "https://api.github.com/repos/dscharrer/innoextract/releases/latest"
ZIP_INNOEXTRACT = r"innoextract-[\d.]+-windows\.zip"
# innounp (la versión de Jürgen Rathlev, licencia MIT) abre los Inno Setup 6.1 en adelante, que innoextract 1.9 no sabe; la 2.71.4 (2026-10-11), hasta el 7.1.1
API_INNOUNP = "https://api.github.com/repos/jrathlev/InnoUnpacker-Windows-GUI/releases/latest"
ZIP_INNOUNP = r"innounp-2\.zip"
# capa (Mandiant, Apache-2.0) llega con remAny por pip (flare-capa), pero el paquete no trae sus reglas ni sus firmas FLIRT: se bajan de los repositorios
# oficiales y SIEMPRE del tag de la librería instalada, porque unas reglas más nuevas pueden usar funciones que esta librería no entiende. {} = el tag, p. ej. v9.4.0
URL_REGLAS_CAPA = "https://codeload.github.com/mandiant/capa-rules/zip/refs/tags/{}"
API_FIRMAS_CAPA = "https://api.github.com/repos/mandiant/capa/contents/sigs?ref={}"
# Lo que corre dentro del Espacio aislado (hito 6, remany/dinamico.py). Ninguna de las tres se puede redistribuir con el repositorio: las baja este comando
# Python embebible (python.org, PSF License): la misma versión menor que el venv de remAny (3.12). python.org solo publica el MD5 del zip (coincide con el
# de esta descarga); la SHA-256 es la medida al bajarlo por primera vez. Sus ejecutables llevan firma de la Python Software Foundation (comprobada a mano)
PYTHON_VERSION = "3.12.10"
URL_PYTHON = f"https://www.python.org/ftp/python/{PYTHON_VERSION}/python-{PYTHON_VERSION}-embed-amd64.zip"
TAMANO_PYTHON = 11133606
SHA256_PYTHON = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
# Noriben (Rurik/Noriben, Apache-2.0; su LICENSE va dentro del zip): el zip del commit fijado, el último de la rama principal al elegirlo (2026-09-18, versión
# 2.1.0, que ya escribe un informe JSON). GitHub no promete los mismos bytes en un zip regenerado, así que no se fija la huella del zip sino la de Noriben.py,
# que es lo que ejecuta el invitado, y se comprueba tras descomprimir
COMMIT_NORIBEN = "4c84a98601fd7a9559c8b225b5968159efb7dcc0"
VERSION_NORIBEN = f"2.1.0-{COMMIT_NORIBEN[:7]}"
URL_NORIBEN = f"https://github.com/Rurik/Noriben/archive/{COMMIT_NORIBEN}.zip"
SHA256_NORIBEN_PY = "42e5f2a7d8f4646e74171eafc7c4eaa7038bba0735fb483316272d10efbda292"
# Process Monitor (Sysinternals, Microsoft): la URL es siempre la última versión y no hay huella publicada, así que se compara la fecha del zip (como en las
# listas) y, al instalar, se comprueba que sus ejecutables lleven una firma Authenticode válida de Microsoft Corporation
URL_PROCMON = "https://download.sysinternals.com/files/ProcessMonitor.zip"
FIRMANTE_PROCMON = "Microsoft Corporation"
# FakeNet-NG (mandiant/flare-fakenet-ng, Apache-2.0; su LICENSE.txt va dentro): dentro de la VM contesta con respuestas falsas a lo que la muestra intenta
# por la red y apunta sus peticiones. Release fijada; GitHub no da su digest, así que la huella se anotó al elegirla (2026-11-03, bajada en memoria)
VERSION_FAKENET = "3.5"
URL_FAKENET = f"https://github.com/mandiant/flare-fakenet-ng/releases/download/v{VERSION_FAKENET}/fakenet{VERSION_FAKENET}.zip"
TAMANO_FAKENET = 8351400
SHA256_FAKENET = "89d85290a570ef509b40137b6cf61895da1cebfe8b5cbe2882639461149ef7bc"
# CAPEsolo (CAPESandbox/CAPEsolo): el monitor de CAPE para la VM, motor opcional del dinámico. NO declara licencia (a 2026-11-10), así que remAny no lo lleva
# dentro: lo baja «actualiza» solo si el usuario lo acepta con REMANY_CAPESOLO=acepto, y se instala dentro de la VM, que no tiene red. capesolo.json fija cada
# descarga con su SHA-256: Python 3.12.10 (instalador completo: CAPEsolo usa pip y su propio Python) y las 80 de PyPI (79 wheels y el código fuente de netstruct,
# que no publica wheel y se construye dentro de la VM). Los VC++ no tienen versión fija (aka.ms da siempre la última): se comprueba su firma de Microsoft
CAPESOLO = json.loads((Path(__file__).parent / "capesolo.json").read_text(encoding="utf-8"))
URL_VC = {"vc_redist.x86.exe": "https://aka.ms/vs/17/release/vc_redist.x86.exe", "vc_redist.x64.exe": "https://aka.ms/vs/17/release/vc_redist.x64.exe"}
FIRMANTE_VC = "Microsoft Corporation"
# Desde octubre de 2026 el export viejo (bazaar.abuse.ch/export/txt/...) da 410. El nuevo lleva la Auth-Key de abuse.ch EN LA RUTA ({} = la clave, ya escapada):
# es el volcado completo en CSV (un zip con full.csv, ~226 MB) y se regenera cada hora
URL_MALWAREBAZAAR = "https://mb-api.abuse.ch/v2/files/exports/{}/full.csv.zip"
# URLhaus y ThreatFox (abuse.ch) movieron sus exports igual (las rutas viejas, urlhaus.abuse.ch/downloads/csv/ y threatfox.abuse.ch/export/..., dan 410): misma
# Auth-Key EN LA RUTA ({} = la clave, ya escapada), un zip con el CSV completo y sin Content-Length. El de URLhaus (csv.txt, ~2,7 MB comprimido) trae las URL activas o
# añadidas en los últimos 90 días (~75.000); el de ThreatFox (full.csv, ~4 MB), todos sus IOC (~119.000, de ellos ~76.000 de red). Los dos se regeneran cada hora o menos
URL_URLHAUS = "https://urlhaus-api.abuse.ch/v2/files/exports/{}/full.csv.zip"
URL_THREATFOX = "https://threatfox-api.abuse.ch/v2/files/exports/{}/full.csv.zip"
URL_CIRCL = "https://cra.circl.lu/hashlookup/hashlookup-full.bloom"
# La CSCB (certificados que firman malware) no tiene export con fecha: se pide por la API de MalwareBazaar (get_cscb), con la Auth-Key en la cabecera
API_MALWAREBAZAAR = "https://mb-api.abuse.ch/api/v1/"
VIGENCIA_CSCB = 24 * 3600  # segundos: se renueva una vez al día (abuse.ch la regenera cada 5 minutos, pero cambia poco)
ESPERA = 30  # segundos sin recibir nada antes de rendirse (no es el tiempo total de la descarga)
# ponytail: ESPERA_AVISO también es por operación, no total (4 peticiones: con un servidor lento podrían sumar más). Mejorar: un plazo total con un hilo
ESPERA_AVISO = 5  # lo mismo para el aviso de antes de analizar: no debe hacer esperar al análisis
CADA = 24 * 3600  # segundos entre dos comprobaciones del aviso
VERSION_REGLAS = REGLAS / "version.txt"
ULTIMA_COMPROBACION = DATOS / "ultima-comprobacion"  # junto a reglas y listas; solo importa su fecha

# Un dato desactualizado o ausente: lo que hace falta para avisar (nombre, motivo, tamaño) y para descargarlo (url, destino)
# version solo la llevan las reglas y las herramientas: es lo que se anota al terminar
# instalador: lo llevan las herramientas, que son una carpeta entera y la deja esa función (instalar, instalar_capa)
# tamano None: la descarga no lo anuncia (el zip de reglas de capa viene de codeload, que lo manda por partes y sin Content-Length)
# huella: la SHA-256 que tiene que tener lo descargado (el modelo EMBER2024): descargar() la comprueba antes de dejarlo en su sitio
Pendiente = namedtuple("Pendiente", "nombre motivo tamano url destino version instalador huella", defaults=[None, None, None])


def mb(tamano):
    return "tamaño sin anunciar" if tamano is None else f"{tamano / 1e6:.1f} MB".replace(".", ",")


def momento(segundos):
    return datetime.fromtimestamp(segundos).strftime("%Y-%m-%d %H:%M")


def abrir(url, metodo="GET", espera=ESPERA, cabeceras=None, datos=None):
    return urllib.request.urlopen(urllib.request.Request(url, data=datos, headers=cabeceras or {}, method=metodo), timeout=espera)


def sha256(ruta):
    with ruta.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def descargar(url, destino, esperado, huella=None, progreso=None):
    """Baja url a un fichero temporal junto a destino y solo lo renombra si llegó con los bytes anunciados (esperado None: no los anuncia y no se comprueban)
    y, si se da huella, con esa SHA-256: lo que no coincide no llega a su sitio y la copia que hubiera antes sigue intacta.
    progreso(recibidos, esperado), si se da, se llama cada MB: la ventana enseña la descarga sin esperar al final."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    temporal = destino.with_name(destino.name + ".parte")
    try:
        with abrir(url) as r, temporal.open("wb") as f:
            recibidos = 0
            while bloque := r.read(1024 * 1024):
                f.write(bloque)
                recibidos += len(bloque)
                if progreso:
                    progreso(recibidos, esperado)
        recibidos = temporal.stat().st_size
        if esperado is not None and recibidos != esperado:  # si la conexión se corta, Python no avisa: el fichero solo queda más corto
            raise OSError(f"la descarga llegó incompleta ({mb(recibidos)} de {mb(esperado)})")
        if huella is not None and (obtenida := sha256(temporal)) != huella:
            raise OSError(f"la descarga no coincide con la huella publicada (SHA-256 {obtenida}, y debía ser {huella})")
        os.replace(temporal, destino)
    finally:
        temporal.unlink(missing_ok=True)  # tras el replace ya no existe; si algo falló, no deja el temporal


def ultima_release(api, patron, espera):
    """(versión, fichero) de la última release de un repositorio de GitHub; el fichero es el primero cuyo nombre encaja con patron."""
    with abrir(api, espera=espera) as r:
        ultima = json.load(r)
    version = ultima["tag_name"]
    fichero = next((a for a in ultima["assets"] if re.fullmatch(patron, a["name"])), None)
    if fichero is None:
        raise OSError(f"la release {version} de {api} no trae ningún fichero que encaje con {patron}")
    return version, fichero


def instalar_reglas(p, progreso=None):
    """Baja el zip de YARA Forge en memoria y guarda el .yar cifrado; el zip original nunca toca el disco.

    Si p.huella (el SHA-256 que da la API de GitHub) no coincide con lo descargado, OSError y no se escribe nada: ni el .parte ni version.txt.
    """
    with abrir(p.url) as r:
        datos = r.read()
    if p.tamano is not None and len(datos) != p.tamano:
        raise OSError(f"la descarga llegó incompleta ({mb(len(datos))} de {mb(p.tamano)})")
    # Sobre los bytes en memoria y antes de escribir nada: un zip que no es el publicado no llega ni al .parte
    if p.huella is not None and (obtenida := hashlib.sha256(datos).hexdigest()) != p.huella:
        raise OSError(f"la descarga no coincide con la huella publicada (SHA-256 {obtenida}, y debía ser {p.huella})")
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            fuente = z.read(next(n for n in z.namelist() if n.endswith(".yar")))
    except (zipfile.BadZipFile, StopIteration, EOFError, zlib.error) as error:
        raise OSError(f"el zip de YARA Forge está cortado o sin .yar: {error}") from error
    if progreso:
        progreso(len(datos), p.tamano)
    nuevo = p.destino.with_name(p.destino.name + ".parte")
    try:
        p.destino.parent.mkdir(parents=True, exist_ok=True)
        with pyzipper.AESZipFile(nuevo, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
            z.setpassword(CLAVE_REGLAS)
            z.writestr("yara-forge-rules-core.yar", fuente)
        os.replace(nuevo, p.destino)
        estatico.cargar_reglas.cache_clear()  # con la ventana abierta, sin esto seguiría con las reglas de antes (o sin reglas) hasta reiniciar
        if p.version:
            VERSION_REGLAS.write_text(p.version)
    finally:
        nuevo.unlink(missing_ok=True)


def pendiente_reglas(espera):
    """Pendiente con las reglas YARA si faltan o hay otra versión en GitHub; None si están al día."""
    version, paquete = ultima_release(API_YARA_FORGE, re.escape(REGLAS_ASSET), espera)
    destino = REGLAS / REGLAS_ZIP
    if not (destino.is_file() and VERSION_REGLAS.is_file()):
        motivo = "no hay copia"
    elif VERSION_REGLAS.read_text() != version:
        motivo = f"tu copia es la {VERSION_REGLAS.read_text()}"
    else:
        return None
    # La API de GitHub da el SHA-256 del asset («sha256:<hex>»); instalar_reglas lo comprueba sobre lo descargado
    # ponytail: si la API no trae digest (o es de otro algoritmo) no hay huella y solo se comprueba el tamaño, como antes. Mejorar: exigirlo si GitHub lo da siempre
    digest = paquete.get("digest") or ""
    huella = digest.removeprefix("sha256:") if digest.startswith("sha256:") else None
    return Pendiente(f"reglas YARA {version}", motivo, paquete["size"], paquete["browser_download_url"], destino, version, instalar_reglas, huella)


def pendiente_herramienta(herramienta, nombre, api, patron, espera):
    """Pendiente con una herramienta descargada (DIE) si falta o hay otra versión en GitHub; None si está al día."""
    version, paquete = ultima_release(api, patron, espera)
    carpeta = herramientas.CARPETA / herramienta
    anotada = carpeta / "version.txt"  # la versión instalada: se escribe dentro de su carpeta al terminar de descomprimir
    if herramientas.ruta(herramienta) is None or not anotada.is_file():
        motivo = "no hay copia"
    elif anotada.read_text() != version:
        motivo = f"tu copia es la {anotada.read_text()}"
    else:
        return None
    huella = (paquete.get("digest") or "").removeprefix("sha256:") or None  # la SHA-256 que publica GitHub del fichero (las releases viejas no la traen)
    return Pendiente(f"{nombre} {version}", motivo, paquete["size"], paquete["browser_download_url"], carpeta, version, instalar, huella)


def pendiente_capa():
    """Pendiente con las reglas y firmas de capa si faltan o no son de la versión de la librería instalada; None si están al día. No usa la red."""
    # La versión sale de la librería y no de la API de GitHub: ahorra peticiones (el límite sin cuenta es de 60 por hora) y es la que tienen que casar
    version = "v" + capa.version.__version__
    carpeta = herramientas.CARPETA / "capa"
    anotada = carpeta / "version.txt"  # la versión de las reglas y firmas instaladas: se escribe dentro de su carpeta al terminar
    if herramientas.datos_capa() is None or not anotada.is_file():
        motivo = "no hay copia"
    elif anotada.read_text() != version:
        motivo = f"tu copia es la {anotada.read_text()}"
    else:
        return None
    return Pendiente(f"reglas y firmas de capa {version}", motivo, None, URL_REGLAS_CAPA.format(version), carpeta, version, instalar_capa)


def pendiente_modelo():
    """Pendiente con el modelo EMBER2024 si falta o su SHA-256 no es la publicada; None si está al día. No usa la red."""
    # La URL está fijada a una revisión de HuggingFace y no hay «versión más nueva» que preguntar: lo único que se comprueba es la copia del disco
    destino = ember.CARPETA / ember.MODELO
    if not destino.is_file():
        motivo = "no hay copia"
    elif sha256(destino) != ember.SHA256:
        motivo = "tu copia no coincide con la huella publicada"
    else:
        return None
    return Pendiente("modelo EMBER2024", motivo, ember.TAMANO, ember.URL, destino, huella=ember.SHA256)


def pendiente_invitado(parte, nombre, version, url, tamano, huella, instalador):
    """Pendiente con una parte del invitado (Python embebible, Noriben) de versión fijada si falta o su version.txt es otra; None si está al día. No usa la red."""
    carpeta = herramientas.INVITADO / parte
    anotada = carpeta / "version.txt"  # se escribe dentro de su carpeta al terminar de instalarla
    if not anotada.is_file():
        motivo = "no hay copia"
    elif anotada.read_text() != version:
        motivo = f"tu copia es la {anotada.read_text()}"
    else:
        return None
    return Pendiente(f"{nombre} {version}", motivo, tamano, url, carpeta, version, instalador, huella)


def pendiente_procmon(espera):
    """Pendiente con Process Monitor si falta o el zip del servidor es de otra fecha que el de tu copia; None si está al día."""
    carpeta = herramientas.INVITADO / "procmon"
    anotada = carpeta / "version.txt"
    with abrir(URL_PROCMON, "HEAD", espera) as r:  # solo las cabeceras: no baja el zip
        tamano = int(r.headers["Content-Length"])
        version = parsedate_to_datetime(r.headers["Last-Modified"]).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")  # la «versión»: Sysinternals no publica otra
    if not anotada.is_file():
        motivo = "no hay copia"
    elif anotada.read_text() != version:
        motivo = f"tu copia es del {anotada.read_text()}"
    else:
        return None
    return Pendiente(f"Process Monitor ({version})", motivo, tamano, URL_PROCMON, carpeta, version, functools.partial(instalar, preparar=preparar_procmon))


def pendiente_lista(nombre, fichero, url, espera, instalador=None):
    """Pendiente con una lista si falta o el servidor tiene una versión más nueva que el fichero del disco; None si está al día."""
    destino = listas.CARPETA / fichero
    with abrir(url, "HEAD", espera) as r:  # solo las cabeceras: no baja el fichero
        longitud = r.headers.get("Content-Length")  # el volcado de MalwareBazaar no la anuncia
        tamano = int(longitud) if longitud else None
        modificado = parsedate_to_datetime(r.headers["Last-Modified"]).timestamp()
    # Solo cuenta la fecha, no el tamaño: el servidor de MalwareBazaar reparte a la vez una copia nueva y otra
    # algo más vieja, de tamaños distintos, y comparar tamaños haría que siempre pareciese desactualizada
    if not destino.is_file():
        motivo = "no hay copia"
    # ponytail: compara la fecha del servidor con la del fichero en este equipo; si el servidor la cambia mientras se descarga, no se nota. Mejorar: guardar la fecha del servidor junto a la copia
    elif destino.stat().st_mtime < modificado:
        motivo = f"el servidor la cambió el {momento(modificado)} y tu copia es del {momento(destino.stat().st_mtime)}"
    else:
        return None
    return Pendiente(nombre, motivo, tamano, url, destino, instalador=instalador)


def pendiente_cscb():
    """Pendiente con la CSCB si falta o tiene más de un día; None si está al día. No pregunta al servidor: solo mira la fecha de la copia."""
    destino = listas.CARPETA / listas.CSCB
    if not destino.is_file():
        motivo = "no hay copia"
    elif time.time() - destino.stat().st_mtime > VIGENCIA_CSCB:
        motivo = f"tu copia es del {momento(destino.stat().st_mtime)} y se renueva cada día"
    else:
        return None
    return Pendiente("Certificados que firman malware (CSCB de MalwareBazaar)", motivo, None, API_MALWAREBAZAAR, destino, instalador=instalar_cscb)


def instalar_cscb(p, progreso=None):
    """Pide la CSCB a la API de MalwareBazaar y la deja en su sitio solo si llegó entera (un JSON con la lista); si no, la copia de antes sigue intacta."""
    datos = urllib.parse.urlencode({"query": "get_cscb"}).encode()
    try:
        with abrir(p.url, "POST", ESPERA, {"Auth-Key": clave_abusech()}, datos) as r:
            respuesta = json.loads(r.read())
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            raise OSError(f"MalwareBazaar no acepta la clave de REMANY_ABUSECH_KEY (HTTP {error.code}): revísala en https://auth.abuse.ch/") from None
        raise
    except ValueError:
        raise OSError("la CSCB de MalwareBazaar no devolvió JSON") from None
    if not isinstance(respuesta, dict) or respuesta.get("query_status") != "ok" or not isinstance(respuesta.get("data"), list):
        raise OSError(f"la CSCB de MalwareBazaar no devolvió la lista (query_status {respuesta.get('query_status') if isinstance(respuesta, dict) else '?'!r})")
    campos = ("serial_number", "issuer_cn", "subject_cn", "thumbprint", "cscb_listed", "cscb_reason", "valid_from", "valid_to")
    certificados = [{k: c.get(k) for k in campos} for c in respuesta["data"] if isinstance(c, dict)]
    p.destino.parent.mkdir(parents=True, exist_ok=True)
    temporal = p.destino.with_name(p.destino.name + ".parte")
    try:
        temporal.write_text(json.dumps({"fecha": datetime.now(timezone.utc).date().isoformat(), "certificados": certificados}, ensure_ascii=False), encoding="utf-8")
        os.replace(temporal, p.destino)
    finally:
        temporal.unlink(missing_ok=True)
    if progreso:
        progreso(p.destino.stat().st_size, None)


def capesolo_aceptado():
    """Si el usuario ha aceptado bajar CAPEsolo, que no declara licencia: REMANY_CAPESOLO=acepto (con setx, como las claves)."""
    return os.environ.get("REMANY_CAPESOLO", "").strip().lower() == "acepto"


def pendiente_capesolo():
    """Pendiente con CAPEsolo (y el Python y los VC++ que necesita dentro de la VM) si el usuario lo aceptó y falta o es de otra versión; None si no. No usa la red."""
    if not capesolo_aceptado():
        return None
    carpeta = herramientas.CARPETA / "capesolo"
    anotada = carpeta / "version.txt"
    if not anotada.is_file():
        motivo = "no hay copia"
    elif anotada.read_text() != CAPESOLO["version"]:
        motivo = f"tu copia es la {anotada.read_text()}"
    else:
        return None
    tamano = CAPESOLO["python"]["tamano"] + sum(f["tamano"] for f in CAPESOLO["pypi"])  # sin los VC++ (~38 MB), que no anuncian un tamaño fijo
    return Pendiente(f"CAPEsolo {CAPESOLO['version']} (con Python {PYTHON_VERSION} y los VC++, para la VM)", motivo, tamano, None, carpeta, CAPESOLO["version"],
                     instalar_capesolo)


def instalar_capesolo(p, progreso=None):
    """Baja todo lo de CAPEsolo a una carpeta nueva (las de PyPI en wheels\\) y, solo si cada huella y la firma de los VC++ cuadran, la deja en su sitio."""
    nueva = p.destino.with_name(p.destino.name + ".parte")
    hechos = 0

    def avance(recibidos, _esperado):
        if progreso:
            progreso(min(hechos + recibidos, p.tamano), p.tamano)  # los VC++ van al final y fuera de p.tamano: la barra se queda llena mientras bajan

    try:
        shutil.rmtree(nueva, ignore_errors=True)  # restos de un intento anterior
        for f, carpeta in ((CAPESOLO["python"], nueva), *((f, nueva / "wheels") for f in CAPESOLO["pypi"])):
            descargar(f["url"], carpeta / f["nombre"], f["tamano"], f["sha256"], avance)
            hechos += f["tamano"]
        for nombre, url in URL_VC.items():
            descargar(url, nueva / nombre, None, None, avance)
            comprobar_firma(nueva / nombre, FIRMANTE_VC)
        (nueva / "version.txt").write_text(p.version)
        shutil.rmtree(p.destino, ignore_errors=True)  # la versión vieja
        os.replace(nueva, p.destino)
    finally:
        shutil.rmtree(nueva, ignore_errors=True)  # tras el replace ya no existe; si algo falló, no deja el temporal


def clave_abusech():
    """La Auth-Key de abuse.ch (la misma del modo conectado) o "" si no está puesta."""
    return clave_de_api("REMANY_ABUSECH_KEY")


def comprobar(sin_circl, espera=ESPERA):
    """Lista de Pendiente: lo que falta o está desactualizado. No descarga nada."""
    pendientes = [pendiente_reglas(espera)]
    if clave := clave_abusech():  # sin clave no se pregunta a las listas de abuse.ch: actualizar() lo dice
        # quote(safe=""): un carácter raro de la clave no cambia la ruta ni mete caracteres de control (http.client pondría la URL entera, clave incluida, en su error)
        escapada = urllib.parse.quote(clave, safe="")
        # ponytail: el volcado de MalwareBazaar se regenera cada hora, así que una copia de más de una hora ya sale como desactualizada y se vuelven a bajar 226 MB. Mejorar: dar por buena una copia de menos de 24 h
        # (a URLhaus y ThreatFox, de 3 y 4 MB, les da igual)
        for nombre, fichero, url, instalador in (
                ("MalwareBazaar", listas.MALWAREBAZAAR, URL_MALWAREBAZAAR, instalar_malwarebazaar),
                ("URLhaus", listas.URLHAUS, URL_URLHAUS, functools.partial(instalar_indicadores, formato=FORMATO_URLHAUS)),
                ("ThreatFox", listas.THREATFOX, URL_THREATFOX, functools.partial(instalar_indicadores, formato=FORMATO_THREATFOX))):
            try:
                pendientes.append(pendiente_lista(nombre, fichero, url.format(escapada), espera, instalador))
            except urllib.error.HTTPError as error:
                if error.code not in (401, 403):
                    raise
                # sin url ni clave en el texto, y sin encadenar el error (que lleva la url)
                raise OSError(f"{nombre} no acepta la clave de REMANY_ABUSECH_KEY (HTTP {error.code}): revísala en https://auth.abuse.ch/") from None
        pendientes.append(pendiente_cscb())
    if not sin_circl:
        pendientes.append(pendiente_lista("CIRCL", listas.CIRCL, URL_CIRCL, espera))
    # Las herramientas, al final: si una falla (p. ej. Defender bloquea la descarga), lo demás ya está al día
    pendientes.append(pendiente_herramienta("die", "Detect It Easy", API_DIE, ZIP_DIE, espera))
    pendientes.append(pendiente_herramienta("innoextract", "innoextract", API_INNOEXTRACT, ZIP_INNOEXTRACT, espera))
    pendientes.append(pendiente_herramienta("innounp", "innounp", API_INNOUNP, ZIP_INNOUNP, espera))
    pendientes.append(pendiente_capa())
    pendientes.append(pendiente_modelo())
    # Las del análisis dinámico, las últimas: Process Monitor es la única que pregunta a un servidor más
    pendientes.append(pendiente_invitado("python", "Python embebible", PYTHON_VERSION, URL_PYTHON, TAMANO_PYTHON, SHA256_PYTHON,
                                         functools.partial(instalar, preparar=preparar_python)))
    pendientes.append(pendiente_invitado("noriben", "Noriben", VERSION_NORIBEN, URL_NORIBEN, None, None,
                                         functools.partial(instalar, preparar=preparar_noriben)))
    pendientes.append(pendiente_procmon(espera))
    pendientes.append(pendiente_invitado("fakenet", "FakeNet-NG", VERSION_FAKENET, URL_FAKENET, TAMANO_FAKENET, SHA256_FAKENET, instalar_fakenet))
    pendientes.append(pendiente_capesolo())  # None si el usuario no lo ha aceptado: la lista de comprobación le dice cómo
    return [p for p in pendientes if p]


def descomprimir(ruta_zip, carpeta):
    """Descomprime un zip en carpeta; si alguna ruta de dentro se saliese de ella, no extrae nada."""
    try:
        z = zipfile.ZipFile(ruta_zip)
    except zipfile.BadZipFile as error:  # no es un OSError, y sin esto «remany actualiza» acabaría con una traza
        # Un zip cortado no tiene directorio central (está al final): es lo que da la integridad cuando la descarga no anuncia su tamaño
        raise OSError(f"el zip descargado está cortado o corrupto: {error}") from error
    except OSError as error:  # Windows Defender lo borra o lo bloquea al terminar de escribirlo si lo detecta como amenaza
        raise OSError(f"no se pudo abrir el zip recién descargado (¿lo ha bloqueado Windows Defender? remAny no cambia sus ajustes): {error}") from error
    with z:
        base = carpeta.resolve()
        for nombre in z.namelist():  # el nombre lo escribe quien hizo el zip: "../x" o "C:/x" escaparían de la carpeta
            if not (base / nombre).resolve().is_relative_to(base):
                raise OSError(f"el zip trae una ruta que se sale de su carpeta: {nombre}")
        z.extractall(carpeta)


def instalar(p, progreso=None, preparar=None):
    """Baja el zip de una herramienta y lo descomprime en su carpeta; si algo falla, no deja la carpeta a medias.

    preparar(carpeta), si se da, corre sobre la carpeta ya descomprimida y ANTES de dejarla en su sitio: comprueba lo bajado o le añade lo que le falta.
    Si lanza un OSError, la copia que hubiera antes sigue intacta.
    """
    zip_descargado = p.destino.with_name(p.destino.name + ".zip")
    nueva = p.destino.with_name(p.destino.name + ".parte")
    try:
        descargar(p.url, zip_descargado, p.tamano, p.huella, progreso)
        shutil.rmtree(nueva, ignore_errors=True)  # restos de un intento anterior
        descomprimir(zip_descargado, nueva)
        if preparar:
            preparar(nueva)
        (nueva / "version.txt").write_text(p.version)
        shutil.rmtree(p.destino, ignore_errors=True)  # la versión vieja
        os.replace(nueva, p.destino)
    finally:
        zip_descargado.unlink(missing_ok=True)
        shutil.rmtree(nueva, ignore_errors=True)  # tras el replace ya no existe; si algo falló, no deja el temporal


def instalar_fakenet(p, progreso=None):
    """Baja el zip de FakeNet-NG en memoria y lo deja CIFRADO (herramientas.CLAVE_FAKENET) en su carpeta, con su version.txt: el zip original nunca toca el disco.

    El Defender del anfitrión lo toma por un troyano (Trojan:Win32/Egairtigado!rfn el 2026-11-03: lleva un controlador para desviar el tráfico) y remAny no
    toca su configuración; se abre dentro de la VM, que va con Defender apagado. Si el tamaño o la huella no coinciden, OSError y no se escribe nada.
    """
    with abrir(p.url) as r:
        datos = r.read()
    if len(datos) != p.tamano:
        raise OSError(f"la descarga llegó incompleta ({mb(len(datos))} de {mb(p.tamano)})")
    if (obtenida := hashlib.sha256(datos).hexdigest()) != p.huella:
        raise OSError(f"la descarga no coincide con la huella fijada (SHA-256 {obtenida}, y debía ser {p.huella})")
    if progreso:
        progreso(len(datos), p.tamano)
    nueva = p.destino.with_name(p.destino.name + ".parte")
    try:
        shutil.rmtree(nueva, ignore_errors=True)  # restos de un intento anterior
        nueva.mkdir(parents=True)
        with pyzipper.AESZipFile(nueva / "fakenet.zip", "w", encryption=pyzipper.WZ_AES) as z:  # sin comprimir: el zip de dentro ya lo está
            z.setpassword(herramientas.CLAVE_FAKENET)
            z.writestr(p.url.rsplit("/", 1)[-1], datos)
        (nueva / "version.txt").write_text(p.version)
        shutil.rmtree(p.destino, ignore_errors=True)  # la versión vieja
        os.replace(nueva, p.destino)
    finally:
        shutil.rmtree(nueva, ignore_errors=True)  # tras el replace ya no existe; si algo falló, no deja el temporal


def preparar_python(carpeta):
    """Al Python embebible le añade pyzipper y su dependencia (Cryptodome, de pycryptodomex), copiados del venv de remAny: el invitado los necesita para abrir el zip AES."""
    # Por qué copiar del venv y no bajar de PyPI: ya están instalados (pyzipper es dependencia de remAny y arrastra pycryptodomex), son los que remAny usa y
    # prueba, no hay otra descarga que verificar y la licencia (pyzipper MIT; pycryptodomex BSD y dominio público) permite copiarlos: sus dist-info, con
    # las licencias, van con ellos. Cryptodome trae sus .pyd cp37-abi3 win_amd64, que valen para este Python 3.12 de 64 bits
    # ponytail: vale mientras el venv sea Windows de 64 bits (el embebible es amd64). Con otra arquitectura habría que bajar las ruedas de PyPI para la del invitado
    sitio = carpeta / "Lib" / "site-packages"
    sitio.mkdir(parents=True)
    for paquete, distribucion in (("pyzipper", "pyzipper"), ("Cryptodome", "pycryptodomex")):
        origen = Path(importlib.util.find_spec(paquete).origin).parent
        shutil.copytree(origen, sitio / paquete, ignore=shutil.ignore_patterns("__pycache__", "*.pyi"))
        for datos in origen.parent.glob(f"{distribucion}-*.dist-info"):
            shutil.copytree(datos, sitio / datos.name)


def preparar_noriben(carpeta):
    """Comprueba que el Noriben.py del zip es el del commit fijado (lo que ejecuta el invitado)."""
    noriben = next(carpeta.rglob("Noriben.py"), None)
    if noriben is None or sha256(noriben) != SHA256_NORIBEN_PY:
        raise OSError(f"el Noriben.py descargado no coincide con el del commit {COMMIT_NORIBEN[:7]} (SHA-256 {SHA256_NORIBEN_PY})")


def preparar_procmon(carpeta):
    """Comprueba la firma Authenticode de cada ejecutable del zip de Process Monitor: tiene que ser válida y de Microsoft Corporation."""
    ejecutables = sorted(carpeta.glob("*.exe"))
    if not ejecutables:
        raise OSError("el zip de Process Monitor no trae ningún ejecutable")
    for exe in ejecutables:
        comprobar_firma(exe, FIRMANTE_PROCMON)


def comprobar_firma(exe, firmante):
    """OSError si exe no lleva una firma Authenticode válida de firmante (lo bajado sin huella fija: Process Monitor, los VC++)."""
    try:
        firma = estatico.verificar_firma(exe)
    except (subprocess.CalledProcessError, ValueError) as error:  # PowerShell falló o no devolvió JSON
        raise OSError(f"no se pudo comprobar la firma de {exe.name}: {error}") from error
    if firma["estado"] != estatico.ESTADOS_FIRMA["Valid"] or estatico.nombre_firmante(firma) != firmante:
        raise OSError(f"{exe.name} no lleva una firma válida de {firmante} (firma {firma['estado']}; firmante: {firma['firmante'] or 'ninguno'})")


def firmas_capa(version):
    """[(nombre, bytes, url)] de las firmas FLIRT (.sig) que capa trae en su repositorio, al tag de la librería. Una petición a la API."""
    with abrir(API_FIRMAS_CAPA.format(version)) as r:
        contenido = json.load(r)
    firmas = [(f["name"], f["size"], f["download_url"]) for f in contenido if f["name"].endswith(".sig")]  # la carpeta trae también un README
    if not firmas:  # sin firmas capa sale con código 1
        raise OSError(f"el repositorio de capa no trae firmas (.sig) en la versión {version}")
    return firmas


def instalar_capa(p, progreso=None):
    """Baja el zip de reglas y las firmas de capa a una carpeta nueva y solo al final la cambia por la buena; si algo falla, no deja nada a medias."""
    # Los nombres de esta instalación son los mismos que dejaba la vía antigua (capa.zip, capa.zip.parte, capa.parte, la carpeta capa con capa.exe):
    # un resto suyo se pisa o se borra aquí, y nada fuera de herramientas\capa* se toca
    zip_descargado = p.destino.with_name(p.destino.name + ".zip")
    nueva = p.destino.with_name(p.destino.name + ".parte")
    try:
        shutil.rmtree(nueva, ignore_errors=True)  # restos de un intento anterior
        descargar(p.url, zip_descargado, p.tamano, progreso=progreso)
        descomprimir(zip_descargado, nueva / "reglas")  # trae una carpeta raíz (capa-rules-9.4.0/ con codeload; el zipball de la API la llama mandiant-capa-rules-<sha>/): capa busca los .yml por dentro
        for nombre, tamano, url in firmas_capa(p.version):
            descargar(url, nueva / "sigs" / Path(nombre).name, tamano)  # .name: el nombre viene de una API, que no escape de sigs
        (nueva / "version.txt").write_text(p.version)
        shutil.rmtree(p.destino, ignore_errors=True)  # la versión vieja
        os.replace(nueva, p.destino)
    finally:
        zip_descargado.unlink(missing_ok=True)
        shutil.rmtree(nueva, ignore_errors=True)  # tras el replace ya no existe; si algo falló, no deja el temporal


def instalar_malwarebazaar(p, progreso=None):
    """Baja el volcado CSV de MalwareBazaar y lo deja en el formato local de siempre (listas.en_malwarebazaar): un zip con full_sha256.txt, una SHA-256 por línea
    más las líneas # (traen la fecha). Solo al final sustituye a la copia que hubiera; si algo falla, esa copia sigue intacta."""
    descargado = p.destino.with_name(p.destino.name + ".csv.zip")
    nuevo = p.destino.with_name(p.destino.name + ".nuevo")
    try:
        descargar(p.url, descargado, p.tamano, progreso=progreso)
        try:
            with (zipfile.ZipFile(descargado) as origen, origen.open("full.csv") as csv,
                  zipfile.ZipFile(nuevo, "w", zipfile.ZIP_DEFLATED) as salida, salida.open("full_sha256.txt", "w") as huellas):
                columnas, filas = False, 0
                for linea in csv:  # en streaming: el CSV descomprimido ocupa cientos de MB
                    if linea.startswith(b"#"):
                        columnas = columnas or linea.startswith(b'# "first_seen_utc","sha256_hash"')
                        huellas.write(linea)
                    elif linea.strip():
                        # Mejor fallar que guardar una lista que nunca encuentra nada: sin la línea de columnas no se sabe cuál es cada columna
                        if not columnas:
                            raise OSError("el volcado de MalwareBazaar cambió de formato (una fila antes de la línea de columnas): remAny no sabe leerlo")
                        # La huella es la 2.ª columna; el split corta antes del nombre de fichero (más a la derecha), que puede traer comillas
                        partes = linea.split(b'"', 4)
                        if len(partes) < 4 or len(partes[3]) != 64:
                            raise OSError("el volcado de MalwareBazaar cambió de formato (una fila sin la SHA-256 donde debía): remAny no sabe leerlo")
                        huellas.write(partes[3] + b"\n")
                        filas += 1
            if not filas:  # una lista vacía sustituiría a una buena
                raise OSError("el volcado de MalwareBazaar no trae ninguna fila")
        except (zipfile.BadZipFile, KeyError, EOFError, zlib.error) as error:
            # Un zip cortado no tiene directorio central (está al final) y uno corrupto falla el CRC al leerlo: es lo que da la integridad, porque la descarga no anuncia su tamaño
            raise OSError(f"el volcado de MalwareBazaar está cortado, corrupto o sin full.csv: {error}") from error
        os.replace(nuevo, p.destino)
    finally:
        descargado.unlink(missing_ok=True)
        nuevo.unlink(missing_ok=True)  # tras el replace ya no existe; si algo falló, no deja el temporal


def campo(texto, largo=60):
    """Un texto de una lista de abuse.ch listo para el TSV: sin tabuladores ni saltos de línea (lo escribe quien alimenta la lista) y recortado. «None» es el nulo del volcado."""
    texto = "".join(c for c in texto.strip() if c.isprintable())[:largo]
    return "" if texto in ("None", "n/a") else texto


def fila_urlhaus(f):
    """(fecha, indicador, amenaza, familia) de una fila de URLhaus: id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter. Sus «tags» hacen de familia."""
    return f[1], f[2], f[5], f[6]


def fila_threatfox(f):
    """Lo mismo de una fila de ThreatFox, o None si no es un indicador de red (sus hashes ya los cubre MalwareBazaar): first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type, fk_malware, malware_alias, malware_printable..."""
    return (f[0], f[2], f[4], f[7]) if f[3] in ("domain", "url", "ip:port") else None


# (miembro del zip, el principio de la línea # que declara las columnas, cómo se lee una fila): lo que distingue un volcado de otro
FORMATO_URLHAUS = ("csv.txt", "# id,dateadded,url,url_status,last_online,threat,tags", fila_urlhaus)
FORMATO_THREATFOX = ("full.csv", '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable"', fila_threatfox)


def instalar_indicadores(p, progreso=None, formato=None):
    """Baja el volcado CSV de URLhaus o de ThreatFox (formato dice cuál) y lo deja en el formato local de listas.indicador: un zip con indicadores.tsv, ordenado,
    una línea por (clave, coincide, tipo, amenaza, familia) con su fecha más antigua y cuántas filas son. De cada dominio, ip:puerto o URL guarda su clave («e»: él mismo)
    y, si es una URL o un ip:puerto, también la de su host («h»). Una fila rara (valor mal formado, comillas rotas...) se salta, no tira el volcado; si no queda ninguna,
    es que cambió de formato y falla. Solo al final sustituye a la copia que hubiera; si algo falla, esa copia sigue intacta."""
    # ponytail: lee y convierte en memoria (~85.000 indicadores de URLhaus y ~76.000 de ThreatFox: descarga + conversión ~6-7 s cada uno, medido; 1,8 y 1,1 MB en disco).
    # Si el volcado crece mucho, escribir el TSV por trozos en vez de juntarlo todo antes
    miembro, columnas, leer = formato
    descargado = p.destino.with_name(p.destino.name + ".csv.zip")
    nuevo = p.destino.with_name(p.destino.name + ".nuevo")
    entradas = {}  # (clave, coincide, tipo, amenaza, familia) → [cuántas, fecha más antigua]
    actualizada, leidas, con_columnas = "# Last updated: ?", 0, False
    try:
        descargar(p.url, descargado, p.tamano, progreso=progreso)
        try:
            with zipfile.ZipFile(descargado) as origen, origen.open(miembro) as volcado:
                for linea in volcado:  # en streaming, como el de MalwareBazaar
                    linea = linea.decode("utf-8", "replace").rstrip("\r\n")
                    if linea.startswith("#"):
                        con_columnas = con_columnas or linea.startswith(columnas)
                        if linea.startswith("# Last updated:"):
                            actualizada = campo(linea, 80)
                    elif linea.strip():
                        # Mejor fallar que guardar una lista que nunca encuentra nada: sin la línea de columnas no se sabe cuál es cada columna
                        if not con_columnas:
                            raise OSError(f"el volcado de {p.nombre} cambió de formato (una fila antes de la línea de columnas): remAny no sabe leerlo")
                        try:
                            # csv fila a fila: unas comillas rotas en una fila no se tragan las siguientes. skipinitialspace: ThreatFox separa con «", "»
                            fila = leer(next(csv.reader([linea], skipinitialspace=True), []))
                            if fila is None:
                                continue
                            fecha, valor, amenaza, familia = fila
                            tipo, normal, host = listas.analizar(valor)
                        except (csv.Error, IndexError, ValueError):  # una fila rota u hostil: no vale como indicador, pero no tira el volcado
                            continue
                        leidas += 1
                        fecha, amenaza, familia = campo(fecha[:10], 10), campo(amenaza), campo(familia)
                        for clave, coincide in [(normal, "e")] + ([(host, "h")] if tipo in ("url", "ip:puerto") else []):
                            cuantas, desde = entradas.get((clave, coincide, tipo, amenaza, familia), (0, fecha))
                            entradas[clave, coincide, tipo, amenaza, familia] = (cuantas + 1, min(desde, fecha) if fecha else desde)
            if not leidas:  # una lista vacía sustituiría a una buena
                raise OSError(f"el volcado de {p.nombre} no trae ningún dominio, IP ni URL que remAny sepa leer (¿cambió de formato?)")
            with zipfile.ZipFile(nuevo, "w", zipfile.ZIP_DEFLATED) as salida, salida.open(listas.INDICADORES, "w") as tsv:
                tsv.write(f"{actualizada}\n# Indicadores de red leídos: {leidas}\n# clave, coincide (e: él mismo; h: su host), tipo, amenaza, familia, fecha, cuántas\n".encode())
                for (clave, coincide, tipo, amenaza, familia), (cuantas, fecha) in sorted(entradas.items()):
                    tsv.write(f"{clave}\t{coincide}\t{tipo}\t{amenaza}\t{familia}\t{fecha}\t{cuantas}\n".encode())
        except (zipfile.BadZipFile, KeyError, EOFError, zlib.error) as error:
            # Un zip cortado no tiene directorio central (está al final) y uno corrupto falla el CRC al leerlo: es lo que da la integridad, porque la descarga no anuncia su tamaño
            raise OSError(f"el volcado de {p.nombre} está cortado, corrupto o sin {miembro}: {error}") from error
        os.replace(nuevo, p.destino)
    finally:
        descargado.unlink(missing_ok=True)
        nuevo.unlink(missing_ok=True)  # tras el replace ya no existe; si algo falló, no deja el temporal


def actualizar(sin_circl=False, pendientes=None, evento=None):
    """Descarga lo pendiente; si el aviso ya lo comprobó, se lo pasa en pendientes y no se vuelve a comprobar.

    Con evento(dict), la ventana recibe las fases (comprobando, descargando, progreso, hecho, al_dia) y aquí no se imprime nada;
    sin evento, imprime igual que siempre la terminal.
    """
    if sin_circl and evento:
        evento({"estado": "mensaje", "texto": "CIRCL: omitido (sin CIRCL)"})
    elif sin_circl:
        print("CIRCL: omitido (--sin-circl)")
    if not clave_abusech():  # comprobar() no pregunta a las listas de abuse.ch sin clave
        omitida = ("MalwareBazaar, URLhaus y ThreatFox: omitidas (falta la clave gratuita de abuse.ch: consíguela en https://auth.abuse.ch/ "
                   "y ponla con setx REMANY_ABUSECH_KEY tu-clave, en una terminal nueva)")
        if evento:
            evento({"estado": "mensaje", "texto": omitida})
        else:
            print(omitida)
    if pendientes is None:
        if evento:
            evento({"estado": "comprobando"})
        pendientes = comprobar(sin_circl)
    if not pendientes:
        if evento:
            evento({"estado": "al_dia"})
        else:
            print("Todo al día.")
        return
    total = len(pendientes)
    for indice, p in enumerate(pendientes):
        if evento:
            evento({"estado": "descargando", "nombre": p.nombre, "motivo": p.motivo, "tamano": p.tamano, "indice": indice, "total": total})
        else:
            print(f"{p.nombre}: descargando {mb(p.tamano)} ({p.motivo})...")

        def progreso(recibidos, tamano, indice=indice, p=p):
            if evento:
                evento({"estado": "progreso", "nombre": p.nombre, "recibidos": recibidos, "tamano": tamano, "indice": indice, "total": total})

        if p.instalador:
            p.instalador(p, progreso)
        else:
            descargar(p.url, p.destino, p.tamano, p.huella, progreso)
            if p.version:
                VERSION_REGLAS.write_text(p.version)  # la última: si algo falla antes, la próxima vez vuelve a descargar
        if evento:
            evento({"estado": "hecho", "nombre": p.nombre, "indice": indice, "total": total})
        else:
            print(f"{p.nombre}: hecho")


def avisar():
    """Antes de analizar: dice si hay datos nuevos y, en una terminal, ofrece actualizarlos."""
    if ULTIMA_COMPROBACION.is_file() and time.time() - ULTIMA_COMPROBACION.stat().st_mtime < CADA:
        return
    try:
        pendientes = comprobar(sin_circl=False, espera=ESPERA_AVISO)
    except Exception:  # sin red, servidor caído, respuesta rara...: el aviso nunca debe romper el análisis
        pendientes = []
    ULTIMA_COMPROBACION.parent.mkdir(parents=True, exist_ok=True)
    ULTIMA_COMPROBACION.touch()  # también si falló: hasta dentro de 24 h no se vuelve a intentar
    if not pendientes:
        return
    print("Hay datos nuevos: " + ", ".join(f"{p.nombre} ({mb(p.tamano)})" for p in pendientes) + ".")
    if sys.stdin.isatty() and sys.stdout.isatty() and input("¿Actualizar ahora? [s/N] ").strip().lower() == "s":
        try:
            actualizar(pendientes=pendientes)
        except (OSError, HTTPException) as error:  # la descarga sí la pidió el usuario: si falla, se lo dice y sigue con el análisis
            print(f"error: no se pudo actualizar: {error}")
    else:
        print("Para actualizar cuando quieras: remany actualiza")
