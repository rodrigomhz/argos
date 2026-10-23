import ipaddress
import mmap
import re
import struct
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

CARPETA = Path.home() / "argos-datos" / "listas"
MALWAREBAZAAR = "malwarebazaar-sha256.zip"
CIRCL = "circl-hashlookup-full.bloom"
# Indicadores de red (dominios, ip:puerto, URL) de abuse.ch. Cada zip lleva un TSV ordenado con las líneas «clave, coincide, tipo, amenaza, familia, fecha, cuántas»
URLHAUS = "urlhaus-indicadores.zip"
THREATFOX = "threatfox-indicadores.zip"
INDICADORES = "indicadores.tsv"  # el único miembro de esos zips
LISTAS_INDICADORES = (("URLhaus", URLHAUS), ("ThreatFox", THREATFOX))  # el orden es el del informe
ETIQUETA_DNS = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")  # una etiqueta de un nombre de dominio (con guion bajo: en las listas aparece)
ESQUEMA = re.compile(r"[a-z][a-z0-9+.-]{0,9}")  # http, https, ftp, tftp...

MASCARA_64 = 0xFFFFFFFFFFFFFFFF
# Constantes del filtro de Bloom de DCSO (github.com/DCSO/flor: filter.py y fnv.py)
OFFSET_FNV = 14695981039346656037
PRIMO_FNV = 1099511628211
M1 = 18446744073709551557
G = 18446744073709550147


def fnv1_64(dato):
    h = OFFSET_FNV
    for byte in dato:
        h = (h * PRIMO_FNV) & MASCARA_64
        h ^= byte
    return h


def en_malwarebazaar(sha256):
    """(esta, fecha de la lista), o None si falta el fichero de la lista."""
    ruta = CARPETA / MALWAREBAZAAR
    if not ruta.is_file():
        return None
    buscada = sha256.encode()
    fecha = "?"
    # ponytail: recorre ~1,15 millones de líneas en cada consulta (~3,5 s si no está); si molesta, ordenar la lista y buscar a saltos
    with zipfile.ZipFile(ruta) as z, z.open("full_sha256.txt") as f:
        for linea in f:
            if linea.startswith(b"# Last updated:"):
                fecha = linea.split()[3].decode()  # "# Last updated: 2026-10-06 13:39:18 UTC #"
            elif linea.strip() == buscada:
                return True, fecha
    return False, fecha


def en_circl(sha1):
    """(esta, fecha de descarga), o None si falta el fichero de la lista. El filtro se equivoca 1 de cada 10.000 veces."""
    ruta = CARPETA / CIRCL
    if not ruta.is_file():
        return None
    fecha = datetime.fromtimestamp(ruta.stat().st_mtime).date().isoformat()
    valor = sha1.upper().encode()  # CIRCL consulta la SHA-1 en hexadecimal mayúsculas
    with ruta.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as filtro:
        flags, _n, _p, k, m, _N = struct.unpack("<QQdQQQ", filtro[:48])
        if flags & 0xFF != 1:
            raise ValueError(f"versión de filtro no soportada: {flags & 0xFF}")
        hn = fnv1_64(valor) % M1
        for _ in range(k):
            hn = ((hn * G) & MASCARA_64) % M1
            pos = hn % m
            if not filtro[48 + pos // 8] & (1 << (pos % 8)):
                return False, fecha
    return True, fecha


def _servidor(host):
    """El host de un indicador en su forma de siempre (IP comprimida; dominio en minúsculas y punycode); ValueError si no es ni una IP ni un dominio con punto."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    host = host.lower().removesuffix(".")
    try:
        host = host.encode("idna").decode("ascii")  # un dominio con acentos (keró.hu) se busca y se envía como xn--ker-...
    except UnicodeError:
        raise ValueError("dominio mal formado") from None
    etiquetas = host.split(".")
    # ponytail: sin lista de sufijos públicos: «a.b» vale aunque b no sea un TLD real. Un nombre sin punto (localhost, intranet) no es un indicador de red
    if len(host) > 253 or len(etiquetas) < 2 or etiquetas[-1].isdigit() or not all(ETIQUETA_DNS.fullmatch(e) for e in etiquetas):
        raise ValueError("dominio mal formado")
    return host


def analizar(valor):
    """(tipo, normalizado, host) de un dominio, una IP, «ip:puerto» (IPv4) o una URL bien formados; ValueError si es otra cosa.

    tipo: dominio | ip | ip:puerto | url. normalizado: esquema, dominio e IP en su forma canónica, ruta y consulta tal cual y sin fragmento.
    host: el dominio o la IP sin puerto ni ruta; es lo ÚNICO de un indicador que sale a los servicios en línea. Es la única puerta de los indicadores:
    lo que no pase por aquí no se busca en las listas ni sale del equipo. Se rechaza lo que lleve espacios o caracteres de control (urlsplit los borra
    en silencio), una URL con usuario (podría llevar una contraseña) y una ruta que no sea ASCII.
    """
    valor = valor.strip()
    if not valor or len(valor) > 2048 or not valor.isprintable() or " " in valor:
        raise ValueError("indicador vacío, demasiado largo o con espacios o caracteres de control")
    try:
        ip = str(ipaddress.ip_address(valor))
        return "ip", ip, ip
    except ValueError:
        pass
    if "://" in valor:
        partes = urlsplit(valor)  # lanza ValueError con un puerto o una IPv6 mal escritos
        puerto = partes.port
        if not ESQUEMA.fullmatch(partes.scheme) or not partes.hostname or "@" in partes.netloc or puerto == 0 or not (partes.path + partes.query).isascii():
            raise ValueError("URL mal formada")
        host = _servidor(partes.hostname)
        servidor = (f"[{host}]" if ":" in host else host) + (f":{puerto}" if puerto else "")
        return "url", f"{partes.scheme}://{servidor}{partes.path or '/'}" + (f"?{partes.query}" if partes.query else ""), host
    host, dos_puntos, puerto = valor.partition(":")
    if not dos_puntos:
        host = _servidor(host)
        return "dominio", host, host
    if not (puerto.isascii() and puerto.isdigit() and 0 < int(puerto) < 65536):
        raise ValueError("puerto mal formado")
    try:
        ip = str(ipaddress.IPv4Address(host))
    except ValueError:
        raise ValueError("ip:puerto solo con una IPv4") from None
    return "ip:puerto", f"{ip}:{int(puerto)}", ip


def indicador(valor):
    """(coincidencias, fechas), o None si no está descargada ninguna de las listas de indicadores; ValueError si valor no es un indicador bien formado.

    Busca el valor normalizado y su host (el de una URL o el IP de un ip:puerto) en la lista de URLhaus y en la de ThreatFox, las que haya.
    fechas: {lista: fecha de la lista} de las que se miraron, para decir «no figura» en cada una. coincidencias: lo que dicen, primero las exactas y luego las
    de host: [{"lista", "coincide": "exacta" | "host", "tipo", "amenaza", "familia", "fecha": la más antigua, "cuantas"}]. «host» quiere decir que el
    indicador mismo no está, pero sí su dominio o su IP: otra URL del mismo host, otro puerto... La «familia» de URLhaus son sus etiquetas.
    """
    _tipo, normal, host = analizar(valor)
    claves = [normal] + ([host] if host != normal else [])
    coincidencias, fechas = [], {}
    for lista, fichero in LISTAS_INDICADORES:
        ruta = CARPETA / fichero
        if not ruta.is_file():
            continue
        # ponytail: lee el TSV entero en cada consulta (12,4 MB el de URLhaus y 6,9 MB el de ThreatFox, descomprimidos: ~75 ms las dos, medido). Si molesta, buscar a saltos en el fichero, que está ordenado
        with zipfile.ZipFile(ruta) as z:
            contenido = z.read(INDICADORES)
        fecha = re.search(rb"^# Last updated: (\S+)", contenido, re.M)  # la línea de la fuente: «# Last updated: 2026-10-22 23:02:06 (UTC)»
        fechas[lista] = fecha[1].decode() if fecha else "?"
        for clave in claves:
            marca = b"\n" + clave.encode() + b"\t"  # las líneas de datos empiezan por la clave y un tabulador; las de comentario, por #
            i = contenido.find(marca)
            while i != -1:
                fin = contenido.find(b"\n", i + 1)
                _, coincide, tipo, amenaza, familia, desde, cuantas = contenido[i + 1:fin].decode("utf-8", "replace").split("\t")
                coincidencias.append({"lista": lista, "coincide": "exacta" if clave == normal and coincide == "e" else "host", "tipo": tipo,
                                      "amenaza": amenaza, "familia": familia, "fecha": desde, "cuantas": int(cuantas)})
                i = contenido.find(marca, fin)
    if not fechas:
        return None
    coincidencias.sort(key=lambda c: (c["coincide"] != "exacta", -c["cuantas"]))
    return coincidencias, fechas
