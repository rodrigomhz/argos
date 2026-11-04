import ipaddress
import json
import socket
import urllib.error
import urllib.parse
from http.client import HTTPException

from remany import __version__, clave_de_api, listas
from remany.actualiza import abrir

# Consulta por huella a tres servicios. Solo sale la SHA-256: el fichero no se envía a ningún sitio
URL_CIRCL = "https://hashlookup.circl.lu/lookup/sha256/{}"  # sin clave
URL_MALWAREBAZAAR = "https://mb-api.abuse.ch/api/v1/"  # Auth-Key gratuita en https://auth.abuse.ch/
URL_VIRUSTOTAL = "https://www.virustotal.com/api/v3/files/{}"  # clave gratuita: 4 consultas por minuto y 500 al día
# Consulta por indicador de red (reputacion): a estos tres solo sale el host, nunca una URL entera
URL_URLHAUS = "https://urlhaus-api.abuse.ch/v1/host/"  # la misma Auth-Key de MalwareBazaar
URL_THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"  # la misma Auth-Key
URL_VIRUSTOTAL_DOMINIO = "https://www.virustotal.com/api/v3/domains/{}"
URL_VIRUSTOTAL_IP = "https://www.virustotal.com/api/v3/ip_addresses/{}"

# ponytail: 10 s es por operación del socket (conectar, cada lectura), no total; las tres consultas van una detrás de otra, así que en el peor caso
# (todo caído) son 30 s por fichero. Lo normal es menos de 1 s por servicio. Mejorar: un hilo por servicio y un plazo total
ESPERA = 10

def _limpio(valor, largo=80):
    """Un texto que viene del servicio, listo para la terminal: sin caracteres de control (un nombre de fichero podría llevar secuencias de escape) y recortado."""
    texto = "".join(c for c in str(valor) if c.isprintable())
    return texto if len(texto) <= largo else texto[: largo - 1] + "…"


def _con(titulo, partes):
    """«titulo (a, b)» solo con las partes que vienen: los servicios no siempre traen todos los campos."""
    partes = [p for p in partes if p]
    return titulo + (f" ({', '.join(partes)})" if partes else "")


def _motivo(error):
    """El motivo corto de un fallo. A propósito no usa str(error): ninguna clave puede acabar en un mensaje."""
    causa = getattr(error, "reason", error)  # URLError guarda la causa real en .reason (casi siempre otra excepción, a veces un texto)
    if not isinstance(causa, Exception):
        causa = error
    if isinstance(causa, TimeoutError):
        return f"sin respuesta en {ESPERA} s"
    if isinstance(causa, socket.gaierror):
        return "no se resuelve el nombre del servidor (¿sin red?)"
    if isinstance(causa, (OSError, HTTPException)):
        return f"sin conexión ({type(causa).__name__})"
    return "respuesta con formato inesperado"  # JSON con otra forma (KeyError, TypeError...)


def _pedir(url, cabeceras=None, datos=None):
    """(código HTTP, JSON o None). Un 4xx o 5xx también es respuesta, y con ellos hablan los servicios; sin respuesta, deja pasar la excepción de la red."""
    cabeceras = {"User-Agent": f"remany/{__version__}", **(cabeceras or {})}
    try:
        with abrir(url, "POST" if datos else "GET", ESPERA, cabeceras, datos) as r:
            codigo, cuerpo = r.status, r.read()
    except urllib.error.HTTPError as error:
        codigo, cuerpo = error.code, error.read()
    try:
        return codigo, json.loads(cuerpo)
    except ValueError:  # no es JSON (ni UTF-8): quien llama decide si le importaba
        return codigo, None


def _fallo(codigo, limite="el servicio limita las consultas (HTTP 429): prueba más tarde"):
    """Lo que no es ni 200 ni 404. El texto sale de aquí y no de lo que conteste el servidor."""
    if codigo == 429:
        return {"estado": "límite", "detalle": limite}
    if codigo in (401, 403):
        return {"estado": "error", "detalle": f"acceso denegado (HTTP {codigo}; ¿clave incorrecta?)"}
    return {"estado": "error", "detalle": f"respuesta inesperada (HTTP {codigo})"}


def circl(sha256, clave):
    codigo, datos = _pedir(URL_CIRCL.format(sha256))
    if codigo == 404:
        return {"estado": "no figura", "detalle": "no figura"}
    if codigo != 200 or not isinstance(datos, dict):
        return _fallo(codigo)
    nombre = _limpio(datos.get("FileName") or "")
    producto = _limpio((datos.get("ProductCode") or {}).get("ProductName") or "")
    conocido = _con("software conocido", [nombre, producto and f"producto: {producto}"])
    # KnownMalicious solo viene si alguna fuente de CIRCL lo marcó (EICAR: malshare.com). Puede venir solo, sin nombre ni producto (un fichero de 4 bytes
    # de texto sale así): entonces no hay software que decir que conocemos. Y puede venir con ellos: EICAR figura también porque venía en una distribución de Linux
    if fuente := datos.get("KnownMalicious"):
        return {"estado": "malware", "detalle": f"MARCADO COMO MALICIOSO por {_limpio(fuente)}" + (f"; figura como {conocido}" if nombre or producto else "")}
    # CIRCL (NSRL) recoge software publicado, no software seguro: conocido no es seguro
    return {"estado": "conocido", "detalle": f"{conocido}; no garantiza que sea seguro"}


def malwarebazaar(sha256, clave):
    codigo, datos = _pedir(URL_MALWAREBAZAAR, {"Auth-Key": clave}, urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode())
    if codigo != 200 or not isinstance(datos, dict):
        return _fallo(codigo)
    estado = datos.get("query_status")
    if estado == "hash_not_found":
        return {"estado": "no figura", "detalle": "no figura"}
    if estado != "ok":
        return {"estado": "error", "detalle": f"respondió {_limpio(estado)}"}
    muestra = datos["data"][0]
    etiquetas = muestra.get("tags")
    detalle = _con("MALWARE CONOCIDO", [
        muestra.get("signature") and f"familia {_limpio(muestra['signature'])}",
        muestra.get("first_seen") and f"vista por primera vez el {_limpio(muestra['first_seen'])}",
        muestra.get("file_type") and f"tipo {_limpio(muestra['file_type'])}",
        etiquetas and "etiquetas: " + ", ".join(_limpio(e) for e in etiquetas),
    ])
    return {"estado": "malware", "detalle": detalle}


def virustotal(sha256, clave):
    return _virustotal(URL_VIRUSTOTAL.format(sha256), clave)


def _virustotal(url, clave):
    """Lo que dice VirusTotal de un fichero, un dominio o una IP: los tres traen last_analysis_stats."""
    codigo, datos = _pedir(url, {"x-apikey": clave})
    if codigo == 404:
        return {"estado": "no figura", "detalle": "no figura"}
    if codigo != 200 or not isinstance(datos, dict):
        return _fallo(codigo, "límite de la cuota gratuita (4 consultas por minuto y 500 al día): espera un poco o usa --sin-red")
    atributos = datos["data"]["attributes"]
    cuenta = atributos["last_analysis_stats"]
    malos, sospechosos = cuenta.get("malicious", 0), cuenta.get("suspicious", 0)
    # M son los motores que llegaron a analizar: sin los que dieron tiempo agotado, fallo o «tipo no soportado»
    total = malos + sospechosos + cuenta.get("undetected", 0) + cuenta.get("harmless", 0)
    if not total:
        return {"estado": "conocido", "detalle": "figura, pero todavía sin análisis de ningún motor"}
    etiqueta = (atributos.get("popular_threat_classification") or {}).get("suggested_threat_label")
    detalle = _con(f"{malos} de {total} motores lo detectan", [
        sospechosos and f"{sospechosos} más lo ven sospechoso",
        etiqueta and f"etiqueta sugerida: {_limpio(etiqueta)}",
    ])
    if not malos:
        detalle += "; no garantiza que sea seguro"
    return {"estado": "malware" if malos else "conocido", "detalle": detalle}


def _lista(valor):
    """valor si es una lista; si no, una vacía: lo que devuelve un servicio es dato no fiable y un campo puede venir con otro tipo."""
    return valor if isinstance(valor, list) else []


# Los nombres de primer nivel reservados (RFC 2606 y 6761, y .local de mDNS, RFC 6762): no existen en internet, y VirusTotal contesta HTTP 400 a uno .example
DOMINIOS_RESERVADOS = ("example", "test", "invalid", "localhost", "local")


def _ip(host):
    """La IP (ipaddress) de un host, o None si es un nombre de dominio."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def urlhaus(indicador, clave):
    """URLhaus por host. indicador es lo que da listas.analizar: (tipo, normalizado, host); solo se envía el host.

    «malware» solo si alguna de las URL que detalla el servicio sigue en línea (decisión del 23-10). Un host que URLhaus tiene pero con todas sus URL fuera de línea es
    «visto antes»: un dato, sin alarma (medido: example.com sale por un honeypot, con las etiquetas cowrie y honeypot y ninguna URL en línea)."""
    codigo, datos = _pedir(URL_URLHAUS, {"Auth-Key": clave}, urllib.parse.urlencode({"host": indicador[2]}).encode())
    if codigo != 200 or not isinstance(datos, dict):
        return _fallo(codigo)
    estado = datos.get("query_status")
    if estado == "no_results":
        return {"estado": "no figura", "detalle": "no figura"}
    if estado != "ok":
        return {"estado": "error", "detalle": f"respondió {_limpio(estado)}"}
    urls = [u for u in datos["urls"] if isinstance(u, dict)]
    if not urls:  # «ok» sin una sola URL: o cambió la forma de la respuesta o no es un host de la lista; decir «no figura» sería arriesgado
        raise ValueError("ok sin URL")
    total = str(datos.get("url_count"))
    etiquetas = sorted({t for u in urls for t in _lista(u.get("tags")) if isinstance(t, str)})
    etiquetas = etiquetas and "etiquetas: " + ", ".join(_limpio(t, 30) for t in etiquetas[:5])
    en_linea = sum(u.get("url_status") == "online" for u in urls)
    if not en_linea:
        # El servicio puede detallar menos URL de las que cuenta (example.com: url_count 4, una en la lista): si es así, se dice, y no se afirma lo que no se vio
        detalle = "ninguna activa" + (f" (el servicio detalla {len(urls)} de ellas)" if total.isdecimal() and int(total) > len(urls) else "")
        # date_added es cuándo se añadió la URL: la API de host no trae cuándo estuvo en línea por última vez
        ultima = max((u["date_added"] for u in urls if isinstance(u.get("date_added"), str)), default=None)
        partes = (f"{total if total.isdigit() else len(urls)} URL", detalle, ultima and f"última añadida el {_limpio(ultima)}", etiquetas)
        return {"estado": "visto antes", "detalle": "estuvo en URLhaus: " + ", ".join(p for p in partes if p)}
    detalle = _con("HOST CON MALWARE CONOCIDO", [
        f"{total if total.isdigit() else len(urls)} URL en URLhaus",
        f"{en_linea} en línea",
        datos.get("firstseen") and f"vista por primera vez el {_limpio(datos['firstseen'])}",
        etiquetas,
    ])
    return {"estado": "malware", "detalle": detalle}


def threatfox(indicador, clave):
    """ThreatFox con search_ioc por el host. Sin coincidencia exacta (exact_match false): devuelve los IOC que lo contienen, y aquí se descartan los que solo
    lo llevan dentro (11.2.3.4 contiene 1.2.3.4) comparando el host de cada uno."""
    _tipo, normal, host = indicador
    cuerpo = json.dumps({"query": "search_ioc", "search_term": host, "exact_match": False}).encode()
    codigo, datos = _pedir(URL_THREATFOX, {"Auth-Key": clave, "Content-Type": "application/json"}, cuerpo)
    if codigo != 200 or not isinstance(datos, dict):
        return _fallo(codigo)
    estado = datos.get("query_status")
    if estado == "no_result":
        return {"estado": "no figura", "detalle": "no figura"}
    if estado != "ok":
        return {"estado": "error", "detalle": f"respondió {_limpio(estado)}"}
    if not isinstance(datos["data"], list):
        raise ValueError("ok sin lista de IOC")
    propios = []  # (¿es exactamente este indicador?, IOC)
    for ioc in datos["data"]:
        try:
            _t, normal_ioc, host_ioc = listas.analizar(ioc["ioc"])
        except (TypeError, KeyError, AttributeError, ValueError):  # no es un dict con un valor de red bien formado (un hash, por ejemplo)
            continue
        if host_ioc == host:
            propios.append((normal_ioc == normal, ioc))
    if not propios:
        return {"estado": "no figura", "detalle": "no figura"}
    valores = lambda campo: sorted({_limpio(i[campo], 30) for _, i in propios if isinstance(i.get(campo), str) and i[campo]})
    primera = min((i["first_seen"] for _, i in propios if isinstance(i.get("first_seen"), str)), default=None)
    familias, amenazas = valores("malware_printable"), valores("threat_type")
    detalle = _con("IOC CONOCIDO" if any(exacto for exacto, _ in propios) else "HOST CONOCIDO", [
        f"{len(propios)} IOC en ThreatFox",
        familias and "familia " + ", ".join(familias[:3]),
        amenazas and "tipo " + ", ".join(amenazas[:3]),
        primera and f"visto por primera vez el {_limpio(primera)}",
    ])
    return {"estado": "malware", "detalle": detalle}


def virustotal_red(indicador, clave):
    """VirusTotal por dominio o por IP: el host del indicador, escapado para la ruta."""
    host = indicador[2]
    return _virustotal((URL_VIRUSTOTAL_IP if _ip(host) else URL_VIRUSTOTAL_DOMINIO).format(urllib.parse.quote(host, safe="")), clave)


COMO_ABUSECH = "consíguela gratis en https://auth.abuse.ch/"
COMO_VIRUSTOTAL = "cuenta gratuita en https://www.virustotal.com/, la clave está en tu perfil"
# (nombre, función, variable de entorno de la clave, cómo conseguirla); el orden es el del informe
SERVICIOS = (
    ("CIRCL", circl, None, None),
    ("MalwareBazaar", malwarebazaar, "REMANY_ABUSECH_KEY", COMO_ABUSECH),
    ("VirusTotal", virustotal, "REMANY_VT_KEY", COMO_VIRUSTOTAL),
)
# Lo mismo para un indicador de red: sus funciones reciben lo que da listas.analizar en vez de una huella
SERVICIOS_RED = (
    ("URLhaus", urlhaus, "REMANY_ABUSECH_KEY", COMO_ABUSECH),
    ("ThreatFox", threatfox, "REMANY_ABUSECH_KEY", COMO_ABUSECH),
    ("VirusTotal", virustotal_red, "REMANY_VT_KEY", COMO_VIRUSTOTAL),
)


def consultar(sha256):
    """{servicio: {"estado": conocido | malware | no figura | sin clave | límite | error, "detalle": el texto para el informe}}, en el orden de SERVICIOS.
    Nunca lanza una excepción ni lleva una clave en ningún texto. Un servicio sin clave no recibe ninguna petición."""
    return _preguntar(SERVICIOS, sha256)


def no_sale(valor):
    """Por qué un indicador de red no sale del equipo (no está bien formado, es una IP privada o reservada, o un dominio reservado), o None si puede salir."""
    try:
        host = listas.analizar(valor)[2]
        privada = (ip := _ip(host)) is not None and not ip.is_global
    except (ValueError, AttributeError):  # AttributeError: no es ni un texto
        return "no es un dominio, una IP, ip:puerto ni una URL bien formados: no sale del equipo"
    if privada:
        return "es una IP privada o reservada: no sale del equipo"
    if ip is None and host.rstrip(".").rsplit(".", 1)[-1].lower() in DOMINIOS_RESERVADOS:
        return "es un dominio reservado, que no existe en internet: no sale del equipo"
    return None


def reputacion(valor, servicios=None):
    """Lo mismo que consultar() para un indicador de red (dominio, IP, ip:puerto o URL), en el orden de SERVICIOS_RED.

    Solo sale el HOST: de una URL, sin su ruta ni su consulta (pueden llevar un identificador o una clave); de un ip:puerto, la IP. Lo que no sea un indicador
    bien formado, o sea una IP privada o reservada (no_sale), no sale del equipo: cada servicio queda en «error» con el motivo y sin petición.
    servicios: los nombres de SERVICIOS_RED a los que se pregunta (None: a todos); el análisis dinámico los usa para la cuota de VirusTotal."""
    servicios = tuple(servicio for servicio in SERVICIOS_RED if servicios is None or servicio[0] in servicios)
    if error := no_sale(valor):
        return {nombre: {"estado": "error", "detalle": error} for nombre, *_ in servicios}
    return _preguntar(servicios, listas.analizar(valor))


def _preguntar(servicios, indicador):
    """consultar() y reputacion(): pregunta a cada servicio con lo que le toque (una huella, un indicador analizado). Nunca lanza ni lleva una clave en un texto."""
    resultados = {}
    for nombre, consulta, variable, como in servicios:
        clave = clave_de_api(variable) if variable else None
        if variable and not clave:
            resultados[nombre] = {"estado": "sin clave", "detalle": f"sin clave ({como}; ponla con setx {variable} tu-clave, en una terminal nueva)"}
            continue
        try:
            resultado = consulta(indicador, clave)
        except Exception as error:  # sin red, DNS, tiempo agotado, JSON raro...: la consulta nunca debe romper el análisis
            resultado = {"estado": "error", "detalle": _motivo(error)}
        if clave:  # por si un servicio devolviera la clave en un texto suyo
            resultado["detalle"] = resultado["detalle"].replace(clave, "***")
        resultados[nombre] = resultado
    return resultados
