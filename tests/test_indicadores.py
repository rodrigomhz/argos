# Se lanza con: python tests/test_indicadores.py (no usa la red ni toca tu remany-datos ni tus claves: los volcados son zips falsos en una carpeta temporal, los servicios son falsos y las claves, inventadas)
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import socket
import zipfile
from pathlib import Path

from remany import __main__ as principal
from remany import __version__, actualiza, analisis, enlinea, listas
from remany.actualiza import Pendiente

CLAVE_AB, CLAVE_VT = "clave-secreta-ab-1234", "clave-secreta-vt-5678"
for variable in ("REMANY_ABUSECH_KEY", "REMANY_VT_KEY", "ARGOS_ABUSECH_KEY", "ARGOS_VT_KEY"):  # lo que haya en tu entorno no cuenta (ni las ARGOS_ de antes, que también valen): cada caso pone lo suyo
    os.environ.pop(variable, None)

# 1. analizar(): lo que es un indicador de red bien formado, su forma normal y su host; todo lo demás es ValueError
VALIDOS = {
    "Example.COM": ("dominio", "example.com", "example.com"),
    "  example.com.  ": ("dominio", "example.com", "example.com"),
    "1.2.3.4": ("ip", "1.2.3.4", "1.2.3.4"),
    "::1": ("ip", "::1", "::1"),
    "1.2.3.4:0443": ("ip:puerto", "1.2.3.4:443", "1.2.3.4"),
    "HTTP://Evil.COM:8080/Ruta/X?q=1#fragmento": ("url", "http://evil.com:8080/Ruta/X?q=1", "evil.com"),  # esquema y host en minúsculas; la ruta, tal cual; sin fragmento
    "http://evil.com": ("url", "http://evil.com/", "evil.com"),
    "tftp://91.92.42.213/phantom.sh": ("url", "tftp://91.92.42.213/phantom.sh", "91.92.42.213"),
    "http://[::1]:80/x": ("url", "http://[::1]:80/x", "::1"),
    "keró.hu": ("dominio", "xn--ker-ina.hu", "xn--ker-ina.hu"),  # punycode: es lo que se busca y lo que sale
    "http://keró.hu/x": ("url", "http://xn--ker-ina.hu/x", "xn--ker-ina.hu"),
    "a_b.example.com": ("dominio", "a_b.example.com", "a_b.example.com"),
}
for valor, esperado in VALIDOS.items():
    assert listas.analizar(valor) == esperado, (valor, listas.analizar(valor))
INVALIDOS = ["", "   ", "a b.com", "evil.com/x", "http://u:p@evil.com/", "http://evil.com:0/", "http://evil.com:99999/", "localhost", "1.2.3", "01.2.3.4", "a..b.com",
             "http://evil.com/\x00", "http://evil.com/\x1b[31m", "evil.com\r\nHost: x", "http://evil.com/ñ", "x" * 64 + ".com", "evil.com:80", "evil.com:", "1.2.3.4:0",
             "1.2.3.4:70000", "1.2.3.4:80:90", "http:///x", "http://evil%2ecom/", "-a.com", "a-.com", "a.b.123", "javascript:alert(1)", "a/b.com", "http://" + "a." * 2000 + "com/"]
for valor in INVALIDOS:
    try:
        listas.analizar(valor)
        raise AssertionError(f"debía rechazar {valor!r}")
    except ValueError:
        pass

# 2. Conversión de los volcados (falsos y con filas hostiles) al formato local
CABECERA_UH = (
    "################################################################\r\n"
    "# abuse.ch URLhaus Database Dump (CSV)                         #\r\n"
    "# Last updated: 2026-10-22 23:02:06 (UTC)                      #\r\n"
    "################################################################\r\n"
    "#\r\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\r\n"
)
CABECERA_TF = (
    "################################################################\r\n"
    "# ThreatFox IOCs: additions - CSV format (full dump)           #\r\n"
    "# Last updated: 2026-10-22 22:40:48 UTC                        #\r\n"
    "################################################################\r\n"
    "#\r\n"
    '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"\r\n'
)
COLUMNAS_UH, COLUMNAS_TF = CABECERA_UH.splitlines()[-1], CABECERA_TF.splitlines()[-1]


def uh(fecha, url, etiquetas="Mozi"):
    return f'"1","{fecha}","{url}","online","{fecha}","malware_download","{etiquetas}","https://urlhaus.abuse.ch/url/1/","reportero"\r\n'


def tf(fecha, valor, tipo, amenaza="botnet_cc", familia="Vidar"):
    return f'"{fecha}", "1", "{valor}", "{tipo}", "{amenaza}", "win.x", "None", "{familia}", "", "100", "True", "None", "t", "0", "reportero"\r\n'


HASH = "e9" * 32
FILAS_UH = [
    uh("2026-10-22 23:02:06", "http://115.50.21.67:35222/i"),
    uh("2026-10-21 10:00:00", "http://Evil.COM/a", "emotet"),
    uh("2026-10-20 10:00:00", "http://evil.com/b", "emotet"),  # mismo host y mismas etiquetas: cuentan juntas, con la fecha más antigua
    uh("2026-10-19 10:00:00", "http://usuario:clave@usuario.example/x"),  # con usuario: fuera
    uh("2026-10-19 10:00:00", "http://espacio.example/a b"),  # con espacio: fuera
    uh("2026-10-19 10:00:00", "http://tabulador.example/a\tb"),  # con un tabulador (rompería el TSV): fuera
    uh("2026-10-18 10:00:00", "http://controles.example/", "Mo\tzi\x1b[31m"),  # etiquetas hostiles: se limpian
    uh("2026-10-18 10:00:00", "http://sinetiqueta.example/", "None"),  # «None» es el nulo del volcado
    '"9","2026-10-17","http://comillas.example/a","online","x","malware_download","t"ag","l","r"\r\n',  # comillas rotas: no tira el volcado ni se traga la fila siguiente
    '"10","2026"\r\n',  # fila corta
    uh("2026-10-17 10:00:00", "http://largo.example/" + "a" * 200000),  # un campo mayor que el límite de csv: csv.Error
    uh("2026-10-16 10:00:00", "http://keró.hu/x"),
    uh("2026-10-15 10:00:00", "tftp://91.92.42.213/phantom.sh", "x" * 200),  # etiquetas largas: recortadas
    "\r\n",
]
FILAS_TF = [
    tf("2026-10-22 22:40:48", "https://xh.ach888.org/ty/", "url"),
    tf("2026-10-22 22:37:47", "Job-In-Europe.com.ua", "domain", "payload_delivery", "StrelaStealer"),
    tf("2026-10-22 22:00:00", "156.240.41.80:8877", "ip:port", familia="VShell"),
    tf("2026-10-22 22:01:00", "156.240.41.80:8878", "ip:port", familia="VShell"),
    tf("2026-10-22 22:35:09", HASH, "sha256_hash", "payload", "AMOS"),  # los hashes los cubre MalwareBazaar: fuera
    tf("2026-05-27 00:00:00", "keró.hu", "domain", "payload_delivery", "ClearFake"),
    tf("2026-05-27 00:00:00", "tabulador.example\tx", "domain"),  # fuera
    tf("2026-05-27 00:00:00", "http://usuario:clave@usuario.example/", "url"),  # fuera
    tf("2026-05-27 00:00:00", "localhost", "domain"),  # no es un dominio con punto: fuera
    '"2026-10-22", "5"\r\n',  # fila corta
    tf("2026-05-26 00:00:00", "dos.example", "domain", familia="None"),
    tf("2026-05-25 00:00:00", 'http://comillas.example/a""b', "url"),  # el CSV escapa la comilla duplicándola
]
CSV_UH = (CABECERA_UH + "".join(FILAS_UH)).encode()
CSV_TF = (CABECERA_TF + "".join(FILAS_TF) + "# Number of entries: 11\r\n").encode()


def zipear(ruta, contenido, miembro):
    with zipfile.ZipFile(ruta, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(miembro, contenido)
    return ruta


def instalar(origen, lista, destino):
    formato = actualiza.FORMATO_URLHAUS if lista == "URLhaus" else actualiza.FORMATO_THREATFOX
    actualiza.instalar_indicadores(Pendiente(lista, "no hay copia", None, origen.as_uri(), destino), formato=formato)


def rechaza(origen, lista, destino, trozo):
    """instalar_indicadores tiene que lanzar OSError con trozo en el texto, dejar intacta la copia de antes y no dejar ningún temporal."""
    buena = destino.read_bytes()
    destino.write_bytes(b"copia de antes")
    ficheros = sorted(f.name for f in destino.parent.iterdir())
    try:
        instalar(origen, lista, destino)
        raise AssertionError("debía fallar")
    except OSError as error:
        assert trozo in str(error), error
    assert destino.read_bytes() == b"copia de antes" and sorted(f.name for f in destino.parent.iterdir()) == ficheros, list(destino.parent.iterdir())
    destino.write_bytes(buena)


def tsv(destino):
    with zipfile.ZipFile(destino) as z:
        assert z.namelist() == [listas.INDICADORES], z.namelist()
        return z.read(listas.INDICADORES).decode()


def datos(texto):
    """Las líneas de datos de un TSV, como listas de 7 campos."""
    filas = [l.split("\t") for l in texto.splitlines() if not l.startswith("#")]
    assert all(len(f) == 7 for f in filas), filas  # ni un tabulador ni un salto de más en ningún campo
    return filas


carpeta_real, reales = listas.CARPETA, {n: getattr(actualiza, n) for n in ("pendiente_reglas", "pendiente_lista", "pendiente_herramienta", "pendiente_capa", "pendiente_modelo",
                                                                       "pendiente_invitado", "pendiente_procmon")}
abrir_real, claves_reales = enlinea.abrir, {v: os.environ.get(v) for v in ("REMANY_ABUSECH_KEY", "REMANY_VT_KEY")}
principal.avisar = lambda: None
principal.migrar_datos = lambda: None  # la migración de la carpeta de datos es otro asunto (test_migracion): este test no mueve la tuya
with tempfile.TemporaryDirectory(prefix="remany-test-indicadores-") as nombre_tmp:
    tmp = Path(nombre_tmp)
    listas.CARPETA = tmp / "listas"
    listas.CARPETA.mkdir()
    destino_uh, destino_tf = listas.CARPETA / listas.URLHAUS, listas.CARPETA / listas.THREATFOX
    try:
        origen_uh, origen_tf = zipear(tmp / "uh.zip", CSV_UH, "csv.txt"), zipear(tmp / "tf.zip", CSV_TF, "full.csv")
        # Sin las listas, no hay nada que decir: None
        assert listas.indicador("example.com") is None
        instalar(origen_uh, "URLhaus", destino_uh)
        # Con una sola, se mira esa y se dice cuál se miró
        assert listas.indicador("example.com") == ([], {"URLhaus": "2026-10-22"})
        instalar(origen_tf, "ThreatFox", destino_tf)
        assert sorted(f.name for f in listas.CARPETA.iterdir()) == [listas.THREATFOX, listas.URLHAUS]  # sin temporales

        texto_uh, texto_tf = tsv(destino_uh), tsv(destino_tf)
        assert texto_uh.startswith("# Last updated: 2026-10-22 23:02:06 (UTC)") and texto_tf.startswith("# Last updated: 2026-10-22 22:40:48 UTC")
        claves_uh = [f[0] for f in datos(texto_uh)]
        assert claves_uh == sorted(claves_uh) and "\x1b" not in texto_uh  # ordenado; el ESC de unas etiquetas hostiles no llega al fichero
        assert set(claves_uh) == {"http://115.50.21.67:35222/i", "115.50.21.67", "http://evil.com/a", "http://evil.com/b", "evil.com", "http://controles.example/", "controles.example",
                                  "http://sinetiqueta.example/", "sinetiqueta.example", "http://comillas.example/a", "comillas.example", "http://xn--ker-ina.hu/x", "xn--ker-ina.hu",
                                  "tftp://91.92.42.213/phantom.sh", "91.92.42.213"}, set(claves_uh)  # ni usuario, ni espacio, ni tabulador, ni campo enorme, ni fila corta
        por_clave = {(f[0], f[1]): f[2:] for f in datos(texto_uh)}
        assert por_clave["evil.com", "h"] == ["url", "malware_download", "emotet", "2026-10-20", "2"], por_clave["evil.com", "h"]  # dos URL, la fecha más antigua
        assert por_clave["http://evil.com/a", "e"] == ["url", "malware_download", "emotet", "2026-10-21", "1"]
        assert por_clave["controles.example", "h"][2] == "Mozi[31m" and por_clave["sinetiqueta.example", "h"][2] == ""
        assert por_clave["91.92.42.213", "h"][2] == "x" * 60  # recortado
        claves_tf = [f[0] for f in datos(texto_tf)]
        assert set(claves_tf) == {"https://xh.ach888.org/ty/", "xh.ach888.org", "job-in-europe.com.ua", "156.240.41.80:8877", "156.240.41.80:8878", "156.240.41.80", "xn--ker-ina.hu",
                                  "dos.example", 'http://comillas.example/a"b', "comillas.example"}, set(claves_tf)  # ni el hash, ni los hostiles
        por_clave = {(f[0], f[1]): f[2:] for f in datos(texto_tf)}
        assert por_clave["156.240.41.80", "h"] == ["ip:puerto", "botnet_cc", "VShell", "2026-10-22", "2"]
        assert por_clave["job-in-europe.com.ua", "e"] == ["dominio", "payload_delivery", "StrelaStealer", "2026-10-22", "1"]  # el dominio, en minúsculas
        assert por_clave["dos.example", "e"][2] == ""

        # 3. La búsqueda normaliza el valor y mira también el host
        def busca(valor):
            coincidencias, fechas = listas.indicador(valor)
            assert fechas == {"URLhaus": "2026-10-22", "ThreatFox": "2026-10-22"}, fechas
            return [(c["lista"], c["coincide"], c["tipo"], c["familia"], c["fecha"], c["cuantas"]) for c in coincidencias]

        assert busca("EVIL.com") == [("URLhaus", "host", "url", "emotet", "2026-10-20", 2)]  # una URL de ese host; el dominio en sí no está
        assert busca("HTTP://EVIL.COM/a") == [("URLhaus", "exacta", "url", "emotet", "2026-10-21", 1), ("URLhaus", "host", "url", "emotet", "2026-10-20", 2)]  # la URL y, aparte, su host
        assert busca("http://evil.com/zzz") == [("URLhaus", "host", "url", "emotet", "2026-10-20", 2)]  # otra URL del mismo host: solo el host
        assert busca("115.50.21.67") == [("URLhaus", "host", "url", "Mozi", "2026-10-22", 1)]
        assert busca("http://115.50.21.67:35222/i")[0] == ("URLhaus", "exacta", "url", "Mozi", "2026-10-22", 1)
        assert busca("156.240.41.80:8877")[0] == ("ThreatFox", "exacta", "ip:puerto", "VShell", "2026-10-22", 1)
        assert busca("156.240.41.80:9999") == [("ThreatFox", "host", "ip:puerto", "VShell", "2026-10-22", 2)]  # otro puerto de la misma IP
        assert busca("Job-In-Europe.COM.ua.") == [("ThreatFox", "exacta", "dominio", "StrelaStealer", "2026-10-22", 1)]
        assert busca("keró.hu")[0][:3] == ("ThreatFox", "exacta", "dominio") and busca("xn--ker-ina.hu")[0][:2] == ("ThreatFox", "exacta") and len(busca("xn--ker-ina.hu")) == 2  # también el host de una URL de URLhaus
        assert busca("http://comillas.example/a") == [("URLhaus", "exacta", "url", 'tag"', "2026-10-17", 1), ("URLhaus", "host", "url", 'tag"', "2026-10-17", 1),
                                                      ("ThreatFox", "host", "url", "Vidar", "2026-05-25", 1)]  # las comillas rotas dan unas etiquetas raras, pero la fila entra y las de después también
        assert busca('http://comillas.example/a"b')[0] == ("ThreatFox", "exacta", "url", "Vidar", "2026-05-25", 1)  # y la comilla escapada de ThreatFox se lee entera
        assert busca("no-figura.example") == [] and busca("http://no-figura.example/x?y=1") == []
        for malo in INVALIDOS[:12]:
            try:
                listas.indicador(malo)
                raise AssertionError(f"debía rechazar {malo!r}")
            except ValueError:
                pass

        # 4. Un volcado cortado, corrupto, sin su miembro o que cambió de formato: OSError y la copia de antes intacta, sin temporales
        for lista, destino, origen, csv_ in (("URLhaus", destino_uh, origen_uh, CSV_UH), ("ThreatFox", destino_tf, origen_tf, CSV_TF)):
            miembro = "csv.txt" if lista == "URLhaus" else "full.csv"
            columnas = COLUMNAS_UH if lista == "URLhaus" else COLUMNAS_TF
            cortado = tmp / "cortado.zip"
            cortado.write_bytes(origen.read_bytes()[:-30])
            rechaza(cortado, lista, destino, "cortado, corrupto")
            corrupto = bytearray(origen.read_bytes())
            corrupto[corrupto.rfind(b"PK\x01\x02") + 16] ^= 0xFF  # el CRC-32 del CSV en el directorio central: los datos se leen enteros y solo al final no cuadra
            (tmp / "corrupto.zip").write_bytes(corrupto)
            rechaza(tmp / "corrupto.zip", lista, destino, "cortado, corrupto")
            rechaza(zipear(tmp / "sin-csv.zip", csv_, "otro.csv"), lista, destino, f"sin {miembro}")
            sin_columnas = csv_.replace(columnas.encode(), b"# otras columnas")
            rechaza(zipear(tmp / "sin-columnas.zip", sin_columnas, miembro), lista, destino, "antes de la línea de columnas")
            rechaza(zipear(tmp / "vacio.zip", (CABECERA_UH if lista == "URLhaus" else CABECERA_TF).encode(), miembro), lista, destino, "ningún dominio, IP ni URL")
            solo_rotas = (CABECERA_UH + '"1","x"\r\n') if lista == "URLhaus" else (CABECERA_TF + tf("2026-01-01", HASH, "sha256_hash"))  # nada que sepa leer: es que cambió
            rechaza(zipear(tmp / "rotas.zip", solo_rotas.encode(), miembro), lista, destino, "ningún dominio, IP ni URL")

        # 5. comprobar(): un 401 o un 403 de URLhaus o ThreatFox da OSError con su nombre y sin url ni clave (el de MalwareBazaar, en test_malwarebazaar.py)
        llamadas, rechazada = [], ["ThreatFox"]

        def lista_falsa(nombre, fichero, url, espera, instalador=None):
            llamadas.append(nombre)
            if nombre == rechazada[0]:
                raise urllib.error.HTTPError(url, 403, "mensaje del servidor", {}, io.BytesIO())

        for nombre in ("pendiente_reglas", "pendiente_herramienta", "pendiente_capa", "pendiente_modelo", "pendiente_invitado", "pendiente_procmon"):
            setattr(actualiza, nombre, lambda *args, **kwargs: None)
        actualiza.pendiente_lista = lista_falsa
        os.environ["REMANY_ABUSECH_KEY"] = CLAVE_AB
        for nombre in ("URLhaus", "ThreatFox"):
            rechazada[0] = nombre
            llamadas.clear()
            try:
                actualiza.comprobar(sin_circl=True)
                raise AssertionError("debía rechazar la clave")
            except OSError as error:
                texto = "".join(traceback.format_exception(error))
                assert str(error).startswith(f"{nombre} no acepta la clave") and "HTTP 403" in str(error) and "auth.abuse.ch" in str(error), error
                assert CLAVE_AB not in texto and "urlhaus-api" not in texto and "threatfox-api" not in texto and not isinstance(error, urllib.error.HTTPError), texto
            assert llamadas == ["MalwareBazaar", "URLhaus", "ThreatFox"][: 2 if nombre == "URLhaus" else 3], llamadas
        for nombre, funcion in reales.items():
            setattr(actualiza, nombre, funcion)
        os.environ.pop("REMANY_ABUSECH_KEY")

        # 6. La orden «remany indicador»: lista local, y en línea solo si no se pide --sin-red; todo lo que sale pasa por visible()
        def lanzar(*argumentos):
            sys.argv = ["remany", "indicador", *argumentos]
            salida = io.StringIO()
            with contextlib.redirect_stdout(salida):
                principal.main()
            return salida.getvalue()

        enlinea.abrir = lambda *args, **kwargs: (_ for _ in ()).throw(BaseException(f"no debía pedirse nada: {args}"))  # BaseException: un except Exception no la tragaría
        salida = lanzar("HTTP://115.50.21.67:35222/i", "--sin-red")
        assert salida == ("Indicador: http://115.50.21.67:35222/i (url)\n"
                          "Listas:  URLhaus (lista del 2026-10-22): ESTE INDICADOR FIGURA (url, malware_download, etiquetas Mozi, desde 2026-10-22)\n"
                          "           EL HOST FIGURA en 1 entrada (url, malware_download, etiquetas Mozi, desde 2026-10-22)\n"
                          "         ThreatFox (lista del 2026-10-22): no figura\n"
                          "En línea: omitido (--sin-red)\n"), salida
        salida = lanzar("156.240.41.80", "--sin-red")
        assert "ThreatFox (lista del 2026-10-22): EL HOST FIGURA en 2 entradas (ip:puerto, botnet_cc, familia VShell, desde 2026-10-22)" in salida and "URLhaus (lista del 2026-10-22): no figura" in salida, salida
        listas.CARPETA = tmp / "vacia"
        salida = lanzar("example.com", "--sin-red")
        assert "URLhaus: no disponible (falta urlhaus-indicadores.zip; ejecuta «remany actualiza»)" in salida and "ThreatFox: no disponible (falta threatfox-indicadores.zip" in salida, salida
        listas.CARPETA = tmp / "listas"
        for malo in ("ev il", "http://u:p@evil.com/", "\x1b[31mevil.com"):  # mal formado: error, sin traza, sin pedir nada y con el escape escapado
            try:
                lanzar(malo)
                raise AssertionError("debía fallar")
            except SystemExit as error:
                assert str(error.code).startswith("error: «") and "no es un dominio, una IP" in str(error.code) and "\x1b" not in str(error.code), error.code
        # Una lista tocada a mano con caracteres de control: no llegan a la terminal. Y más de MOSTRAR_COINCIDENCIAS: las demás, contadas
        hostil = zipear(tmp / "hostil.zip", ("# Last updated: 2026-10-22\n" + "".join(f"muchos.example\th\turl\tamenaza\t\x1b[31mfam{i}\t2026-10-{10 + i}\t{i + 1}\n" for i in range(7))).encode(), listas.INDICADORES)
        hostil.replace(destino_uh)
        salida = lanzar("muchos.example", "--sin-red")
        assert "\x1b" not in salida and "\\x1b[31mfam6" in salida and "… y 2 más" in salida and salida.count("EL HOST FIGURA") == 5, salida  # primero las de más entradas

        # 7. reputacion(): los servicios, con respuestas falsas
        peticiones = []  # (url, método, cabeceras, datos)
        respuestas = {}  # "urlhaus-api" | "threatfox-api" | "virustotal" → (código, cuerpo) o una excepción que lanzar

        class SeLlamo(BaseException):
            """BaseException a propósito: reputacion() se traga las Exception, y esto tiene que reventar el test si alguien pide algo."""

        class Respuesta:
            def __init__(self, codigo, cuerpo):
                self.status, self.cuerpo = codigo, cuerpo

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self.cuerpo

        def abrir_falso(url, metodo="GET", espera=None, cabeceras=None, datos=None):
            peticiones.append((url, metodo, cabeceras, datos))
            respuesta = respuestas[next(s for s in ("urlhaus-api", "threatfox-api", "virustotal") if s in url)]
            if isinstance(respuesta, BaseException):
                raise respuesta
            codigo, cuerpo = respuesta
            if not isinstance(cuerpo, bytes):
                cuerpo = (cuerpo if isinstance(cuerpo, str) else json.dumps(cuerpo)).encode()
            if codigo >= 400:  # como urllib: los 4xx y 5xx son una excepción que lleva el cuerpo
                raise urllib.error.HTTPError(url, codigo, "x", {}, io.BytesIO(cuerpo))
            return Respuesta(codigo, cuerpo)

        def abrir_prohibido(*args, **kwargs):
            raise SeLlamo(f"no debía pedirse nada: {args}")

        enlinea.abrir = abrir_falso
        SERVICIOS = ["URLhaus", "ThreatFox", "VirusTotal"]
        NO_FIGURA = {"uh": (200, {"query_status": "no_results"}), "tf": (200, {"query_status": "no_result", "data": "Your search did not yield any results"}),
                     "vt": (404, {"error": {"code": "NotFoundError"}})}

        def reputacion(valor="evil.com", claves=(CLAVE_AB, CLAVE_VT), **respuesta):
            """reputacion(valor) con las claves puestas (None: sin poner) y lo que contesta cada servicio (por defecto, «no figura»)."""
            for variable, clave in zip(("REMANY_ABUSECH_KEY", "REMANY_VT_KEY"), claves):
                if clave is None:
                    os.environ.pop(variable, None)
                else:
                    os.environ[variable] = clave
            caso = NO_FIGURA | respuesta
            respuestas.update({"urlhaus-api": caso["uh"], "threatfox-api": caso["tf"], "virustotal": caso["vt"]})
            peticiones.clear()
            resultado = enlinea.reputacion(valor)
            assert list(resultado) == SERVICIOS  # siempre los tres, en este orden
            for r in resultado.values():
                assert set(r) == {"estado", "detalle"} and isinstance(r["detalle"], str)
                assert CLAVE_AB not in r["detalle"] + r["estado"] and CLAVE_VT not in r["detalle"] + r["estado"]  # la clave no sale en ningún texto
            return resultado

        def estado(servicio, valor="evil.com", **respuesta):
            return reputacion(valor, **respuesta)[servicio]

        # 7.1 La forma de las peticiones: solo el HOST, la clave en la cabecera de cada servicio y el User-Agent de remAny
        reputacion("Evil.COM")
        assert [(u, m) for u, m, _, _ in peticiones] == [("https://urlhaus-api.abuse.ch/v1/host/", "POST"), ("https://threatfox-api.abuse.ch/api/v1/", "POST"),
                                                         ("https://www.virustotal.com/api/v3/domains/evil.com", "GET")], peticiones
        uh_c, tf_c, vt_c = (c for _, _, c, _ in peticiones)
        assert uh_c == {"User-Agent": f"remany/{__version__}", "Auth-Key": CLAVE_AB}
        assert tf_c == {"User-Agent": f"remany/{__version__}", "Auth-Key": CLAVE_AB, "Content-Type": "application/json"}
        assert vt_c == {"User-Agent": f"remany/{__version__}", "x-apikey": CLAVE_VT}
        assert peticiones[0][3] == b"host=evil.com" and json.loads(peticiones[1][3]) == {"query": "search_ioc", "search_term": "evil.com", "exact_match": False} and peticiones[2][3] is None
        # De una URL sale el host, nunca la ruta ni la consulta (un identificador, una clave); de ip:puerto, la IP; las IP van a /ip_addresses/; un dominio con acentos, en punycode
        for valor, host, vt in (("https://evil.com/panel/SECRETO123?token=SECRETO456#SECRETO789", "evil.com", "domains/evil.com"), ("http://156.240.41.80:8080/x?clave=SECRETO", "156.240.41.80", "ip_addresses/156.240.41.80"),
                                ("156.240.41.80:8877", "156.240.41.80", "ip_addresses/156.240.41.80"), ("8.8.8.8", "8.8.8.8", "ip_addresses/8.8.8.8"), ("keró.hu", "xn--ker-ina.hu", "domains/xn--ker-ina.hu"),
                                ("http://[2606:4700::1111]/x", "2606:4700::1111", "ip_addresses/2606%3A4700%3A%3A1111"), ("A_b.Example.com.", "a_b.example.com", "domains/a_b.example.com")):
            reputacion(valor)
            enviado = repr(peticiones)
            assert "SECRETO" not in enviado and "panel" not in enviado and "8080" not in enviado and "8877" not in enviado and "token" not in enviado, enviado
            assert peticiones[0][3] == f"host={host.replace(':', '%3A')}".encode() and json.loads(peticiones[1][3])["search_term"] == host and peticiones[2][0].endswith("/api/v3/" + vt), peticiones
            assert all(u.isascii() for u, *_ in peticiones)

        # 7.2 URLhaus: malware conocido (con lo que no se fía del servicio recortado y comprobado), no figura, otro estado y lo que no encaje
        ok = {"query_status": "ok", "host": "evil.com", "firstseen": "2023-03-28 11:35:11 UTC", "url_count": "4",
              "urls": [{"url_status": "online", "tags": ["automated", "cowrie"]}, {"url_status": "offline", "tags": None}, {"url_status": "offline", "tags": "honeypot"}, "basura", 5, None]}
        r = estado("URLhaus", uh=(200, ok))
        assert r == {"estado": "malware", "detalle": "HOST CON MALWARE CONOCIDO (4 URL en URLhaus, 1 en línea, vista por primera vez el 2023-03-28 11:35:11 UTC, etiquetas: automated, cowrie)"}, r
        r = estado("URLhaus", uh=(200, ok | {"url_count": "x\x1b[31m", "firstseen": "\x1b[31mayer" + "z" * 200, "urls": [{"url_status": "online", "tags": ["\x1b[31mrojo", 7, "a" * 100]}]}))
        assert r["estado"] == "malware" and "1 URL en URLhaus" in r["detalle"] and "\x1b" not in r["detalle"] and "…" in r["detalle"] and "7" not in r["detalle"], r
        assert estado("URLhaus") == {"estado": "no figura", "detalle": "no figura"}
        # Calvo, 23-10: un host que URLhaus tuvo sale en rojo solo si alguna de sus URL sigue en línea; si no, «visto antes», sin alarma
        visto = {"query_status": "ok", "url_count": "2", "urls": [{"url_status": "offline", "date_added": "2026-10-20", "tags": ["cowrie", "honeypot"]},
                                                                 {"url_status": "offline", "date_added": "2026-10-21", "tags": None}]}
        assert estado("URLhaus", uh=(200, visto)) == {
            "estado": "visto antes", "detalle": "estuvo en URLhaus: 2 URL, ninguna activa, última añadida el 2026-10-21, etiquetas: cowrie, honeypot"}
        r = estado("URLhaus", uh=(200, visto | {"url_count": "4"}))  # el servicio detalla menos de las que cuenta: no se afirma lo que no se vio
        assert r["estado"] == "visto antes" and "ninguna activa (el servicio detalla 2 de ellas)" in r["detalle"], r
        assert estado("URLhaus", uh=(200, visto | {"urls": [{"url_status": "online"}]}))["estado"] == "malware"  # una sola activa ya es alarma
        assert estado("URLhaus", uh=(200, {"query_status": "invalid_host"})) == {"estado": "error", "detalle": "respondió invalid_host"}
        for raro in ({"query_status": "ok"}, {"query_status": "ok", "urls": []}, {"query_status": "ok", "urls": "x"}, {"query_status": "ok", "urls": 5}, {"query_status": "ok", "urls": ["x"]}, {"nada": 1}, []):
            r = estado("URLhaus", uh=(200, raro))
            assert r["estado"] == "error", (raro, r)
        assert estado("URLhaus", uh=(401, {"query_status": "unauthorized"})) == {"estado": "error", "detalle": "acceso denegado (HTTP 401; ¿clave incorrecta?)"}
        assert estado("URLhaus", uh=(429, {}))["estado"] == "límite"

        # 7.3 ThreatFox: IOC exacto o del host, descartando los que solo contienen el texto buscado y lo que no sea un IOC de red; no figura, otro estado y lo que no encaje
        def ioc(valor, malware="Vidar", amenaza="botnet_cc", visto="2026-01-01 00:00:00 UTC"):
            return {"ioc": valor, "ioc_type": "x", "threat_type": amenaza, "malware_printable": malware, "first_seen": visto}

        datos_tf = [ioc("evil.com"), ioc("http://evil.com/x", visto="2025-12-31 00:00:00 UTC"), ioc("evil.com.otro.example"), ioc("noevil.com"), ioc(HASH), ioc("11.2.3.4:80"), 5, None, {"ioc": 5}, {"ioc": "x y"}, {}]
        r = estado("ThreatFox", tf=(200, {"query_status": "ok", "data": datos_tf}))
        assert r == {"estado": "malware", "detalle": "IOC CONOCIDO (2 IOC en ThreatFox, familia Vidar, tipo botnet_cc, visto por primera vez el 2025-12-31 00:00:00 UTC)"}, r
        r = estado("ThreatFox", valor="http://evil.com/zzz", tf=(200, {"query_status": "ok", "data": datos_tf}))  # ninguno es esta URL: solo el host
        assert r["estado"] == "malware" and r["detalle"].startswith("HOST CONOCIDO (2 IOC"), r
        r = estado("ThreatFox", valor="1.2.3.4", tf=(200, {"query_status": "ok", "data": [ioc("1.2.3.4:80", "Cobalt\x1b[31mStrike"), ioc("11.2.3.4:80"), ioc("21.2.3.45:80")]}))  # el 11.2.3.4 contiene 1.2.3.4 pero no es esa IP
        assert r == {"estado": "malware", "detalle": "HOST CONOCIDO (1 IOC en ThreatFox, familia Cobalt[31mStrike, tipo botnet_cc, visto por primera vez el 2026-01-01 00:00:00 UTC)"}, r
        assert estado("ThreatFox", valor="1.2.3.4", tf=(200, {"query_status": "ok", "data": [ioc("11.2.3.4:80")]})) == {"estado": "no figura", "detalle": "no figura"}
        assert estado("ThreatFox") == {"estado": "no figura", "detalle": "no figura"}
        assert estado("ThreatFox", tf=(200, {"query_status": "illegal_search_term", "data": "x"})) == {"estado": "error", "detalle": "respondió illegal_search_term"}
        for raro in ({"query_status": "ok"}, {"query_status": "ok", "data": "x"}, {"query_status": "ok", "data": {"a": 1}}, {"nada": 1}, []):
            r = estado("ThreatFox", tf=(200, raro))
            assert r["estado"] == "error", (raro, r)
        assert estado("ThreatFox", tf=(401, {}))["detalle"] == "acceso denegado (HTTP 401; ¿clave incorrecta?)" and estado("ThreatFox", tf=(429, {}))["estado"] == "límite"

        # 7.4 VirusTotal por dominio o IP: la misma lectura que por huella
        def respuesta_vt(malicious, suspicious, undetected, harmless):
            return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "undetected": undetected, "harmless": harmless, "timeout": 0}}}}

        assert estado("VirusTotal", vt=respuesta_vt(3, 1, 60, 6)) == {"estado": "malware", "detalle": "3 de 70 motores lo detectan (1 más lo ven sospechoso)"}
        assert estado("VirusTotal", valor="8.8.8.8", vt=respuesta_vt(0, 0, 60, 10)) == {"estado": "conocido", "detalle": "0 de 70 motores lo detectan; no garantiza que sea seguro"}
        assert estado("VirusTotal") == {"estado": "no figura", "detalle": "no figura"}
        r = estado("VirusTotal", vt=(429, {}))
        assert r["estado"] == "límite" and "4 consultas por minuto" in r["detalle"], r
        assert estado("VirusTotal", vt=(401, {}))["detalle"] == "acceso denegado (HTTP 401; ¿clave incorrecta?)"
        for raro in ({"data": {}}, {"data": {"attributes": {}}}, {"data": []}, {"nada": 1}, []):
            assert estado("VirusTotal", vt=(200, raro))["estado"] == "error", raro

        # 7.5 Sin red, DNS, tiempo agotado, corte a medias, JSON roto: «error» con un motivo corto en cada servicio, sin excepción; y un fallo no tapa a los demás
        fallos = [("no se resuelve el nombre del servidor (¿sin red?)", urllib.error.URLError(socket.gaierror(11001, "getaddrinfo failed"))), ("sin respuesta en 10 s", TimeoutError("timed out")),
                  ("sin conexión (ConnectionResetError)", ConnectionResetError(10054, "reset")), ("respuesta con formato inesperado", RuntimeError("cualquier otra cosa"))]
        for esperado, fallo in fallos:
            for servicio, clave in (("URLhaus", "uh"), ("ThreatFox", "tf"), ("VirusTotal", "vt")):
                assert estado(servicio, **{clave: fallo}) == {"estado": "error", "detalle": esperado}, (servicio, esperado)
        for cuerpo in ("esto no es JSON", b"\xff\xfe\x00", "", "null", "[1, 2]"):  # un 200 cuyo cuerpo no vale
            for servicio, clave in (("URLhaus", "uh"), ("ThreatFox", "tf"), ("VirusTotal", "vt")):
                assert estado(servicio, **{clave: (200, cuerpo)}) == {"estado": "error", "detalle": "respuesta inesperada (HTTP 200)"}, (servicio, cuerpo)
        assert [r["estado"] for r in reputacion(uh=urllib.error.URLError("sin red"), vt=respuesta_vt(2, 0, 60, 8)).values()] == ["error", "no figura", "malware"]

        # 7.6 Sin clave no se hace la petición de ese servicio (URLhaus y ThreatFox comparten la de abuse.ch); una clave vacía o en blanco también es «sin clave»
        resultado = reputacion(claves=(None, CLAVE_VT))
        assert [r["estado"] for r in resultado.values()] == ["sin clave", "sin clave", "no figura"] and [u for u, *_ in peticiones] == ["https://www.virustotal.com/api/v3/domains/evil.com"], peticiones
        for servicio in ("URLhaus", "ThreatFox"):
            d = resultado[servicio]["detalle"]
            assert "https://auth.abuse.ch/" in d and "setx REMANY_ABUSECH_KEY" in d and "terminal nueva" in d, d
        resultado = reputacion(claves=(CLAVE_AB, "  "))
        assert resultado["VirusTotal"]["estado"] == "sin clave" and "setx REMANY_VT_KEY" in resultado["VirusTotal"]["detalle"] and len(peticiones) == 2
        resultado = reputacion(claves=("", None))
        assert [r["estado"] for r in resultado.values()] == ["sin clave"] * 3 and peticiones == []

        # 7.7 La clave no sale en ningún texto ni traza: ni con un servidor que la repita, ni con un error que la lleve dentro (reputacion() nunca lanza)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            r = estado("URLhaus", uh=(200, {"query_status": f"rara {CLAVE_AB}"}))
            assert r["estado"] == "error" and "***" in r["detalle"], r
            r = estado("ThreatFox", tf=(200, {"query_status": f"rara {CLAVE_AB}"}))
            assert r["estado"] == "error" and "***" in r["detalle"], r
            for servicio, clave in (("URLhaus", "uh"), ("ThreatFox", "tf")):
                assert estado(servicio, **{clave: ValueError(f"Invalid header value b'{CLAVE_AB}\\n'")}) == {"estado": "error", "detalle": "respuesta con formato inesperado"}
            assert estado("VirusTotal", vt=urllib.error.URLError(f"fallo con {CLAVE_VT}")) == {"estado": "error", "detalle": "sin conexión (URLError)"}
            salida = io.StringIO()
            enlinea.abrir = abrir_falso
            respuestas.update({"urlhaus-api": (200, {"query_status": f"rara {CLAVE_AB}"}), "threatfox-api": ValueError(CLAVE_AB), "virustotal": urllib.error.URLError(CLAVE_VT)})
            sys.argv = ["remany", "indicador", "evil.com"]
            with contextlib.redirect_stdout(salida):
                principal.main()  # la orden entera, en línea: ni la salida ni stderr llevan una clave
        assert CLAVE_AB not in salida.getvalue() + stderr.getvalue() and CLAVE_VT not in salida.getvalue() + stderr.getvalue()
        assert "En línea (solo sale el host, nunca la ruta de una URL ni ningún fichero):" in salida.getvalue() and "         URLhaus: respondió rara ***" in salida.getvalue(), salida.getvalue()

        # 7.8 Lo que no es un indicador bien formado o es una IP privada no sale del equipo: «error» en los tres, sin una sola petición
        enlinea.abrir = abrir_prohibido
        for malo in ["", "ev il", "evil.com/../x y", "http://u:p@evil.com/", "a/b.com", "http://evil.com/\x00", "a%2Fb.com", "x" * 300 + ".com", None, 5, b"evil.com", "192.168.1.1", "10.0.0.1:80",
                     "http://127.0.0.1/x", "169.254.169.254", "http://[::1]/x", "100.64.0.1"]:
            resultado = enlinea.reputacion(malo)
            assert list(resultado) == SERVICIOS and all(r["estado"] == "error" and "no sale del equipo" in r["detalle"] for r in resultado.values()), (malo, resultado)
        # 7.9 analisis.indicadores(): los hosts de la muestra, sin repetir y con tope; las IP privadas y lo mal formado no se consultan; sin_red no pregunta en línea
        consultados_local, consultados_red = [], []
        listas_real, reputacion_real = listas.indicador, enlinea.reputacion
        dormir_real = analisis.time.sleep
        listas.indicador = lambda host: consultados_local.append(host) or ([], {"URLhaus": "2026-10-22"})
        enlinea.reputacion = lambda host, servicios=None: consultados_red.append(host) or {"VirusTotal": {"estado": "no figura", "detalle": "no figura"}}
        try:
            # Nombres de un dominio cualquiera (.ejemplo.net): los .example son reservados y ya no se consultan (ver 7.10)
            r = analisis.indicadores(["h0.ejemplo.net", "H0.ejemplo.net.", "10.0.0.1", "no vale", *[f"h{i}.ejemplo.net" for i in range(1, 25)]], sin_red=True)
            assert r["recortado"] is True and len(r["hosts"]) == 22, r  # 20 consultados + la IP privada y lo mal formado, que no cuentan para el tope
            assert [f["host"] for f in r["hosts"][:3]] == ["h0.ejemplo.net", "10.0.0.1", "no vale"], r["hosts"][:3]
            assert r["hosts"][1]["motivo"] and "privada o reservada" in r["hosts"][1]["motivo"] and "bien formados" in r["hosts"][2]["motivo"], r["hosts"][1:3]
            assert all(f["en_linea"] is None for f in r["hosts"]) and consultados_red == []  # sin_red: no sale ningún host
            assert len(consultados_local) == 20 and consultados_local[0] == "h0.ejemplo.net" and "no vale" not in consultados_local, consultados_local
            r = analisis.indicadores(["h0.ejemplo.net", "h1.ejemplo.net"], sin_red=False)
            assert consultados_red == ["h0.ejemplo.net", "h1.ejemplo.net"] and r["hosts"][0]["en_linea"]["VirusTotal"]["estado"] == "no figura", r
            assert json.loads(json.dumps(r)) == r
            # 7.10 Los dominios reservados (.example, .test, .invalid, .localhost, .local) no existen en internet: no se consultan en ningún sitio, como las IP
            # privadas (VirusTotal contestaba HTTP 400 a remany-prueba.example y salía como error); un dominio de verdad, aunque se llame example.com, sí
            del consultados_local[:], consultados_red[:]
            r = analisis.indicadores(["remany-prueba.example", "x.TEST.", "http://y.invalid/ruta", "localhost", "pc.local", "example.com"], sin_red=False)
            assert [f["host"] for f in r["hosts"] if f["motivo"]] == ["remany-prueba.example", "x.test", "http://y.invalid/ruta", "localhost", "pc.local"], r["hosts"]
            motivos = {f["host"]: f["motivo"] for f in r["hosts"] if f["motivo"]}
            assert all("dominio reservado" in motivos[h] for h in ("remany-prueba.example", "x.test", "http://y.invalid/ruta", "pc.local")), motivos
            assert "bien formados" in motivos["localhost"]  # una sola etiqueta ya no era un dominio bien formado: tampoco salía
            assert consultados_red == ["example.com"] and consultados_local == ["example.com"], (consultados_red, consultados_local)
            # 7.11 Cuota de VirusTotal en el dinámico: al primer «límite» se reintenta SOLO VirusTotal y por el MISMO host, cada ESPERA_VT s (antes el reintento le
            # pasaba el texto del host a virustotal_red, que toma el [2] del indicador: preguntaba por su tercera letra); si la cuota no vuelve en ESPERA_VT_MAXIMA,
            # ese host y los demás quedan «sin consultar», no como error ni como no comprobado, y URLhaus y ThreatFox se siguen consultando
            preguntas, dormido, vt_libre = [], [], [False]  # VirusTotal contesta «límite» hasta que vt_libre[0] es True
            todos = ("URLhaus", "ThreatFox", "VirusTotal")

            def reputacion_cuota(host, servicios=None):
                servicios = tuple(servicios or todos)
                preguntas.append((host, servicios))
                respuesta = {nombre: {"estado": "no figura", "detalle": "no figura"} for nombre in servicios}
                if "VirusTotal" in servicios and not vt_libre[0]:
                    respuesta["VirusTotal"] = {"estado": "límite", "detalle": "límite"}
                return respuesta

            enlinea.reputacion = reputacion_cuota
            analisis.time.sleep = lambda segundos: dormido.append(segundos) or vt_libre.__setitem__(0, len(dormido) == 2)  # la cuota vuelve tras dos esperas
            r = analisis.indicadores(["h0.ejemplo.net", "h1.ejemplo.net"], sin_red=False)
            assert preguntas == [("h0.ejemplo.net", todos), ("h0.ejemplo.net", ("VirusTotal",)), ("h0.ejemplo.net", ("VirusTotal",)), ("h1.ejemplo.net", todos)], preguntas
            assert dormido == [analisis.ESPERA_VT] * 2 and [f["en_linea"]["VirusTotal"]["estado"] for f in r["hosts"]] == ["no figura"] * 2, (dormido, r)
            # La cuota no vuelve: se espera como mucho ESPERA_VT_MAXIMA (con 0, nada) y a los siguientes ya no se le pregunta a VirusTotal
            del preguntas[:], dormido[:]
            vt_libre[0], maxima_real = False, analisis.ESPERA_VT_MAXIMA
            analisis.time.sleep, analisis.ESPERA_VT_MAXIMA = lambda segundos: dormido.append(segundos), 0
            try:
                r = analisis.indicadores([f"h{i}.ejemplo.net" for i in range(3)], sin_red=False)
            finally:
                analisis.ESPERA_VT_MAXIMA = maxima_real
            assert [f["en_linea"]["VirusTotal"]["estado"] for f in r["hosts"]] == ["sin consultar"] * 3 and dormido == [], (r, dormido)
            assert all("cuota gratuita" in f["en_linea"]["VirusTotal"]["detalle"] and f["en_linea"]["URLhaus"]["estado"] == "no figura" for f in r["hosts"]), r
            assert preguntas == [("h0.ejemplo.net", todos), ("h1.ejemplo.net", ("URLhaus", "ThreatFox")), ("h2.ejemplo.net", ("URLhaus", "ThreatFox"))], preguntas
            from remany import veredicto
            assert not any("VirusTotal" in t for t in veredicto.decidir({}, None, r)["no_comprobado"]), r
            # «Cancelar» en la ventana (su threading.Event) corta la espera al momento y no se consulta ningún host más
            del preguntas[:]
            cancelado = threading.Event()
            enlinea.reputacion = lambda host, servicios=None: cancelado.set() or reputacion_cuota(host, servicios)
            inicio = time.monotonic()
            r = analisis.indicadores([f"h{i}.ejemplo.net" for i in range(3)], sin_red=False, cancelado=cancelado)
            assert time.monotonic() - inicio < analisis.ESPERA_VT and preguntas == [("h0.ejemplo.net", todos)] and len(r["hosts"]) == 1, (preguntas, r)
        finally:
            listas.indicador, enlinea.reputacion, analisis.time.sleep = listas_real, reputacion_real, dormir_real
    finally:
        listas.CARPETA = carpeta_real
        enlinea.abrir = abrir_real
        for nombre, funcion in reales.items():
            setattr(actualiza, nombre, funcion)
        for variable, valor in claves_reales.items():
            if valor is None:
                os.environ.pop(variable, None)
            else:
                os.environ[variable] = valor

print("OK")
