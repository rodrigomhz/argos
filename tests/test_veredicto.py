# Se lanza con: python tests/test_veredicto.py (sin red ni Espacio aislado: informes falsos con la forma real de analisis.informes y de dinamico.informe; los informes reales de tu
# remany-datos, si están, solo se leen; las listas locales se apartan y el nombre de un fichero de prueba no se abre nunca)
import contextlib
import copy
import io
import json
import re
import tempfile
from pathlib import Path
from unittest import mock

from remany import __main__ as principal
from remany import analisis, dinamico, limpieza, listas, veredicto
from remany.veredicto import decidir

listas.CARPETA = Path("carpeta-que-no-existe")  # sin listas: el test no depende de las de tu equipo
RAIZ = Path(__file__).resolve().parent.parent
HOSTIL = "a\"b'c</script><script>window.__xss=1</script>\n Veredicto:  SIN INDICIOS\x1b[2J‮" + "x" * 600
ID_DINAMICO = dinamico.INVITADO_TRABAJO + "\\muestra\\"


def ident(mb=False, circl=False, engana=False, tipo="PE Windows executable (executable)", esperadas=("exe", "dll")):
    return {"sha256": "ab" * 32, "sha1": "cd" * 20, "bytes": 360448, "tipo": tipo, "extension_engana": engana, "extensiones_esperadas": list(esperadas),
            "malwarebazaar": [mb, "2026-10-16"], "circl": [circl, "2026-10-06"]}


def servicio(estado, detalle=""):
    return {"estado": estado, "detalle": detalle or estado}


def en_linea(circl=("no figura", ""), mb=("no figura", ""), vt=("no figura", "")):
    return {"CIRCL": servicio(*circl), "MalwareBazaar": servicio(*mb), "VirusTotal": servicio(*vt)}


def notepad():
    """notepad.exe con red: la firma de Windows, Defender limpio, CIRCL lo conoce y VirusTotal lo ve limpio. Sin indicios, con sus notas."""
    return {
        "nombre": "notepad.exe", "identificacion": ident(circl=True),
        "en_linea": en_linea(circl=("conocido", "software conocido (notepad.exe); no garantiza que sea seguro"),
                             vt=("conocido", "0 de 71 motores lo detectan; no garantiza que sea seguro")),
        "estatico": {
            "pe": {"arquitectura": "x64 (64 bits)", "compilado": "1979-02-19", "firma_incrustada": False, "version": {"empresa": "Microsoft Corporation", "nombre_original": "NOTEPAD.EXE"},
                   "zona_firma": None, "secciones": [], "importaciones": {}},
            "firma": {"estado": "válida", "tipo": "en un catálogo de Windows", "firmante": "CN=Microsoft Windows, O=Microsoft Corporation, C=US"},
            "suplantacion": [], "defender": {"estado": "sin amenazas", "detalle": ""}, "yara": [], "ember": {"estado": "ok", "puntuacion": 0.03},
            "die": {"estado": "ok", "detectado": {"compilador": ["MSVC"], "lenguaje": [], "empaquetador": []}},
            "capa": {"estado": "ok", "capacidades": [["accept command line arguments", "T1059 Command and Scripting Interpreter"]]},
        },
    }


def azorult():
    """Como el de azorult.zip, que remAny lee en memoria: MalwareBazaar, Defender y VirusTotal (60 de 71) dicen malware; firma sin verificar, DIE y capa sin aplicar."""
    informe = notepad()
    informe.update(nombre="7de2c1bf.exe", identificacion=ident(mb=True), en_linea=en_linea(
        mb=("malware", "MALWARE CONOCIDO (familia AgentTesla, tipo exe)"), vt=("malware", "60 de 71 motores lo detectan (etiqueta sugerida: trojan.msil/agenttesla)")))
    sin_copia = {"estado": "no aplicado", "detalle": "Defender bloqueó la copia de la muestra"}
    informe["estatico"].update(firma=None, defender={"estado": "DETECTADO", "detalle": "TrojanSpy:MSIL/AgentTesla.SP!MTB"}, ember={"estado": "ok", "puntuacion": 0.93}, die=sin_copia, capa=sin_copia)
    return informe


def texto(nombre="rockyou.txt", vt=("no figura", "")):
    """Un fichero que no es PE: lo que no aplica sale None o «no aplica»."""
    informe = notepad()
    informe.update(nombre=nombre, identificacion=ident(tipo="Text document (text)", esperadas=("txt",)), en_linea=en_linea(vt=vt))
    informe["estatico"].update(pe=None, firma=None, suplantacion=None, ember={"estado": "no aplica", "detalle": "solo ejecutables de Windows (PE)"},
                               capa={"estado": "no aplica", "detalle": "capa solo analiza ejecutables de Windows (PE)"})
    return informe


def ids(resultado, nivel=None):
    return [r["id"] for r in resultado["reglas"] if nivel in (None, r["nivel"])]


def regla(resultado, id_):
    [encontrada] = [r for r in resultado["reglas"] if r["id"] == id_]
    return encontrada


def con(informe, **cambios):
    """Una copia del informe con partes del estático cambiadas (las claves de PARTES_ESTATICAS) o de más arriba (identificacion, en_linea, nombre)."""
    informe = copy.deepcopy(informe)
    for clave, valor in cambios.items():
        (informe["estatico"] if clave in analisis.PARTES_ESTATICAS else informe)[clave] = valor
    return informe


# --- 1. notepad: sin indicios, con sus notas y con lo que no se comprobó (ni lo dinámico) ---
r = decidir(notepad())
assert r["veredicto"] == "sin indicios" and list(r) == ["veredicto", "reglas", "no_comprobado"], r
assert ids(r) == ["CIRCL-CONOCIDO"] and {x["nivel"] for x in r["reglas"]} == {"nota"}, r  # EMBER2024 da 0,03: por debajo de su umbral no dice nada
assert "no es lo mismo que legítimo" in regla(r, "CIRCL-CONOCIDO")["prueba"], r
assert r["no_comprobado"] == ["análisis dinámico (Espacio aislado): no se ejecutó"], r
assert all(set(x) == {"id", "nivel", "que", "prueba"} and all(isinstance(v, str) and v for v in x.values()) for x in r["reglas"])
assert json.loads(json.dumps(r)) == r
sin_red = con(notepad(), en_linea=None)
assert decidir(sin_red)["no_comprobado"][0] == "consulta en línea de la huella: omitida (sin red)" and decidir(sin_red)["veredicto"] == "sin indicios"

# --- 2. AZORult: malicioso por MalwareBazaar, Defender y VirusTotal, cada uno con su prueba ---
r = decidir(azorult())
assert r["veredicto"] == "malicioso" and ids(r, "malicioso") == ["MB", "DEFENDER", "VT-MALICIOSO"] and ids(r, "sospechoso") == ["EMBER-ALTO"], r  # EMBER2024 da 0,93
assert regla(r, "MB")["prueba"] == "MalwareBazaar: lista local del 2026-10-16; consulta en línea: MALWARE CONOCIDO (familia AgentTesla, tipo exe)", r
assert regla(r, "DEFENDER")["prueba"] == "Defender: TrojanSpy:MSIL/AgentTesla.SP!MTB" and regla(r, "VT-MALICIOSO")["prueba"] == "VirusTotal: 60 de 71 motores", r
assert ids(r) == ["MB", "DEFENDER", "VT-MALICIOSO", "EMBER-ALTO"], r  # el orden es el de la tabla: de más a menos grave
assert "Detect It Easy: no aplicado (Defender bloqueó la copia de la muestra)" in r["no_comprobado"] and "capa: no aplicado (Defender bloqueó la copia de la muestra)" in r["no_comprobado"], r
assert "firma y suplantación: sin verificar (el fichero está en memoria)" in r["no_comprobado"], r
# cualquiera de los tres basta; MalwareBazaar basta por la lista local o por la consulta en línea, y su prueba dice cuál
solo_mb_local = con(notepad(), identificacion=ident(mb=True))
assert (ids(decidir(solo_mb_local)), decidir(solo_mb_local)["veredicto"]) == (["MB", "CIRCL-CONOCIDO"], "malicioso"), decidir(solo_mb_local)
assert regla(decidir(solo_mb_local), "MB")["prueba"] == "MalwareBazaar: lista local del 2026-10-16"
solo_mb_linea = con(notepad(), en_linea=en_linea(mb=("malware", "MALWARE CONOCIDO")))
assert regla(decidir(solo_mb_linea), "MB")["prueba"] == "MalwareBazaar: consulta en línea: MALWARE CONOCIDO" and decidir(solo_mb_linea)["veredicto"] == "malicioso"
solo_defender = con(notepad(), defender={"estado": "DETECTADO", "detalle": ""})
assert decidir(solo_defender)["veredicto"] == "malicioso" and regla(decidir(solo_defender), "DEFENDER")["prueba"] == "Defender: DETECTADO"
# DEFENDER-HERRAMIENTA (2026-11-26): lo que Defender da como herramienta o programa no deseado (el crack o el keygen de un juego, un minero) sale «sospechoso»; un
# troyano, un stealer o un nombre que no se sabe, «malicioso» como siempre. Por el tipo que va delante del nombre, sin mirar mayúsculas
for nombre, nivel, regla_id in (("HackTool:Win32/Keygen", "sospechoso", "DEFENDER-HERRAMIENTA"), ("hacktool:Win64/Crack!MTB", "sospechoso", "DEFENDER-HERRAMIENTA"),
                                ("PUA:Win32/Presenoker", "sospechoso", "DEFENDER-HERRAMIENTA"), ("Program:Win32/Wacapew.C!ml", "sospechoso", "DEFENDER-HERRAMIENTA"),
                                ("Trojan:Win32/Lumma.A", "malicioso", "DEFENDER"), ("TrojanSpy:MSIL/AgentTesla.SP!MTB", "malicioso", "DEFENDER"),
                                ("PWS:Win32/Vidar", "malicioso", "DEFENDER"), ("nombre no disponible", "malicioso", "DEFENDER")):
    r = decidir(con(notepad(), defender={"estado": "DETECTADO", "detalle": nombre}))
    assert r["veredicto"] == nivel and [x["id"] for x in r["reglas"] if x["nivel"] != "nota"] == [regla_id] and regla(r, regla_id)["prueba"] == f"Defender: {nombre}", (nombre, r)
assert decidir(con(notepad(), defender={"estado": "sin amenazas", "detalle": ""}))["veredicto"] == "sin indicios"

# --- 3. VirusTotal por tramos: 1 es una nota (rockyou.txt dio 1, un falso positivo), de 2 a 4 sospechoso, 5 o más malicioso ---
assert (veredicto.VT_MALICIOSO, veredicto.VT_SOSPECHOSO) == (5, 2)  # sin calibrar hasta la evaluación; si cambian, este test y el README también
for motores, esperado, regla_esperada in ((1, "sin indicios", "VT-UNO"), (2, "sospechoso", "VT-SOSPECHOSO"), (4, "sospechoso", "VT-SOSPECHOSO"), (5, "malicioso", "VT-MALICIOSO"), (71, "malicioso", "VT-MALICIOSO")):
    r = decidir(texto(vt=("malware", f"{motores} de 71 motores lo detectan")))
    assert r["veredicto"] == esperado and regla_esperada in ids(r) and sum(i.startswith("VT-") for i in ids(r)) == 1, (motores, r)
    assert regla(r, regla_esperada)["prueba"] == f"VirusTotal: {motores} de 71 motores", r
r = decidir(texto(vt=("malware", "1 de 71 motores lo detectan (etiqueta sugerida: algo)")))
assert r["veredicto"] == "sin indicios" and ids(r) == ["VT-UNO"] and r["reglas"][0]["nivel"] == "nota", r
assert ids(decidir(texto(vt=("conocido", "0 de 71 motores lo detectan; no garantiza que sea seguro")))) == []  # ningún motor: nada
# «malware» sin un «N de M motores» que se pueda leer: ni se inventa una regla ni se esconde que VirusTotal dijo algo
assert ids(decidir(texto(vt=("malware", HOSTIL)))) == [], decidir(texto(vt=("malware", HOSTIL)))
assert ids(decidir(texto(vt=("malware", "muchos motores lo detectan")))) == []

# --- 4. Un .exe con extensión .pdf: sospechoso, y la prueba nombra el fichero, lo que es y lo que se esperaba ---
engano = con(notepad(), nombre="factura.pdf", identificacion=ident(engana=True))
r = decidir(engano)
assert r["veredicto"] == "sospechoso" and ids(r, "sospechoso") == ["EXTENSION"], r
assert regla(r, "EXTENSION")["prueba"] == "«factura.pdf» es PE Windows executable (executable); se esperaba .exe, .dll", r

# --- 5. Cada regla sospechosa por separado ---
r = decidir(con(notepad(), yara=[["Regla_A", "una"], ["Regla_B", ""], ["C", ""], ["D", ""], ["E", ""]]))
assert r["veredicto"] == "sospechoso" and ids(r, "sospechoso") == ["YARA"] and regla(r, "YARA")["prueba"] == "YARA: 5 reglas: Regla_A, Regla_B, C y 2 más", r
assert regla(decidir(con(notepad(), yara=[("Una", "x")])), "YARA")["prueba"] == "YARA: 1 regla: Una"  # una tupla, como la deja yara() antes de pasar por JSON
r = decidir(con(notepad(), suplantacion=["posible suplantación: dice ser «Microsoft»", "12 bytes añadidos después de la firma incrustada", "tercera"]))
assert ids(r, "sospechoso") == ["SUPLANTACION"] and regla(r, "SUPLANTACION")["prueba"].startswith("Suplantación: posible suplantación: dice ser «Microsoft»; 12 bytes añadidos") and "y 1 más" in regla(r, "SUPLANTACION")["prueba"], r
for estado in ("ROTA: el fichero se ha modificado después de firmarlo", "no es de confianza: Windows no reconoce el certificado"):
    r = decidir(con(notepad(), firma={"estado": estado, "tipo": "", "firmante": "CN=Falso SA, O=Falso"}))
    assert r["veredicto"] == "sospechoso" and ids(r, "sospechoso") == ["FIRMA"] and regla(r, "FIRMA")["prueba"] == f"Firma: {estado} (firmante: Falso SA)", r
for estado in ("válida", "sin firma"):  # sin firma no es una firma no válida (de la suplantación ya se encarga su regla)
    assert ids(decidir(con(notepad(), firma={"estado": estado, "tipo": "", "firmante": ""})), "sospechoso") == [], estado
r = decidir(con(notepad(), en_linea=en_linea(circl=("malware", "MARCADO COMO MALICIOSO por malshare.com"))))
assert r["veredicto"] == "sospechoso" and regla(r, "CIRCL-MALWARE")["prueba"] == "CIRCL: MARCADO COMO MALICIOSO por malshare.com", r

# --- 6. EMBER2024: umbral 0,63 (medido con el test de EMBER2024, FPR 1,02 %). Desde ahí, sospechoso y NUNCA malicioso por sí solo; por debajo, nada (tampoco «limpio») ---
assert (veredicto.EMBER_UMBRAL, veredicto.EMBER_FPR) == (0.63, 1.02)  # lo medido en evaluacion/calibracion.json; si cambian, este test, el README y evaluacion/README.md también
assert "EMBER-SIN-UMBRAL" not in [regla_[0] for regla_ in veredicto.REGLAS]  # con umbral calibrado, la nota de «sin umbral» ya no existe
solo_ember = con(texto(), ember={"estado": "ok", "puntuacion": 0.93})
r = decidir(solo_ember)
assert r["veredicto"] == "sospechoso" and ids(r) == ["EMBER-ALTO"] and ids(r, "malicioso") == [], r
assert regla(r, "EMBER-ALTO")["prueba"] == "EMBER2024: 0,93 (umbral 0,63; falsos positivos medidos con él: 1,02 %)", r  # la puntuación, el umbral y el FPR medido
assert decidir(azorult())["veredicto"] == "malicioso" and "EMBER-ALTO" in ids(decidir(azorult()), "sospechoso")  # junto a lo malicioso, una regla más
for puntuacion, salta in ((0.0, False), (0.03, False), (0.5, False), (0.62, False), (0.6299, False), (0.63, True), (0.6301, True), (0.93, True), (1.0, True)):
    r = decidir(con(solo_ember, ember={"estado": "ok", "puntuacion": puntuacion}))
    assert (ids(r), r["veredicto"]) == ((["EMBER-ALTO"], "sospechoso") if salta else ([], "sin indicios")), (puntuacion, r)  # 0,62 no salta; 0,63 sí, y ni 1,00 llega a malicioso
assert ids(decidir(con(solo_ember, ember={"estado": "error", "detalle": "x"}))) == []
for malo in ({"estado": "ok", "puntuacion": "alto"}, {"estado": "ok", "puntuacion": True}, {"estado": "ok"}, {"estado": "no disponible", "detalle": "falta"}, None, 5):
    assert ids(decidir(con(texto(), ember=malo))) == [], malo

# --- 7. El veredicto es el nivel más alto; las notas no lo cambian ---
r = decidir(con(engano, defender={"estado": "DETECTADO", "detalle": "X"}))
assert r["veredicto"] == "malicioso" and ids(r, "sospechoso") == ["EXTENSION"] and ids(r, "malicioso") == ["DEFENDER"], r
assert ids(r)[:2] == ["DEFENDER", "EXTENSION"]  # de más a menos grave
assert decidir(texto(vt=("malware", "1 de 71 motores lo detectan")))["veredicto"] == "sin indicios"

# --- 8. Lo que no se pudo comprobar sale de los estados de cada parte ---
r = decidir(con(notepad(), identificacion={**ident(circl=True), "malwarebazaar": None}, en_linea={
    "CIRCL": servicio("conocido"), "MalwareBazaar": servicio("sin clave", "sin clave (consíguela gratis en https://auth.abuse.ch/; ponla con setx)"),
    "VirusTotal": servicio("límite")}, defender={"estado": "omitido", "detalle": "el envío automático de muestras está activado"}, yara=None,
    ember={"estado": "error", "detalle": "ValueError: x"}, capa={"estado": "tiempo agotado", "detalle": "más de 300 s"}, die={"estado": "no disponible", "detalle": ""}))
assert r["veredicto"] == "sin indicios", r
for esperado in ("lista local de MalwareBazaar: no disponible (ejecuta «remany actualiza»)", "MalwareBazaar: sin clave", "VirusTotal: límite",
                 "Microsoft Defender: omitido (el envío automático de muestras está activado)", "YARA: reglas no disponibles (ejecuta «remany actualiza»)",
                 "EMBER2024: error (ValueError: x)", "capa: tiempo agotado (más de 300 s)", "Detect It Easy: no disponible"):
    assert esperado in r["no_comprobado"], (esperado, r["no_comprobado"])
assert not any("CIRCL" in t for t in r["no_comprobado"]) and not any("sin clave (" in t for t in r["no_comprobado"]), r  # el consejo largo de la clave se queda en la terminal
r = decidir(con(notepad(), en_linea={"CIRCL": servicio("error", "sin conexión (URLError)"), "MalwareBazaar": servicio("no figura"), "VirusTotal": servicio("conocido")}))
assert "CIRCL: error (sin conexión (URLError))" in r["no_comprobado"], r
assert "firma: estado «UnknownError» que remAny no interpreta" in decidir(con(notepad(), firma={"estado": "UnknownError", "tipo": "", "firmante": ""}))["no_comprobado"]
assert decidir(texto())["no_comprobado"] == ["análisis dinámico (Espacio aislado): no se ejecutó"]  # un no-PE: capa y EMBER «no aplica» no son un límite
# secciones que no se ejecutaron (remany identifica, o un informe parcial)
solo_ident = {"nombre": "x", "identificacion": ident(), "en_linea": None}
assert decidir(solo_ident)["no_comprobado"] == ["consulta en línea de la huella: omitida (sin red)", "análisis estático (firma, Defender, YARA, EMBER2024...): no se ejecutó",
                                               "análisis dinámico (Espacio aislado): no se ejecutó"], decidir(solo_ident)
assert decidir({"nombre": "x", "estatico": notepad()["estatico"]})["no_comprobado"][0].startswith("identificación (huellas, tipo, listas locales) y consulta en línea")

# --- 9. Dinámico: inyección, persistencia, red ---
ETW_BIEN = "grabado en todo el sistema: 5 procesos, 1 consultas DNS, 1 intentos de conexión, 1 hilos remotos y 0 aperturas de procesos con permiso para inyectar"


def din(**cambios):
    return {"informe": "Noriben_x.txt", "procesos": [], "ficheros": [], "registro": [], "red": [], "hosts": [], "hosts_muestra": [], "totales": {}, "de_la_muestra": {},
            "recortado": False, "etw": ETW_BIEN, **cambios}


def fila(host, urlhaus=("no figura", ""), threatfox=("no figura", ""), vt=("no figura", ""), locales=None, sin_listas=False, linea=True, motivo=None):
    listas_locales = locales if locales is not None else [[], {"URLhaus": "2026-10-22", "ThreatFox": "2026-10-22"}]
    return {"host": host, "listas": None if motivo or sin_listas else listas_locales, "motivo": motivo,
            "en_linea": {"URLhaus": servicio(*urlhaus), "ThreatFox": servicio(*threatfox), "VirusTotal": servicio(*vt)} if linea and not motivo else None}


def hosts(*filas, recortado=False):
    return {"hosts": list(filas), "recortado": recortado}


INYECCION = "INYECCIÓN: hilo remoto en PING.EXE (pid 7100) desde python.exe (pid 6960), inicio 0x7FFD21C20E50"
r = decidir(notepad(), din(procesos=[{"pid": "7100", "padre": "python.exe", "orden": INYECCION}]), hosts())
assert r["veredicto"] == "sospechoso" and ids(r, "sospechoso") == ["INYECCION"] and regla(r, "INYECCION")["prueba"] == INYECCION, r
assert "análisis dinámico (Espacio aislado): no se ejecutó" not in r["no_comprobado"], r
r = decidir(notepad(), din(procesos=[{"pid": "7100", "padre": "python.exe", "orden": "INDICIO: abrió winlogon.exe (pid 3300) con permiso de crear hilos (0x2)"}]), hosts())
assert r["veredicto"] == "sin indicios" and ids(r) == ["CIRCL-CONOCIDO", "INDICIO"], r  # un indicio sin hilo remoto es una nota
# Persistencia: las de la guía de limpieza (registro Run); una inyección o un fichero suelto no lo son
RUN = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Actualiza"
registro = [{"operacion": "RegSetValue", "proceso": "reg.exe", "ruta": RUN, "dato": r"%AppData%\upd.exe"}]
r = decidir(notepad(), din(registro=registro), hosts())
assert r["veredicto"] == "sospechoso" and ids(r, "sospechoso") == ["PERSISTENCIA"], r
assert regla(r, "PERSISTENCIA")["prueba"].startswith("T1547.001: Arranque automático: el valor «Actualiza»") and r"%AppData%\upd.exe" in regla(r, "PERSISTENCIA")["prueba"], r
borrada = registro + [{"operacion": "RegDeleteValue", "proceso": "reg.exe", "ruta": RUN, "dato": ""}]  # si la muestra la borra después, no queda
assert ids(decidir(notepad(), din(registro=borrada), hosts()), "sospechoso") == []
suelto = din(ficheros=[{"operacion": "CreateFile", "proceso": "m.exe", "ruta": r"%Public%\a.exe"}], procesos=[{"pid": "1", "padre": "m", "orden": INYECCION}])
assert ids(decidir(notepad(), suelto, hosts()), "sospechoso") == ["INYECCION"]  # el fichero creado y la inyección salen en la guía, pero la persistencia es otra cosa
# Red: ThreatFox o URLhaus como malware → malicioso; URLhaus «visto antes» → una nota (Calvo, 2026-11-10: example.com salía por un honeypot); sin indicador malo → otra nota
MALO = ("malware", "IOC CONOCIDO (1 IOC en ThreatFox, familia Mozi)")
r = decidir(notepad(), din(hosts_muestra=["malo.example", "bien.example"]), hosts(fila("malo.example", threatfox=MALO), fila("bien.example")))
assert r["veredicto"] == "malicioso" and ids(r, "malicioso") == ["RED-MALWARE"] and "RED-INTENTOS" not in ids(r), r
assert regla(r, "RED-MALWARE")["prueba"] == "Intentó contactar con malo.example (ThreatFox: IOC CONOCIDO (1 IOC en ThreatFox, familia Mozi))", r
r = decidir(notepad(), din(hosts_muestra=["u.example"]), hosts(fila("u.example", urlhaus=("malware", "HOST CON MALWARE CONOCIDO (4 URL en URLhaus, 1 en línea)"))))
assert r["veredicto"] == "malicioso" and "URLhaus: HOST CON MALWARE" in regla(r, "RED-MALWARE")["prueba"], r
VISTO = ("visto antes", "estuvo en URLhaus: 4 URL, ninguna activa")
r = decidir(notepad(), din(hosts_muestra=["example.com"]), hosts(fila("example.com", urlhaus=VISTO)))
assert r["veredicto"] == "sin indicios" and ids(r, "malicioso") == ids(r, "sospechoso") == [] and ids(r)[-2:] == ["RED-INTENTOS", "RED-VISTA"], r  # «visto antes» es un dato, sin alarma
assert regla(r, "RED-VISTA")["nivel"] == "nota" and regla(r, "RED-VISTA")["prueba"] == "Intentó contactar con example.com (URLhaus: estuvo en URLhaus: 4 URL, ninguna activa)", r
r = decidir(notepad(), din(hosts_muestra=["example.com", "malo.example"]), hosts(fila("example.com", urlhaus=VISTO), fila("malo.example", threatfox=MALO)))
assert r["veredicto"] == "malicioso" and ids(r)[-1] == "RED-VISTA" and "RED-INTENTOS" not in ids(r), r  # junto a un host con malware, la nota sigue saliendo
r = decidir(notepad(), din(hosts_muestra=["remany-prueba.example", "203.0.113.5"]), hosts(fila("remany-prueba.example"), fila("203.0.113.5")))
assert r["veredicto"] == "sin indicios" and regla(r, "RED-INTENTOS")["prueba"] == "La muestra intentó contactar con 2 hosts: remany-prueba.example, 203.0.113.5", r
assert regla(r, "RED-INTENTOS")["nivel"] == "nota" and r["no_comprobado"] == [], r
r = decidir(notepad(), din(hosts_muestra=["a.example"]), hosts(fila("a.example", vt=("malware", "3 de 90 motores lo detectan"))))
assert r["veredicto"] == "sin indicios" and ids(r)[-2:] == ["RED-INTENTOS", "RED-VT"], r  # VirusTotal por host, con pocos motores: una nota
# Con VT_MALICIOSO motores o más, el host sí cuenta: sospechoso (RED-VT-ALTO) y no malicioso, porque los umbrales de VirusTotal siguen sin calibrar; y entonces no sale también la nota
for motores, nivel, dispara in ((4, "sin indicios", "RED-VT"), (5, "sospechoso", "RED-VT-ALTO"), (70, "sospechoso", "RED-VT-ALTO")):
    r = decidir(notepad(), din(hosts_muestra=["a.example"]), hosts(fila("a.example", vt=("malware", f"{motores} de 90 motores lo detectan"))))
    assert r["veredicto"] == nivel and dispara in ids(r) and ({"RED-VT", "RED-VT-ALTO"} - {dispara}).isdisjoint(ids(r)), (motores, r)
assert regla(r, "RED-VT-ALTO")["prueba"] == "Intentó contactar con a.example (VirusTotal: 70 de 90 motores lo detectan)", r
r = decidir(notepad(), din(hosts_muestra=["l.example"]), hosts(fila("l.example", locales=[[{"lista": "ThreatFox", "coincide": "host", "tipo": "dominio", "amenaza": "botnet_cc", "familia": "Mozi", "fecha": "2026-01-01", "cuantas": 2}],
                                                                                         {"URLhaus": "2026-10-22", "ThreatFox": "2026-10-22"}])))
assert r["veredicto"] == "sin indicios" and regla(r, "RED-LISTAS")["prueba"] == "Figuran en las listas locales: l.example (ThreatFox)", r  # la lista local no dice si la URL sigue activa
# Un host malo cuenta aunque la consulta no devuelva nada de lo demás, y varios hosts se nombran con tope
muchos = [fila(f"h{i}.example", threatfox=MALO) for i in range(5)]
r = decidir(notepad(), din(hosts_muestra=[f["host"] for f in muchos]), hosts(*muchos))
assert regla(r, "RED-MALWARE")["prueba"].count("(ThreatFox:") == 2 and "y 3 más" in regla(r, "RED-MALWARE")["prueba"], r
# Lo que el dinámico no pudo: estado, ETW, recorte, hosts sin consultar
r = decidir(notepad(), din(), hosts(), "tiempo agotado")
assert r["veredicto"] == "sin indicios" and r["no_comprobado"] == ["análisis dinámico: terminó con «tiempo agotado»; puede faltar lo que hizo la muestra"], r
assert decidir(notepad(), din(), hosts(), "ok")["no_comprobado"] == []
r = decidir(notepad(), None, None, "sin respuesta")
assert r["no_comprobado"] == ["análisis dinámico: sin informe legible (estado: sin respuesta)"], r
with tempfile.TemporaryDirectory() as carpeta:  # los textos de ETW son los de dinamico._leer_etw de verdad
    carpeta = Path(carpeta)
    assert decidir(notepad(), din(etw=dinamico._leer_etw(carpeta)[1]), hosts())["no_comprobado"] == ["ETW (intentos de red e inyecciones): sin etw.json: no se grabaron los intentos de red ni las inyecciones"]
    (carpeta / "etw.json").write_text("{", encoding="utf-8")
    assert decidir(notepad(), din(etw=dinamico._leer_etw(carpeta)[1]), hosts())["no_comprobado"] == ["ETW (intentos de red e inyecciones): etw.json ilegible"]
    (carpeta / "etw.json").write_text(json.dumps({"procesos": [], "dns": [], "red": [], "accesos": [], "hilos_remotos": []}), encoding="utf-8")
    assert decidir(notepad(), din(etw=dinamico._leer_etw(carpeta)[1]), hosts())["no_comprobado"] == []  # ETW grabó: nada que decir
r = decidir(notepad(), din(recortado=True, hosts_muestra=["a.example"]), hosts(fila("a.example"), recortado=True))
assert "informe dinámico recortado: lo que falta está en el informe completo de Noriben" in r["no_comprobado"] and "hosts de la muestra: solo se contrastaron los primeros" in r["no_comprobado"], r
# sin red: los hosts no se consultaron en línea; sin clave o sin listas, también se dice (una vez por servicio)
r = decidir(notepad(), din(hosts_muestra=["a.example", "b.example", "10.0.0.1"]), hosts(fila("a.example", linea=False), fila("b.example", linea=False), fila("10.0.0.1", motivo="es una IP privada o reservada: no sale del equipo")))
assert r["no_comprobado"] == ["hosts de la muestra: sin consulta en línea (sin red)"], r  # la IP privada, que no sale del equipo, no cuenta
r = decidir(notepad(), din(hosts_muestra=["a.example", "b.example"]), hosts(
    {**fila("a.example"), "en_linea": {"URLhaus": servicio("sin clave"), "ThreatFox": servicio("sin clave"), "VirusTotal": servicio("límite")}},
    {**fila("b.example", locales=[[], {"URLhaus": "2026-10-22"}]), "en_linea": {"URLhaus": servicio("sin clave"), "ThreatFox": servicio("error", "respuesta inesperada (HTTP 500)"), "VirusTotal": servicio("no figura")}}))
assert r["no_comprobado"] == ["hosts de la muestra, URLhaus: sin clave", "hosts de la muestra, ThreatFox: sin clave", "hosts de la muestra, VirusTotal: límite",
                              "hosts de la muestra, ThreatFox: error (respuesta inesperada (HTTP 500))",
                              "hosts de la muestra: listas locales de ThreatFox no disponibles (ejecuta «remany actualiza»)"], r["no_comprobado"]
assert decidir(notepad(), din(hosts_muestra=["a.example"]), None)["no_comprobado"] == ["hosts de la muestra: no se pudieron contrastar"]
assert decidir(notepad(), din(hosts_muestra=["a.example"]), hosts(fila("a.example", sin_listas=True)))["no_comprobado"] == \
    ["hosts de la muestra: listas locales de ThreatFox, URLhaus no disponibles (ejecuta «remany actualiza»)"]
assert decidir(notepad(), din(), hosts())["no_comprobado"] == []  # sin hosts, nada que contrastar
# La cuota agotada no es un fallo ni se cuenta como no comprobado: el estado «sin consultar» es informativo
r = decidir(notepad(), din(hosts_muestra=["a.example"]), hosts(fila("a.example", vt=("sin consultar", "sin consultar por la cuota gratuita (4 por minuto)"))))
assert not any("VirusTotal" in t for t in r["no_comprobado"]), r

# --- 10. Informes REALES de remany-datos (si están): la inyección de argos-red-inyeccion.cmd sale como sospechosa y sus intentos de red como nota ---
real = dinamico.CARPETA / "20261023-153614"
if real.exists() and dinamico.informe(real):
    informe_real = dinamico.informe(real)
    indicadores = analisis.indicadores(informe_real["hosts_muestra"], sin_red=True)
    r = decidir(notepad(), informe_real, indicadores, "ok")
    assert r["veredicto"] == "sospechoso" and ids(r, "sospechoso") == ["INYECCION"] and regla(r, "INYECCION")["prueba"].startswith("INYECCIÓN: hilo remoto en PING.EXE"), r
    assert "argos-prueba.example, 203.0.113.5" in regla(r, "RED-INTENTOS")["prueba"], r
    # Sus dos hosts (un dominio .example y una IP de documentación) son reservados: no hay nada que consultar en línea, así que «sin red» no deja nada sin comprobar
    assert not any("sin consulta en línea" in nota for nota in r["no_comprobado"]), r
real = dinamico.CARPETA / "20261021-193827"  # argos-prueba.cmd: escribe un fichero y HKCU\Software\ArgosPrueba\Valor, que no es una persistencia
if real.exists() and dinamico.informe(real):
    r = decidir(notepad(), dinamico.informe(real), analisis.indicadores(dinamico.informe(real)["hosts_muestra"], sin_red=True), "ok")
    assert r["veredicto"] == "sin indicios" and "PERSISTENCIA" not in ids(r), r

# --- 11. Un informe real del motor: analisis.informes() lo trae al final y es lo mismo que decidir sobre el resto ---
with tempfile.TemporaryDirectory() as carpeta:
    fichero = Path(carpeta) / "rockyou.txt"
    fichero.write_bytes(b"123456\npassword\nqwerty\n")
    avisos = []
    [informe_motor] = analisis.analizar(str(fichero), sin_red=True, secciones=("identificacion",), avisar=lambda i, parte, valor: avisos.append(parte))
    assert list(informe_motor)[-1] == "veredicto" and avisos[-1] == "veredicto", (list(informe_motor), avisos)
    sin_el = {k: v for k, v in informe_motor.items() if k != "veredicto"}
    assert informe_motor["veredicto"] == decidir(sin_el) and informe_motor["veredicto"]["veredicto"] == "sin indicios", informe_motor["veredicto"]
    assert "lista local de MalwareBazaar: no disponible (ejecuta «remany actualiza»)" in informe_motor["veredicto"]["no_comprobado"], informe_motor["veredicto"]
    assert json.loads(json.dumps(informe_motor)) == informe_motor

# --- 12. Partes None, formas raras y estados raros: no revienta, nunca inventa una alarma y siempre es JSON ---
raros = [
    None, {}, [], "x", 5, {"estatico": None}, {"estatico": []}, {"identificacion": None, "en_linea": None, "estatico": None},
    {"identificacion": 5, "en_linea": [], "estatico": {"defender": 7, "yara": "x", "firma": [], "ember": {"estado": "ok", "puntuacion": "alto"}, "pe": 3, "suplantacion": 4}},
    {"identificacion": {"malwarebazaar": "si", "circl": 3, "extension_engana": "True", "extensiones_esperadas": 7}, "en_linea": {"VirusTotal": None, "CIRCL": 5, "MalwareBazaar": []},
     "estatico": {"defender": {"estado": ["DETECTADO"], "detalle": {}}, "yara": [None, 3, [], [5]], "firma": {"estado": None, "firmante": 5}, "suplantacion": [None, 3]}},
    {"en_linea": {"VirusTotal": {"estado": "malware", "detalle": None}, "MalwareBazaar": {"estado": "malware"}}},
    {"identificacion": ident(), "en_linea": {"VirusTotal": {"estado": "malware", "detalle": "999999 de 999999 motores lo detectan"}}},
]
for malo in raros:
    r = decidir(malo)
    assert json.loads(json.dumps(r)) == r and r["veredicto"] in ("malicioso", "sospechoso", "sin indicios") and list(r) == ["veredicto", "reglas", "no_comprobado"], (malo, r)
    assert all(isinstance(t, str) for t in r["no_comprobado"]) and all(set(x) == {"id", "nivel", "que", "prueba"} for x in r["reglas"]), (malo, r)
for malo in raros[:8]:  # sin datos con la forma de verdad no hay ningún hallazgo
    assert decidir(malo)["reglas"] == [], malo
assert decidir(raros[-1])["veredicto"] == "malicioso"  # un número de motores desmesurado: un número es un número
rarisimo_din = {"procesos": [None, 3, {"orden": 5}, {"orden": INYECCION}], "hosts_muestra": [1, None, "a.example"], "registro": "x", "etw": 5, "recortado": "True"}
for malo_din, malos_ind in ((rarisimo_din, {"hosts": [None, 3, {"host": 3, "en_linea": 4, "listas": "x"}, {"host": "a.example", "en_linea": {"URLhaus": None, "ThreatFox": 5}}], "recortado": 1}),
                            ("x", "y"), ([], []), ({}, {}), ({"hosts_muestra": ["a"]}, {"hosts": 5}), ({"hosts_muestra": "a"}, None), ({"red": 5, "procesos": 5, "registro": [5]}, {"hosts": [{"en_linea": {"URLhaus": {"estado": "malware"}}}]})):
    r = decidir(notepad(), malo_din, malos_ind, "ok")
    assert json.loads(json.dumps(r)) == r, (malo_din, r)
r = decidir(notepad(), rarisimo_din, {"hosts": [{"host": "a.example", "en_linea": {"URLhaus": None, "ThreatFox": 5}}]})
assert ids(r, "sospechoso") == ["INYECCION"] and "ETW (intentos de red e inyecciones): sin dato" in r["no_comprobado"], r
# Una regla que lanza no tumba el veredicto ni se calla
with mock.patch.object(limpieza, "guia", side_effect=KeyError("ruta")):
    r = decidir(azorult(), din(), hosts())
    assert r["veredicto"] == "malicioso" and "regla PERSISTENCIA: no se pudo evaluar (KeyError)" in r["no_comprobado"], r
# No toca lo que recibe, y es determinista
for args in ((azorult(),), (notepad(), din(procesos=[{"pid": "1", "padre": "a", "orden": INYECCION}], registro=registro, hosts_muestra=["m.example"]), hosts(fila("m.example", threatfox=MALO)), "ok")):
    copia = copy.deepcopy(args)
    assert decidir(*args) == decidir(*args) and args == copia

# --- 13. Datos hostiles: recortados, nunca más largos que el tope, y la terminal no los deja fingir líneas ni mover el cursor ---
hostil = notepad()
hostil.update(nombre=HOSTIL, identificacion={**ident(engana=True, mb=True, circl=True), "tipo": HOSTIL, "extensiones_esperadas": [HOSTIL]},
              en_linea={"CIRCL": servicio("malware", HOSTIL), "MalwareBazaar": servicio("malware", HOSTIL), "VirusTotal": servicio("malware", "60 de 71 motores lo detectan " + HOSTIL)})
hostil["estatico"].update(firma={"estado": veredicto.FIRMAS_NO_VALIDAS[0], "tipo": HOSTIL, "firmante": "CN=" + HOSTIL}, suplantacion=[HOSTIL] * 4, defender={"estado": "DETECTADO", "detalle": HOSTIL},
                          yara=[[HOSTIL, HOSTIL]] * 9, ember={"estado": "error", "detalle": HOSTIL}, capa={"estado": HOSTIL, "detalle": HOSTIL})
hostil_din = din(etw=HOSTIL, procesos=[{"pid": "1", "padre": HOSTIL, "orden": "INYECCIÓN: " + HOSTIL}], hosts_muestra=[HOSTIL, "malo.example"])
hostil_ind = hosts(fila(HOSTIL, urlhaus=("malware", HOSTIL), vt=("malware", HOSTIL)), fila("malo.example", threatfox=("malware", HOSTIL)))
r = decidir(hostil, hostil_din, hostil_ind, HOSTIL)
assert r["veredicto"] == "malicioso" and json.loads(json.dumps(r)) == r, r
assert all(len(x["prueba"]) <= veredicto.TOPE_PRUEBA for x in r["reglas"]), [len(x["prueba"]) for x in r["reglas"]]
assert all(len(t) <= 400 for t in r["no_comprobado"]), [len(t) for t in r["no_comprobado"]]
assert {"MB", "DEFENDER", "VT-MALICIOSO", "RED-MALWARE", "YARA", "SUPLANTACION", "EXTENSION", "FIRMA", "CIRCL-MALWARE", "INYECCION"} <= set(ids(r)), ids(r)
salida = io.StringIO()
with contextlib.redirect_stdout(salida):
    principal.mostrar_veredicto(r)
impreso = salida.getvalue()
assert "\x1b" not in impreso and " " not in impreso and "\r" not in impreso, ascii(impreso)
lineas = impreso.splitlines()
assert [l for l in lineas if l.startswith("Veredicto:")] == ["Veredicto:  MALICIOSO"], lineas  # el texto hostil lleva un «Veredicto:  SIN INDICIOS» que no puede fingir una línea
assert all(l.startswith(("Veredicto:", "  ", "    Prueba: ", "No se pudo comprobar:")) for l in lineas), lineas
assert "\\x1b[2J" in impreso and "\\n" in impreso  # lo hostil sale escapado, no borrado
# La cabecera de la terminal con el de AZORult y el de notepad
salida = io.StringIO()
with contextlib.redirect_stdout(salida):
    principal.mostrar_veredicto(decidir(azorult()))
    principal.mostrar_veredicto(decidir(notepad()))
impreso = salida.getvalue()
assert impreso.startswith("Veredicto:  MALICIOSO\n  MB (malicioso): MalwareBazaar lo tiene como malware\n    Prueba: MalwareBazaar: lista local del 2026-10-16; consulta en línea: MALWARE") , impreso
assert "  DEFENDER (malicioso): Microsoft Defender lo detecta\n    Prueba: Defender: TrojanSpy:MSIL/AgentTesla.SP!MTB\n" in impreso, impreso
assert "Veredicto:  SIN INDICIOS (no es una garantía de que sea seguro)\n  CIRCL-CONOCIDO (nota):" in impreso and "No se pudo comprobar:\n  análisis dinámico (Espacio aislado): no se ejecutó\n" in impreso, impreso

# --- 14. La tabla: ids únicos y estables, niveles válidos, de más a menos grave, y todas explicadas en el README ---
assert len({x[0] for x in veredicto.REGLAS}) == len(veredicto.REGLAS)
assert all(re.fullmatch(r"[A-Z]+(-[A-Z]+)*", x[0]) and x[1] in veredicto.NIVELES and x[2] and callable(x[3]) for x in veredicto.REGLAS)
orden = [veredicto.NIVELES.index(x[1]) for x in veredicto.REGLAS]
assert orden == sorted(orden, reverse=True), orden
readme = (RAIZ / "README.md").read_text(encoding="utf-8")
for id_, nivel, que, _ in veredicto.REGLAS:
    assert f"`{id_}`" in readme, f"la regla {id_} no está en la tabla del README"
assert "sin indicios" in readme.lower() and "seguro" in readme

print("OK")
