# Se lanza con: python tests/test_reglas_dinamico.py (no usa la red ni las listas de verdad: las coincidencias de las listas son inventadas)
# Las dos reglas del dinámico del 2026-11-11: SUELTA-EJECUTABLE y RED-FICHADO (antes, 1 de 17 muestras de malware subía el veredicto solo con el dinámico; con ellas, 7)
from remany import mapa, veredicto


def coincidencia(lista, coincide, tipo, amenaza="botnet_cc", familia="RedLine Stealer"):
    return {"lista": lista, "coincide": coincide, "tipo": tipo, "amenaza": amenaza, "familia": familia, "fecha": "2026-09-25", "cuantas": 1}


def fila(host, *coincidencias):
    return {"host": host, "listas": [list(coincidencias), {"ThreatFox": "2026-11-10", "URLhaus": "2026-11-10"}] if coincidencias else None, "en_linea": None, "motivo": None}


def informe(ficheros=(), procesos=(), red=(), hosts=()):
    return {"informe": "Noriben_x.txt", "procesos": list(procesos), "ficheros": list(ficheros), "registro": [], "red": list(red), "hosts": list(hosts),
            "hosts_muestra": list(hosts), "totales": {}, "de_la_muestra": {}, "recortado": False, "etw": "grabado en todo el sistema"}


def reglas(dinamico, *filas):
    v = veredicto.decidir({}, dinamico, {"hosts": list(filas), "recortado": False}, "ok", "vm", True)
    return v["veredicto"], {r["id"]: r["prueba"] for r in v["reglas"]}


def escribe(ruta, operacion="CreateFile"):
    return {"operacion": operacion, "proceso": "malo.exe", "ruta": ruta}


# 1. SUELTA-EJECUTABLE: un ejecutable o script en AppData, Temp o ProgramData (con las rutas de Noriben, %AppData%, y con las de CAPEsolo, enteras)
for ruta in (r"%AppData%\SubDir\holyaura.exe", r"%LocalAppData%\Temp\sys_update_ae1eb.bat", r"%AllUsersProfile%\x\a.ps1", r"C:\Users\marta\AppData\Roaming\x\b.DLL",
             r"c:\programdata\c.vbs"):
    veredicto_, dichas = reglas(informe([escribe(ruta)]))
    assert veredicto_ == "sospechoso" and ruta in dichas["SUELTA-EJECUTABLE"], (ruta, dichas)
assert "SUELTA-EJECUTABLE" in reglas(informe([escribe(r"%Temp%\a.tmp => %AppData%\a.exe", "RenameFile")]))[1], "un RenameFile cuenta por su destino"
# C:\Windows\Temp no: ahí dejan su motor los instaladores elevados (2026-11-12: Python y VC++ con CAPEsolo, que la escribe entera; Noriben, %WinDir%\Temp).
# Ni las carpetas donde se desempaquetan PyInstaller y NSIS (2026-11-12: 3 falsas alarmas con legítimos sin firma); pero un .bat suelto en Temp sí cuenta
for nada in (escribe(r"C:\Windows\Temp\{8E10B702-BD15-43C1-B2EC-054F908627A1}\.cr\vc_redist.x64.exe"), escribe(r"%WinDir%\Temp\{CCC0ADE7}\.ba\wixstdba.dll"),
             escribe(r"C:\Users\marta\AppData\Local\Temp\_MEI80082\MSVCR100.dll"), escribe(r"%LocalAppData%\Temp\nsiCBB6.tmp\UserInfo.dll"),
             escribe(r"%Temp%\_MEI68922\VCRUNTIME140.dll"),
             escribe(r"C:\Program Files\App\app.exe"), escribe(r"%AppData%\x\notas.txt"), escribe(r"%AppData%\x\a.exe", "ReadFile"),
             escribe(r"%AppData%\a.exe => C:\Program Files\a.txt", "RenameFile"), {"operacion": "CreateFile", "ruta": 3}, "no es un dict"):
    assert reglas(informe([nada])) == ("sin indicios", {}), nada
v, dichas = reglas(informe([escribe(r"%AppData%\a.exe"), escribe(r"%AppData%\a.exe"), escribe(r"%AppData%\b.exe")]))
assert dichas["SUELTA-EJECUTABLE"].count(r"%AppData%\a.exe") == 1, "sin repetir"

# 2. RED-FICHADO: el indicador exacto en las listas locales, o una IP de un ip:puerto o una URL fichados; un dominio solo por host, no (se queda en RED-LISTAS)
c2 = fila("146.19.49.35", coincidencia("ThreatFox", "host", "ip:puerto"))
v, dichas = reglas(informe(hosts=["146.19.49.35"]), c2)
assert v == "sospechoso" and dichas["RED-FICHADO"] == "Contactó con 146.19.49.35 (ThreatFox: ip:puerto, botnet_cc, RedLine Stealer)" and "RED-LISTAS" in dichas, dichas
url = fila("https://telegram.me/scat33s", coincidencia("ThreatFox", "exacta", "url", familia="Vidar"))
assert "RED-FICHADO" in reglas(informe(), url)[1]
assert "RED-FICHADO" in reglas(informe(), fila("malo.example", coincidencia("ThreatFox", "exacta", "domain")))[1]
assert "RED-FICHADO" in reglas(informe(), fila("217.60.195.141", coincidencia("URLhaus", "host", "url", "malware_download", "bat")))[1]
compartido = fila("github.com", coincidencia("URLhaus", "host", "url", "malware_download", "exe"))
v, dichas = reglas(informe(), compartido)
assert v == "sin indicios" and "RED-FICHADO" not in dichas and "RED-LISTAS" in dichas, dichas
assert "RED-FICHADO" not in reglas(informe(), fila("146.19.49.35"))[1]
assert veredicto.riesgo_host(c2) == "sospechoso" and veredicto.servicios_de_riesgo(c2) == ["ThreatFox"]
assert veredicto.riesgo_host(compartido) == "sin datos" and veredicto.servicios_de_riesgo(compartido) == []

# 2b. Las firmas de CAPEsolo (2026-11-12): las de familia dan «malicioso»; Unpacker, «sospechoso»; las demás (y con Noriben no hay ninguna) no cuentan
def firma(nombre, descripcion="x"):
    return {"nombre": nombre, "descripcion": descripcion, "gravedad": "3"}


con_familia = {**informe(), "firmas_capesolo": [firma("cape_detected_threat", "CAPE detected the RedLine malware family"), firma("Unpacker")]}
v, dichas = reglas(con_familia)
assert v == "malicioso" and "RedLine" in dichas["CAPE-FAMILIA"] and "CAPE-DESEMPAQUETA" in dichas, dichas
assert reglas({**informe(), "firmas_capesolo": [firma("cape_extracted_config")]})[0] == "malicioso"
v, dichas = reglas({**informe(), "firmas_capesolo": [firma("Unpacker"), firma("network_activity"), firma("CAPE_DETECTED_THREAT"), "raro", {"nombre": ["x"]}]})
assert v == "sospechoso" and list(dichas) == ["CAPE-DESEMPAQUETA"], dichas
assert reglas(informe()) == ("sin indicios", {}) and reglas({**informe(), "firmas_capesolo": "raro"}) == ("sin indicios", {})

# 2c. RED-TUNEL: un servicio de túnel o DNS dinámico, por el final del nombre (2026-11-12: las QuasarRAT llamaban a *.portmap.host)
for host in ("patri00-42082.portmap.host", "PORTMAP.HOST", "abc.ngrok-free.app.", "x.duckdns.org", "buildthework.theworkpc.com"):
    v, dichas = reglas(informe(hosts=[host]))
    assert v == "sospechoso" and host in dichas["RED-TUNEL"], (host, dichas)
for host in ("notportmap.host", "portmap.host.example.com", "duckdns.org.evil.example", "telegram.me", "198.51.100.7"):
    assert "RED-TUNEL" not in reglas(informe(hosts=[host]))[1], host
assert "RED-TUNEL" not in reglas({**informe(), "hosts": ["x.portmap.host"], "hosts_muestra": []})[1], "solo lo que hizo la muestra, no lo de toda la máquina"

# 3. El mapa pinta lo mismo que el veredicto: el host de una URL fichada sale en ámbar, y uno sin nada, gris
muestra = {"pid": "100", "padre": "1", "orden": r'"C:\remany-trabajo\muestra\malo.exe"'}
din = informe(procesos=[muestra], red=[{"protocolo": "TCP", "direccion": "intento", "proceso": "malo.exe", "servidor": "149.154.167.99:443"},
                                       {"protocolo": "DNS", "direccion": "intento", "proceso": "malo.exe", "servidor": "telegram.me (A)"},
                                       {"protocolo": "DNS", "direccion": "intento", "proceso": "malo.exe", "servidor": "inocente.example (A)"}],
              hosts=["149.154.167.99", "telegram.me", "inocente.example"])
filas = {"hosts": [fila("telegram.me"), url, fila("inocente.example")], "recortado": False}
m = mapa.construir(din, filas, veredicto.decidir({}, din, filas, "ok", "vm", True))
riesgo = {n["etiqueta"]: n["riesgo"] for n in m["nodos"] if n["tipo"] == "host"}
assert riesgo["telegram.me"] == "sospechoso" and riesgo["inocente.example"] == "sin datos", riesgo


# 4. «sin indicios» dice cuándo el dinámico no llegó a ver a la muestra (2026-11-13: de 20 en la VM con Noriben, una no arrancó y 4 se cerraron solas con un fallo; acababan
# «ok» y el veredicto no lo decía). Son límites, no reglas: no suben el veredicto
def no_visto(dinamico):
    v = veredicto.decidir({}, dinamico, None, "ok", "vm", True)
    assert v["veredicto"] == "sin indicios", v
    return [x for x in v["no_comprobado"] if x.startswith("análisis dinámico: ")]


assert no_visto(informe()) == [] and no_visto({**informe(), "de_la_muestra": {"procesos": 1}, "fallos": 0}) == []
(sin_arrancar,) = no_visto({**informe(), "de_la_muestra": {"procesos": 0, "ficheros": 0}})
assert sin_arrancar.startswith("análisis dinámico: no se vio ningún proceso de la muestra"), sin_arrancar
(cerrada,) = no_visto({**informe(), "de_la_muestra": {"procesos": 2}, "fallos": 1})
assert cerrada.startswith("análisis dinámico: un proceso de la muestra se cerró con un fallo"), cerrada
a = veredicto.decidir({}, {**informe(), "fallos": 1}, None, "ok", "vm", True)
b = veredicto.decidir({}, {**informe(), "fallos": 0}, None, "ok", "vm", False)
assert any("se cerró con un fallo" in x for x in veredicto.combinar(a, a)["no_comprobado"]), "con los dos motores, si se cerró en los dos, se dice"
assert not any("se cerró con un fallo" in x for x in veredicto.combinar(a, b)["no_comprobado"]), "si con el otro motor no se cerró, ese sí la vio"
# Con los dos motores, cada uno cuenta con sus palabras cómo le fue: si ninguno la vio bien, se quedan las dos frases (2026-11-13: la Vidar que no arranca salía «sin indicios»
# sin ninguna); si uno sí la vio, ninguna
sin_proceso = veredicto.decidir({}, {**informe(), "de_la_muestra": {"procesos": 0}}, None, "ok", "vm", True)
sin_informe = veredicto.decidir({}, None, None, "error", "vm", False)
juntos = [x for x in veredicto.combinar(sin_proceso, sin_informe)["no_comprobado"] if x.startswith("análisis dinámico")]
assert len(juntos) == 2 and juntos[0].startswith("análisis dinámico: no se vio ningún proceso") and juntos[1] == "análisis dinámico: sin informe legible (estado: error)", juntos
assert not any(x.startswith("análisis dinámico") for x in veredicto.combinar(sin_proceso, b)["no_comprobado"])

print("OK")
