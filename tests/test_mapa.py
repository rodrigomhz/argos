# Se lanza con: python tests/test_mapa.py (sin red ni Espacio aislado: informes falsos con la forma real de dinamico.informe y de analisis.indicadores; el informe real de tu
# remany-datos, si está, solo se lee; las listas locales se apartan; lanza dos procesos de Python más, para ver que el mapa no depende del orden de los conjuntos)
import copy
import itertools
import json
import os
import subprocess
import sys
from pathlib import Path

from remany import analisis, dinamico, listas, mapa, veredicto
from remany.veredicto import decidir

listas.CARPETA = Path("carpeta-que-no-existe")  # sin listas: el test no depende de las de tu equipo
ID = dinamico.INVITADO_TRABAJO + "\\muestra\\"
# Sin espacios: lo es un host y el ejecutable de una orden. Un nombre de proceso es un nombre de fichero, así que sin barras ni «:» (ntpath.basename las parte); un host, no
HOSTIL_P = "x\"<img_src=x_onerror=window.__xss=1>'<script>window.__xss=2<" + "y" * 600
HOSTIL_H = "x\"<img/src=x/onerror=window.__xss=1></script><script>window.__xss=2</script>'" + "y" * 600
CON_ESPACIOS = "a\"b'c</script>\n Veredicto:  SIN INDICIOS\x1b[2J‮" + "z" * 600


def servicio(estado, detalle=""):
    return {"estado": estado, "detalle": detalle or estado}


def fila(host, urlhaus="no figura", threatfox="no figura", vt="no figura", motivo=None, linea=True):
    return {"host": host, "listas": None, "motivo": motivo,
            "en_linea": {"URLhaus": servicio(urlhaus), "ThreatFox": servicio(threatfox), "VirusTotal": servicio(vt)} if linea and not motivo else None}


def fila_vt(host, motores=70, **mas):
    """Una fila en la que VirusTotal marca el host con tantos motores: desde VT_MALICIOSO es sospechoso (RED-VT-ALTO), lo único que pinta un host en ámbar."""
    f = fila(host, **mas)
    f["en_linea"]["VirusTotal"] = servicio("malware", f"{motores} de 90 motores lo detectan")
    return f


def indicadores(*filas, recortado=False):
    return {"hosts": list(filas), "recortado": recortado}


def proceso(pid, padre, orden):
    return {"pid": pid, "padre": padre, "orden": orden}


def intento(protocolo, quien, servidor):
    return {"protocolo": protocolo, "direccion": "intento", "proceso": quien, "servidor": servidor}


def informe(procesos=(), red=(), hosts=None):
    """Lo que devuelve dinamico.informe(), con lo que usa el mapa; hosts_muestra son los de la red, sin repetir y sin puerto, si no se dicen."""
    hosts = hosts if hosts is not None else list(dict.fromkeys(i["servidor"].split()[0] if i["protocolo"] == "DNS" else i["servidor"].split()[0].rsplit(":", 1)[0] for i in red))
    return {"informe": "Noriben_x.txt", "procesos": list(procesos), "ficheros": [], "registro": [], "red": list(red), "hosts": hosts, "hosts_muestra": hosts,
            "totales": {}, "de_la_muestra": {}, "recortado": False, "etw": "grabado en todo el sistema"}


# --- Geometría: lo que se comprueba es el trazo que la ventana dibuja (la ruta que da el mapa), no una aproximación aparte ---
def curva(ruta, pasos=24):
    """La ruta (una cadena de cúbicas de Bézier) como una línea quebrada de muchos tramos."""
    puntos = [tuple(ruta[0])]
    for i in range(0, len(ruta) - 1, 3):
        p0, p1, p2, p3 = ruta[i:i + 4]
        for k in range(1, pasos + 1):
            t = k / pasos
            u = 1 - t
            puntos.append(tuple(u ** 3 * p0[j] + 3 * u * u * t * p1[j] + 3 * u * t * t * p2[j] + t ** 3 * p3[j] for j in (0, 1)))
    return puntos


def lado_de(a, b, c):
    return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])


def en_el_tramo(a, b, c):
    return abs(lado_de(a, b, c)) < 1e-6 and min(a[0], b[0]) - 1e-6 <= c[0] <= max(a[0], b[0]) + 1e-6 and min(a[1], b[1]) - 1e-6 <= c[1] <= max(a[1], b[1]) + 1e-6


def se_cruzan(p, q, r, s):
    """¿Los tramos pq y rs tienen algún punto en común? Se cortan o se rozan: una flecha que roza a otra, o que va por encima, también estorba."""
    d1, d2, d3, d4 = lado_de(r, s, p), lado_de(r, s, q), lado_de(p, q, r), lado_de(p, q, s)
    return (d1 * d2 < 0 and d3 * d4 < 0) or en_el_tramo(r, s, p) or en_el_tramo(r, s, q) or en_el_tramo(p, q, r) or en_el_tramo(p, q, s)


def cruces(m):
    """Los pares de flechas que se cruzan o se rozan. Dos flechas que comparten una caja (lanza e inyecta de padre a hijo, dos que salen del mismo proceso...) se tocan en ella y no cuentan."""
    lineas = [(a, curva(a["ruta"])) for a in m["aristas"]]
    pares = []
    for (a, linea_a), (b, linea_b) in itertools.combinations(lineas, 2):
        if {a["de"], a["a"]} & {b["de"], b["a"]}:
            continue
        if any(se_cruzan(p, q, r, s) for p, q in zip(linea_a, linea_a[1:]) for r, s in zip(linea_b, linea_b[1:])):
            pares.append(((a["de"], a["a"], a["tipo"]), (b["de"], b["a"], b["tipo"])))
    return pares


def dentro(punto, nodo, margen=1):
    return nodo["x"] + margen < punto[0] < nodo["x"] + nodo["ancho"] - margen and nodo["y"] + margen < punto[1] < nodo["y"] + nodo["alto"] - margen


def por_detras(m):
    """Las flechas que pasan por dentro de una caja que no es ni su origen ni su destino."""
    cajas = {n["id"]: n for n in m["nodos"]}
    return sorted({(a["de"], a["a"], n["id"]) for a in m["aristas"] for punto in curva(a["ruta"]) for n in cajas.values() if n["id"] not in (a["de"], a["a"]) and dentro(punto, n)})


def solapes(m):
    return [(a["id"], b["id"]) for a, b in itertools.combinations(m["nodos"], 2)
            if a["x"] < b["x"] + b["ancho"] and b["x"] < a["x"] + a["ancho"] and a["y"] < b["y"] + b["alto"] and b["y"] < a["y"] + a["alto"]]


def comprobar(m, sin_cruces=True):
    """Lo que tiene que cumplir cualquier mapa: JSON, ids únicos y flechas entre nodos que existen, nada solapado ni fuera del lienzo, las etiquetas recortadas a lo que cabe en su
    caja, ninguna flecha por detrás de una caja y, si se pide, ni un cruce de flechas."""
    assert json.loads(json.dumps(m)) == m and set(m) == {"nodos", "aristas", "columnas", "ancho", "alto", "recortado", "resumen"}, set(m)
    # Los títulos de columna caben en la franja de arriba: ninguna caja empieza antes de MARGEN + CABECERA
    assert m["columnas"][0] == {"x": mapa.MARGEN, "titulo": "Procesos de la muestra"} and all(n["y"] >= mapa.MARGEN + mapa.CABECERA for n in m["nodos"]), m["columnas"]
    ids = [n["id"] for n in m["nodos"]]
    assert len(set(ids)) == len(ids) and all(a["de"] in ids and a["a"] in ids and a["de"] != a["a"] for a in m["aristas"])
    assert all(set(n) == {"id", "tipo", "etiqueta", "completo", "detalle", "rol", "principal", "riesgo", "x", "y", "ancho", "alto"} and n["tipo"] in ("proceso", "host")
               and type(n["principal"]) is bool and len(n["rol"]) <= max((n["ancho"] - 16 - mapa.ICONO) // mapa.LETRA_DETALLE, 4)
               and n["riesgo"] in mapa.RIESGOS and all(type(n[c]) is int for c in ("x", "y", "ancho", "alto")) for n in m["nodos"])
    assert all(set(a) == {"de", "a", "tipo", "riesgo", "protocolos", "ruta"} and a["tipo"] in ("lanza", "inyecta", "indicio", "conecta") and a["riesgo"] in mapa.RIESGOS
               and len(a["ruta"]) % 3 == 1 for a in m["aristas"])
    assert solapes(m) == [], solapes(m)
    assert all(0 <= n["x"] and n["x"] + n["ancho"] <= m["ancho"] and 0 <= n["y"] and n["y"] + n["alto"] <= m["alto"] for n in m["nodos"]), m["ancho"]
    assert all(0 <= x <= m["ancho"] and 0 <= y <= m["alto"] for a in m["aristas"] for x, y in curva(a["ruta"])), "una flecha se sale del lienzo"
    assert all(len(n["etiqueta"]) <= max((n["ancho"] - 16) // mapa.LETRA, 4) and len(n["detalle"]) <= max((n["ancho"] - 16) // mapa.LETRA_DETALLE, 4) for n in m["nodos"]), \
        [(len(n["etiqueta"]), n["ancho"]) for n in m["nodos"]]
    assert por_detras(m) == [], por_detras(m)
    if sin_cruces:
        assert cruces(m) == [], cruces(m)


def nodo(m, etiqueta):
    [encontrado] = [n for n in m["nodos"] if n["etiqueta"] == etiqueta]
    return encontrado


def flechas(m, tipo=None):
    return [(a["de"], a["a"], a["tipo"]) for a in m["aristas"] if tipo in (None, a["tipo"])]


def riesgos(m):
    return {n["etiqueta"]: n["riesgo"] for n in m["nodos"]}


# --- 0. Los comprobadores de arriba detectan lo que buscan (si no, lo demás no probaría nada): un mapa hecho a mano, con dos flechas rectas que se cruzan ---
def caja(id_, x, y):
    return {"id": id_, "tipo": "host", "etiqueta": id_, "completo": id_, "detalle": "", "rol": "", "principal": False, "riesgo": "sin datos", "x": x, "y": y, "ancho": 100, "alto": 40}


def recta(de, a):
    (x0, y0), (x1, y1) = (de["x"] + de["ancho"], de["y"] + 20), (a["x"], a["y"] + 20)
    return {"de": de["id"], "a": a["id"], "tipo": "conecta", "riesgo": "sin datos", "protocolos": [], "ruta": [[x0, y0], [x0, y0], [x1, y1], [x1, y1]]}


a, b, c, d = caja("a", 0, 40), caja("b", 0, 140), caja("c", 300, 40), caja("d", 300, 140)  # bajo la franja de los títulos de columna
sano = {"nodos": [a, b, c, d], "aristas": [recta(a, c), recta(b, d)], "columnas": [{"x": mapa.MARGEN, "titulo": "Procesos de la muestra"}], "ancho": 400, "alto": 180,
        "recortado": False, "resumen": ""}
comprobar(sano)
cruzado = {**sano, "aristas": [recta(a, d), recta(b, c)]}  # las mismas cajas, con las flechas cruzadas
assert cruces(cruzado) == [(("a", "d", "conecta"), ("b", "c", "conecta"))] and cruces(sano) == [] and por_detras(sano) == [] and solapes(sano) == []
assert por_detras({**sano, "nodos": [*sano["nodos"], caja("g", 150, 40)]}) == [("a", "c", "g")]  # una caja en medio de una flecha
assert solapes({**sano, "nodos": [*sano["nodos"], caja("f", 50, 60)]}) == [("a", "f")]
assert se_cruzan((0, 0), (10, 10), (0, 10), (10, 0)) and se_cruzan((0, 0), (10, 0), (10, 0), (20, 5)) and se_cruzan((0, 0), (10, 0), (5, 0), (20, 0))  # cortarse, tocarse y ir por encima
assert not se_cruzan((0, 0), (10, 0), (11, 0), (20, 5)) and not se_cruzan((0, 0), (10, 0), (0, 1), (10, 5)) and not se_cruzan((0, 0), (10, 10), (0, 10), (4, 6))
for roto in (cruzado, {**sano, "ancho": 300}, {**sano, "alto": 20}, {**sano, "nodos": [a, a, c, d]}, {**sano, "nodos": [*sano["nodos"], caja("g", 150, 40)]},
             {**sano, "nodos": [*sano["nodos"], caja("f", 50, 60)]}, {**sano, "aristas": [{**recta(a, c), "ruta": [[0, 0], [0, 0], [500, 0], [500, 0]]}]}):
    try:
        comprobar(roto)
    except AssertionError:
        pass
    else:
        raise AssertionError("comprobar() no vio el fallo")

# --- 1. Un caso con de todo: un árbol, una inyección, un indicio y hosts de cada riesgo ---
PROCESOS = [
    proceso("7100", "malo.exe", "INYECCIÓN: hilo remoto en explorer.exe (pid 7100) desde malo.exe (pid 5460), inicio 0x7FFD21C20E50"),
    proceso("3300", "ayuda.exe", "INDICIO: abrió winlogon.exe (pid 3300) con permiso de crear hilos (0x2)"),
    proceso("5460", "cmd.exe", ID + "malo.exe"),  # la muestra (su padre, el lanzador, no está en el árbol)
    proceso("6960", "malo.exe", "ayuda.exe /x"),
    proceso("7000", "malo.exe", "cmd.exe /c ping visto.example"),
    proceso("7010", "cmd.exe", "ping.exe -n 1 visto.example"),
]
# Al revés de como están en el árbol (primero lo de más abajo): sin ordenar los hosts por quien los contactó, las flechas se cruzarían
RED = [
    intento("DNS", "ping.exe", "visto.example (A) (sin registros en la caché)"),
    intento("DNS", "cmd.exe", "vt.example (A) (sin registros en la caché)"),
    intento("TCP", "explorer.exe", "192.0.2.9:8080 (conexión rechazada)"),
    intento("TCP", "ayuda.exe", "198.51.100.7:443 (red inalcanzable)"),
    intento("DNS", "ayuda.exe", "c2.example (A) (sin registros en la caché)"),
    intento("UDP", "ayuda.exe", "203.0.113.5:53 (red inalcanzable)"),
    intento("DNS", "malo.exe", "neutro.example (A) (sin registros en la caché)"),
    intento("TCP", "ayuda.exe", "198.51.100.7:80 (red inalcanzable)"),  # otra vez TCP al mismo host, y otra vez DNS: los protocolos no se repiten
    intento("DNS", "ayuda.exe", "c2.example (AAAA) (sin registros en la caché)"),
    intento("TCP", "ayuda.exe", "203.0.113.5:443 (red inalcanzable)"),
]
FILAS = [fila("visto.example", urlhaus="visto antes"), fila_vt("vt.example"), fila("192.0.2.9", urlhaus="malware", threatfox="malware"),
         fila("198.51.100.7", threatfox="malware"), fila("c2.example", urlhaus="malware"), fila("203.0.113.5"), fila("neutro.example")]
CASO = informe(PROCESOS, RED)
m = mapa.construir(CASO, indicadores(*FILAS))
comprobar(m)
assert len([n for n in m["nodos"] if n["tipo"] == "proceso"]) == 6 and len([n for n in m["nodos"] if n["tipo"] == "host"]) == 7 and m["recortado"] is False, m["nodos"]
assert m["resumen"] == "6 procesos, 7 hosts, 6 maliciosos, 3 sospechosos", m["resumen"]
# El riesgo de cada nodo. Los hosts, el de las reglas RED-*; los procesos, el de lo que hicieron. «visto antes» en URLhaus es una nota y no pinta (Calvo, 2026-11-10):
# visto.example y ping.exe, sin datos. VirusTotal con 70 motores sí: vt.example y cmd.exe, sospechosos (los umbrales de motores se prueban en el punto 3)
assert riesgos(m) == {"malo.exe": "malicioso", "ayuda.exe": "malicioso", "cmd.exe": "sospechoso", "ping.exe": "sin datos", "explorer.exe": "malicioso", "winlogon.exe": "sospechoso",
                      "visto.example": "sin datos", "vt.example": "sospechoso", "192.0.2.9": "malicioso", "198.51.100.7": "malicioso", "c2.example": "malicioso",
                      "203.0.113.5": "sin datos", "neutro.example": "sin datos"}, riesgos(m)
# Las flechas: el árbol (lanza), la inyección y el indicio, y las conexiones; la inyección es malicioso, el indicio sospechoso, lanza no lleva riesgo y la conexión, el del host
ids = {n["etiqueta"]: n["id"] for n in m["nodos"]}
assert sorted(flechas(m)) == sorted([(ids["malo.exe"], ids["ayuda.exe"], "lanza"), (ids["malo.exe"], ids["cmd.exe"], "lanza"), (ids["cmd.exe"], ids["ping.exe"], "lanza"),
                                      (ids["malo.exe"], ids["explorer.exe"], "inyecta"), (ids["ayuda.exe"], ids["winlogon.exe"], "indicio"),
                                      (ids["ping.exe"], ids["visto.example"], "conecta"), (ids["cmd.exe"], ids["vt.example"], "conecta"),
                                      (ids["explorer.exe"], ids["192.0.2.9"], "conecta"), (ids["ayuda.exe"], ids["198.51.100.7"], "conecta"),
                                      (ids["ayuda.exe"], ids["c2.example"], "conecta"), (ids["ayuda.exe"], ids["203.0.113.5"], "conecta"),
                                      (ids["malo.exe"], ids["neutro.example"], "conecta")]), flechas(m)
assert {a["tipo"]: a["riesgo"] for a in m["aristas"] if a["tipo"] != "conecta"} == {"lanza": "sin datos", "inyecta": "malicioso", "indicio": "sospechoso"}
# Van de menos a más grave, que es como se dibujan: donde varias comparten un tramo (las tres de ayuda.exe) se ve la peor, y lanza va antes que una inyección a un hijo suyo
assert [mapa.RIESGOS.index(a["riesgo"]) for a in m["aristas"]] == sorted(mapa.RIESGOS.index(a["riesgo"]) for a in m["aristas"]) and m["aristas"][0]["tipo"] == "lanza" and m["aristas"][-1]["riesgo"] == "malicioso"
riesgo_de = {n["id"]: n["riesgo"] for n in m["nodos"]}
assert all(a["riesgo"] == riesgo_de[a["a"]] for a in m["aristas"] if a["tipo"] == "conecta")
assert sorted((a["a"], a["protocolos"]) for a in m["aristas"] if a["tipo"] == "conecta" and a["de"] == ids["ayuda.exe"]) == sorted(
    [(ids["198.51.100.7"], ["TCP"]), (ids["c2.example"], ["DNS"]), (ids["203.0.113.5"], ["TCP", "UDP"])])
# Los detalles: pid y lo que hizo; protocolos y quién lo dice
assert nodo(m, "malo.exe")["detalle"] == "pid 5460 · la muestra, inyecta" and nodo(m, "explorer.exe")["detalle"] == "pid 7100 · inyectado"
# El papel de cada caja, para leer el mapa sin leyenda; solo la muestra es «principal» (lleva la diana)
assert nodo(m, "malo.exe")["rol"] == "Proceso principal: la muestra" and nodo(m, "malo.exe")["principal"] is True and nodo(m, "explorer.exe")["principal"] is False
assert nodo(m, "explorer.exe")["rol"] == "Inyectado por la muestra" and nodo(m, "winlogon.exe")["rol"] == "Abierto para inyectar"
assert nodo(m, "cmd.exe")["rol"] == "Lanzado por malo.exe" and nodo(m, "192.0.2.9")["rol"] == "Servidor contactado"
assert [c["titulo"] for c in m["columnas"]] == ["Procesos de la muestra", "Procesos de Windows tocados", "Servidores contactados"]
assert mapa._carpeta_soltado("%LocalAppData%\\Temp\\PMN3CD5.tmp\\x.exe") == "%Temp%" and mapa._carpeta_soltado("%AllUsersProfile%\\USOShared\\x.exe") == "%ProgramData%"
assert mapa._carpeta_soltado("C:\\Windows\\System32\\cmd.exe") is None
assert nodo(m, "ayuda.exe")["detalle"] == "pid 6960 · abrió con permiso" and nodo(m, "winlogon.exe")["detalle"] == "pid 3300 · abierto" and nodo(m, "cmd.exe")["detalle"] == "pid 7000"
assert nodo(m, "192.0.2.9")["detalle"] == "TCP · URLhaus, ThreatFox" and nodo(m, "c2.example")["detalle"] == "DNS · URLhaus" and nodo(m, "visto.example")["detalle"] == "DNS" and nodo(m, "vt.example")["detalle"] == "DNS · VirusTotal"
assert nodo(m, "198.51.100.7")["detalle"] == "TCP · ThreatFox" and nodo(m, "neutro.example")["detalle"] == "DNS" and nodo(m, "203.0.113.5")["detalle"] == "TCP y UDP"
# Tres columnas: el árbol a la izquierda (sangrado por profundidad y en orden de recorrido), los de fuera en medio y los hosts a la derecha
arbol = ("malo.exe", "ayuda.exe", "cmd.exe", "ping.exe")
assert [nodo(m, e)["x"] for e in arbol] == [mapa.MARGEN + n * mapa.SANGRIA for n in (0, 1, 1, 2)]
assert [nodo(m, e)["y"] for e in arbol] == [nodo(m, "malo.exe")["y"] + n * mapa.PASO for n in range(4)]
assert len({nodo(m, e)["x"] + nodo(m, e)["ancho"] for e in arbol}) == 1  # todas acaban en el mismo borde: de ahí salen las flechas
assert nodo(m, "explorer.exe")["x"] == nodo(m, "winlogon.exe")["x"] == nodo(m, "malo.exe")["x"] + nodo(m, "malo.exe")["ancho"] + mapa.HUECO
assert {nodo(m, h)["x"] for h in ("visto.example", "vt.example", "192.0.2.9", "198.51.100.7", "c2.example", "203.0.113.5", "neutro.example")} == {m["ancho"] - mapa.MARGEN - mapa.ANCHO_HOST}
# Los hosts, ordenados por la altura de quien los contactó: los de malo.exe arriba y los de ping.exe abajo (la lista de arriba los daba al revés); a igual altura, el más grave primero
alturas = [nodo(m, h)["y"] for h in ("neutro.example", "192.0.2.9", "198.51.100.7", "c2.example", "203.0.113.5", "vt.example", "visto.example")]
assert alturas == sorted(alturas) and len(set(alturas)) == 7, alturas
# Los de fuera, cada uno en el hueco entre dos filas del árbol (por donde no pasa ninguna flecha recta) y en el orden de quien los tocó
assert nodo(m, "explorer.exe")["y"] == nodo(m, "malo.exe")["y"] + mapa.PASO // 2 and nodo(m, "winlogon.exe")["y"] == nodo(m, "ayuda.exe")["y"] + mapa.PASO // 2
# Determinista, y sin tocar lo que se le da
entrada, copia = (CASO, indicadores(*FILAS)), copy.deepcopy((CASO, indicadores(*FILAS)))
assert mapa.construir(*entrada) == mapa.construir(*copia) == m and entrada == copia
for semilla in ("1", "2"):  # y no depende del orden de los conjuntos (que cambia con PYTHONHASHSEED)
    fuera = subprocess.run([sys.executable, "-c", "import json, sys; from remany import mapa; d = json.load(sys.stdin); print(json.dumps(mapa.construir(*d)))"],
                           input=json.dumps([CASO, indicadores(*FILAS)]), capture_output=True, text=True, check=True, env={**os.environ, "PYTHONHASHSEED": semilla})
    assert json.loads(fuera.stdout) == m, semilla

# --- 2. El nivel del veredicto del fichero es el mínimo de la muestra ---
mini = informe([proceso("1", "cmd.exe", ID + "m.exe"), proceso("2", "m.exe", "h.exe")], [intento("DNS", "h.exe", "bien.example (A)")])
for nivel_fichero, esperado in (("malicioso", "malicioso"), ("sospechoso", "sospechoso"), ("sin indicios", "sin datos")):
    r = riesgos(mapa.construir(mini, indicadores(fila("bien.example")), {"veredicto": nivel_fichero, "reglas": [], "no_comprobado": []}))
    assert r == {"m.exe": esperado, "h.exe": "sin datos", "bien.example": "sin datos"}, (nivel_fichero, r)
assert riesgos(mapa.construir(mini, None)) == {"m.exe": "sin datos", "h.exe": "sin datos", "bien.example": "sin datos"}  # sin veredicto, ni indicadores
assert riesgos(mapa.construir(mini, None, "malicioso"))["m.exe"] == "sin datos"  # solo vale el dict de veredicto.decidir
r = riesgos(mapa.construir(CASO, indicadores(*FILAS), {"veredicto": "sospechoso"}))
assert r["malo.exe"] == "malicioso" and r["ping.exe"] == "sin datos"  # el nivel del fichero no sube a quien no es la muestra, y no baja a la muestra

# --- 3. riesgo_host decide lo mismo que las reglas RED-* del veredicto, para todas las combinaciones de lo que dicen los servicios ---
ESTADOS = ("no figura", "malware", "visto antes", "error", "sin clave", "límite", "conocido")
visto = set()
for urlhaus, threatfox, vt in itertools.product(ESTADOS, repeat=3):
    f = fila("h.example", urlhaus, threatfox, vt)
    r = decidir({"nombre": "x"}, informe(hosts=["h.example"]), indicadores(f))
    reglas = {x["id"] for x in r["reglas"]}
    esperado = "malicioso" if "RED-MALWARE" in reglas else "sospechoso" if "RED-VT-ALTO" in reglas else "sin datos"
    assert ("RED-VISTA" in reglas) == (urlhaus == "visto antes"), (urlhaus, threatfox, vt, reglas)  # la nota sale siempre, pero no pinta
    assert veredicto.riesgo_host(f) == esperado, (urlhaus, threatfox, vt, veredicto.riesgo_host(f), esperado)
    visto.add(esperado)
    # y el mapa pinta el host con él, y nombra a los servicios que lo dicen
    mh = mapa.construir(informe([proceso("1", "cmd.exe", ID + "m.exe")], [intento("DNS", "m.exe", "h.example (A)")]), indicadores(f))
    assert nodo(mh, "h.example")["riesgo"] == esperado and (esperado == "sin datos") == (veredicto.servicios_de_riesgo(f) == []), (urlhaus, threatfox, vt)
assert visto == {"malicioso", "sin datos"}  # sin el número de motores de VirusTotal nada es sospechoso: «visto antes» ya no lo es (Calvo, 2026-11-10)
# VirusTotal con el número de motores (decidido por Calvo el 2026-10-31): desde VT_MALICIOSO pinta el host en ámbar (sospechoso, nunca malicioso); por debajo no pinta.
# URLhaus y ThreatFox mandan sobre él; el mapa dice quién lo marca, y el veredicto lo cuenta con la misma regla (RED-VT-ALTO). «visto antes» ni pinta ni figura entre los que lo marcan
for motores, urlhaus, esperado, servicios in ((4, "no figura", "sin datos", []), (5, "no figura", "sospechoso", ["VirusTotal"]), (70, "no figura", "sospechoso", ["VirusTotal"]),
                                              (70, "malware", "malicioso", ["URLhaus"]), (4, "visto antes", "sin datos", []), (70, "visto antes", "sospechoso", ["VirusTotal"])):
    f = fila_vt("h.example", motores, urlhaus=urlhaus)
    reglas = {x["id"] for x in decidir({"nombre": "x"}, informe(hosts=["h.example"]), indicadores(f))["reglas"]}
    assert veredicto.riesgo_host(f) == esperado and veredicto.servicios_de_riesgo(f) == servicios, (motores, urlhaus, veredicto.riesgo_host(f), veredicto.servicios_de_riesgo(f))
    assert ("RED-VT-ALTO" in reglas) == (motores >= veredicto.VT_MALICIOSO), (motores, urlhaus, reglas)  # la regla se dispara igual: es una prueba más
    mh = mapa.construir(informe([proceso("1", "cmd.exe", ID + "m.exe")], [intento("DNS", "m.exe", "h.example (A)")]), indicadores(f))
    assert nodo(mh, "h.example")["riesgo"] == esperado and nodo(mh, "h.example")["detalle"] == "DNS" + (" · " + ", ".join(servicios) if servicios else ""), nodo(mh, "h.example")
# lo que no es un host contrastado: sin consulta en línea, una IP privada, o respuestas con otra forma
for rara in (fila("h.example", linea=False), fila("10.0.0.1", motivo="es una IP privada o reservada: no sale del equipo"), {"host": "h.example"}, {"host": "h.example", "en_linea": []},
             {"host": "h.example", "en_linea": {"URLhaus": None, "ThreatFox": "malware", "VirusTotal": 5}}, {"host": "h.example", "en_linea": {"URLhaus": {"estado": ["malware"]}}}):
    assert veredicto.riesgo_host(rara) == "sin datos" and veredicto.servicios_de_riesgo(rara) == [], rara
    assert not {"RED-MALWARE", "RED-VISTA", "RED-VT-ALTO"} & {x["id"] for x in decidir({"nombre": "x"}, informe(hosts=["h.example"]), indicadores(rara))["reglas"]}, rara

# --- 4. Nombres hostiles: lo mismo que el caso 1 con todos los nombres cambiados por textos largos, con comillas, etiquetas y scripts ---
texto = json.dumps([CASO, indicadores(*FILAS)])
for numero, nombre in enumerate(("malo.exe", "ayuda.exe", "cmd.exe", "ping.exe", "explorer.exe", "winlogon.exe")):
    texto = texto.replace(nombre, json.dumps(f"p{numero}{HOSTIL_P}")[1:-1] + ".exe")
for numero, nombre in enumerate(("visto.example", "vt.example", "c2.example", "neutro.example")):
    texto = texto.replace(nombre, json.dumps(f"h{numero}{HOSTIL_H}")[1:-1] + ".example")
caso_hostil, filas_hostiles = json.loads(texto)
mh = mapa.construir(caso_hostil, filas_hostiles)
comprobar(mh)
assert [(n["tipo"], n["riesgo"]) for n in mh["nodos"]] == [(n["tipo"], n["riesgo"]) for n in m["nodos"]] and flechas(mh) == flechas(m)  # el mismo mapa, con otros nombres
assert all(len(n["etiqueta"]) < 40 and "…" in n["etiqueta"] for n in mh["nodos"] if "window.__xss" in n["completo"])  # recortadas...
assert any(n["tipo"] == "host" and n["completo"] == f"h0{HOSTIL_H}.example" for n in mh["nodos"]) and any(f"p0{HOSTIL_P}.exe" in n["completo"] for n in mh["nodos"])  # ...y el completo, entero
# Un informe con todo mal formado o con texto a propósito no tira el mapa (ni se queda sin él si hay algo que dibujar)
basura = informe([proceso("1", "cmd.exe", ID + "m.exe"), proceso("2", "m.exe", "INYECCIÓN: " + CON_ESPACIOS), proceso("3", CON_ESPACIOS, "INDICIO: " + HOSTIL_P),
                  proceso("4", HOSTIL_P, f"INYECCIÓN: hilo remoto en {CON_ESPACIOS} (pid 4) desde {HOSTIL_P} (pid 1), inicio 0x1"), proceso("5", "m.exe", "INYECCIÓN: hilo remoto en x (pid 5) desde "),
                  proceso("6", "m.exe", "INDICIO: abrió  (pid 6) con permiso"), proceso("", "", ""), proceso("7", "m.exe", '"'), proceso("8", "m.exe", f'"{CON_ESPACIOS}.exe" /x')],
                 [intento("DNS", HOSTIL_P, HOSTIL_H + " (A)"), intento("TCP", CON_ESPACIOS, "[2001:db8::1]:443 (x)"), intento("DNS", "x", "   "), intento("???", "pid 12", "1.2.3.4:5"),
                  intento("TCP", "pid 4", "5.6.7.8"), intento("UDP", "", ":"), intento("DNS", "pid 1", "Evil.COM. (A)")], hosts=["Evil.com", HOSTIL_H, "", "10.0.0.1"])
mb = mapa.construir(basura, indicadores(fila("evil.com", urlhaus="malware"), fila(HOSTIL_H), 5, None, "x", {"host": 3}, fila("10.0.0.1", motivo="es una IP privada o reservada: no sale del equipo")))
comprobar(mb, sin_cruces=False)
assert riesgos(mb)["evil.com"] == "malicioso" and nodo(mb, "evil.com")["detalle"] == "DNS · URLhaus"  # Evil.COM. y evil.com son el mismo host

# --- 5. Más nodos que el tope: los que más importan se dibujan y el resto va en un «y N más» con el riesgo del peor y las flechas de todos ---
raiz = proceso("1", "cmd.exe", ID + "m.exe")
muchos = [f"h{i:02}.example" for i in range(25)]
red = [intento("DNS", "m.exe", f"{host} (A)") for host in muchos]
filas = [fila(host, threatfox="malware") for host in muchos[:12]] + [fila_vt(muchos[12])] + [fila(host) for host in muchos[13:]]
mm = mapa.construir(informe([raiz], red), indicadores(*filas))
comprobar(mm)
hosts = [n for n in mm["nodos"] if n["tipo"] == "host"]
assert len(hosts) == mapa.TOPE_HOSTS + 1 and mm["recortado"] is True and mm["resumen"] == "1 proceso, 25 hosts, 13 maliciosos, 1 sospechoso", (len(hosts), mm["resumen"])
mas = nodo(mm, "y 13 más")
assert mas["riesgo"] == "sospechoso" and mas["completo"] == "y 13 hosts más" and sorted(n["etiqueta"] for n in hosts if n is not mas) == muchos[:12]  # el peor de los 13 que no caben
assert flechas(mm, "conecta").count(("a0", mas["id"], "conecta")) == 1 and [a["protocolos"] for a in mm["aristas"] if a["a"] == mas["id"]] == [["DNS"]]
assert mas["y"] == max(n["y"] for n in hosts)  # al final de la columna
# Si lo oculto es todo del mismo riesgo, el «y N más» lo lleva; y con uno solo oculto, lo dice en singular
mm = mapa.construir(informe([raiz], red[:13]), indicadores(*[fila(h, threatfox="malware") for h in muchos[:13]]))
comprobar(mm)
assert (nodo(mm, "y 1 más")["riesgo"], nodo(mm, "y 1 más")["completo"]) == ("malicioso", "y 1 host más")
# Procesos: los 12 primeros en orden de recorrido, y los demás se juntan aparte (con su riesgo, y las conexiones de los ocultos salen de él). Lo muy hondo tampoco se dibuja
hijos = [proceso(str(10 + i), "m.exe", f"c{i}.exe") for i in range(20)]
mp = mapa.construir(informe([raiz, *hijos], [intento("DNS", "c1.exe", "a.example (A)"), intento("TCP", "c19.exe", "203.0.113.5:80 (x)")]),
                    indicadores(fila("a.example"), fila("203.0.113.5", threatfox="malware")))
comprobar(mp)
assert [n["etiqueta"] for n in mp["nodos"] if n["tipo"] == "proceso"] == ["m.exe"] + [f"c{i}.exe" for i in range(11)] + ["y 9 más"] and mp["recortado"] is True
assert nodo(mp, "y 9 más")["riesgo"] == "malicioso" and (nodo(mp, "y 9 más")["id"], nodo(mp, "203.0.113.5")["id"], "conecta") in flechas(mp)
assert mp["resumen"] == "21 procesos, 2 hosts, 2 maliciosos", mp["resumen"]
cadena = [raiz] + [proceso(str(10 + i), "m.exe" if i == 0 else f"n{i - 1}.exe", f"n{i}.exe") for i in range(12)]
mc = mapa.construir(informe(cadena, [intento("DNS", "n11.exe", "a.example (A)")]), indicadores(fila("a.example", urlhaus="malware")))
comprobar(mc)
assert [n["x"] for n in mc["nodos"] if n["tipo"] == "proceso"] == [mapa.MARGEN + i * mapa.SANGRIA for i in range(9)] + [mapa.MARGEN]  # 9 niveles (del 0 al 8) y el «y N más» sin sangrar
assert nodo(mc, "y 4 más")["riesgo"] == "malicioso" and mc["recortado"] is True
# Los de fuera: seis a lo sumo
fuera = [proceso(str(100 + i), "m.exe", f"INYECCIÓN: hilo remoto en v{i}.exe (pid {100 + i}) desde m.exe (pid 1), inicio 0x1") for i in range(9)]
mf = mapa.construir(informe([raiz, *fuera], [intento("TCP", "v8.exe", "203.0.113.5:80 (x)")]), indicadores(fila("203.0.113.5", threatfox="malware")))
comprobar(mf)
assert len([n for n in mf["nodos"] if n["x"] == mapa.MARGEN + mapa.ANCHO_ARBOL + mapa.HUECO]) == mapa.TOPE_FUERA + 1 and nodo(mf, "y 3 más")["riesgo"] == "malicioso"
assert sorted(riesgos(mf)) == sorted(["m.exe", "203.0.113.5", "y 3 más", *[f"v{i}.exe" for i in range(6)]]) and flechas(mf, "inyecta").count(("a0", nodo(mf, "y 3 más")["id"], "inyecta")) == 1
assert (nodo(mf, "y 3 más")["id"], nodo(mf, "203.0.113.5")["id"], "conecta") in flechas(mf)  # la conexión de v8, que no cabe, sale del «y 3 más»

# --- 6. Las flechas raras: una inyección a otro proceso del árbol que no es un hijo suyo (un arco por la derecha), y de uno de fuera a otro de fuera ---
hermanos = informe([raiz, proceso("2", "m.exe", "b.exe"), proceso("3", "m.exe", "c.exe"),
                    proceso("3", "b.exe", "INYECCIÓN: hilo remoto en c.exe (pid 3) desde b.exe (pid 2), inicio 0x1")], [intento("DNS", "c.exe", "a.example (A)")])
mh = mapa.construir(hermanos, indicadores(fila("a.example")))
comprobar(mh)
arco = next(a for a in mh["aristas"] if a["tipo"] == "inyecta")
assert (arco["de"], arco["a"]) == ("a1", "a2") and len(arco["ruta"]) == 4 and arco["ruta"][0][0] == arco["ruta"][3][0] == mh["nodos"][0]["x"] + mh["nodos"][0]["ancho"]
assert arco["ruta"][1][0] > arco["ruta"][0][0] and arco["ruta"][1][0] == arco["ruta"][2][0]  # sale por la derecha y vuelve a entrar mirando a la izquierda
encadenado = informe([raiz, proceso("20", "m.exe", "INYECCIÓN: hilo remoto en x.exe (pid 20) desde m.exe (pid 1), inicio 0x1"),
                      proceso("21", "x.exe", "INYECCIÓN: hilo remoto en y.exe (pid 21) desde x.exe (pid 20), inicio 0x1")], [intento("TCP", "y.exe", "203.0.113.5:80 (x)")])
me = mapa.construir(encadenado, indicadores(fila("203.0.113.5", urlhaus="malware")))
comprobar(me)
assert sorted(flechas(me, "inyecta")) == [("a0", "f0", "inyecta"), ("f0", "f1", "inyecta")] and riesgos(me) == {"m.exe": "malicioso", "x.exe": "malicioso", "y.exe": "malicioso", "203.0.113.5": "malicioso"}
# Un proceso con el mismo nombre que otro: el padre es el último anterior con ese nombre, y un intento de red se atribuye al primero (el límite que dice el código)
dos = informe([raiz, proceso("2", "m.exe", "ping.exe 1"), proceso("3", "m.exe", "ping.exe 2"), proceso("4", "ping.exe", "ping.exe 3")], [intento("DNS", "PING.EXE", "a.example (A)")])
md = mapa.construir(dos, indicadores(fila("a.example")))
comprobar(md)
assert sorted(flechas(md, "lanza")) == [("a0", "a1", "lanza"), ("a0", "a2", "lanza"), ("a2", "a3", "lanza")] and flechas(md, "conecta") == [("a1", "h0", "conecta")]
# Los pid se reciclan: una inyección a un pid que fue de otro proceso del árbol es a uno de fuera
reciclado = informe([raiz, proceso("2", "m.exe", "b.exe"), proceso("2", "m.exe", "INYECCIÓN: hilo remoto en zzz.exe (pid 2) desde m.exe (pid 1), inicio 0x1")],
                    [intento("TCP", "zzz.exe", "203.0.113.5:80 (x)")])
assert flechas(mapa.construir(reciclado, indicadores(fila("203.0.113.5"))), "inyecta") == [("a0", "f0", "inyecta")]
# Un intento de red de quien no se conoce el ejecutable («pid 12») o de uno que no está en el informe: un proceso de fuera con ese nombre
sin_nombre = informe([raiz], [intento("TCP", "pid 12", "203.0.113.5:80 (x)"), intento("DNS", "desconocido.exe", "a.example (A)")])
ms = mapa.construir(sin_nombre, indicadores(fila("a.example"), fila("203.0.113.5")))
comprobar(ms)
assert sorted(n["etiqueta"] for n in ms["nodos"] if n["tipo"] == "proceso") == ["desconocido.exe", "m.exe", "pid 12"]
assert nodo(ms, "pid 12")["detalle"] == "pid 12" and nodo(ms, "desconocido.exe")["detalle"] == "pid ?"
assert mapa._enumerar([]) == "" and mapa._enumerar(["DNS"]) == "DNS" and mapa._enumerar(["DNS", "TCP"]) == "DNS y TCP" and mapa._enumerar(["DNS", "TCP", "UDP"]) == "DNS, TCP y UDP"
# Lo que vio FakeNet-NG (DNS y HTTP) también dibuja conexiones, aunque ETW no las tenga en «red»
con_fakenet = informe([raiz], [])
con_fakenet["fakenet"] = {"dns": [{"proceso": "m.exe", "dominio": "a.example", "tipo": "A"}],
                          "http": [{"proceso": "m.exe", "host": "203.0.113.5", "url": "http://203.0.113.5/x", "metodo": "GET"}]}
mf = mapa.construir(con_fakenet, indicadores(fila("a.example"), fila("203.0.113.5")))
comprobar(mf)
assert sorted((a["de"], a["a"], tuple(a["protocolos"])) for a in mf["aristas"] if a["tipo"] == "conecta") == [("a0", "h0", ("DNS",)), ("a0", "h1", ("HTTP",))]
con_fakenet["fakenet"]["http"] = [{"proceso": "m.exe", "host": 3}]  # con otra forma no se inventa la conexión
assert len([a for a in mapa.construir(con_fakenet, None)["aristas"] if "HTTP" in a["protocolos"]]) == 0

# --- 7. Sin nada que dibujar: None. Y los datos con otra forma no lanzan ---
assert mapa.construir(informe([raiz, proceso("2", "m.exe", "b.exe")]), None) is None  # un árbol sin conexiones ni inyecciones
assert mapa.construir(informe([raiz], hosts=["a.example"]), indicadores(fila("a.example"))) is None  # ni hosts sueltos, que ningún intento de la lista cuenta
assert mapa.construir(informe(), None) is None and mapa.construir({}, None) is None
for raro in (None, 5, "x", [], {"procesos": "x", "red": 5, "hosts_muestra": 7}, {"procesos": [None, 1, {"pid": 1}], "red": [None, {"protocolo": 1}, {"protocolo": "DNS", "proceso": "a", "servidor": 3}]}):
    assert mapa.construir(raro, None) is None, raro
for raro in (None, 5, "x", [], {"hosts": "x"}, {"hosts": [5, None, {"host": 3}, {"host": "c2.example", "en_linea": 7}]}):
    assert riesgos(mapa.construir(CASO, raro))["c2.example"] == "sin datos", raro  # sin indicadores legibles, todo sin datos
assert mapa.construir({"procesos": [proceso("1", "x", "INYECCIÓN: ")], "red": []}, None) is not None  # una inyección sola basta para que haya mapa, aunque no se entienda de quién

# --- 8. El reparto de los hosts que chocan ---
assert mapa._separar([0, 0, 0], 52) == [-52, 0, 52] and mapa._separar([0, 200], 52) == [0, 200] and mapa._separar([], 52) == []
assert [round(x, 2) for x in mapa._separar([100, 100, 110, 400], 52)] == [51.33, 103.33, 155.33, 400.0]  # tres que chocan se reparten alrededor de su media
semilla = 12345
for _ in range(50):  # el orden se guarda y la separación se cumple, con cualquier entrada
    ideales = []
    for _ in range(8):
        semilla = (semilla * 1103515245 + 12345) % 2 ** 31
        ideales.append(semilla % 300)
    posiciones = mapa._separar(ideales, 52)
    assert len(posiciones) == 8 and all(b - a >= 52 - 1e-9 for a, b in zip(posiciones, posiciones[1:]))
# Hosts a la misma altura: el más grave primero y, a igual riesgo, por nombre
tres = informe([raiz], [intento("DNS", "m.exe", f"{h} (A)") for h in ("b.example", "c.example", "a.example", "d.example")])
mt = mapa.construir(tres, indicadores(fila("b.example"), fila("c.example", urlhaus="malware"), fila("a.example"), fila_vt("d.example")))
comprobar(mt)
assert [n["etiqueta"] for n in sorted((n for n in mt["nodos"] if n["tipo"] == "host"), key=lambda n: n["y"])] == ["c.example", "d.example", "a.example", "b.example"]

# --- 9. Informes REALES de remany-datos (si están): la inyección y los intentos de red de argos-red-inyeccion.cmd ---
real = dinamico.CARPETA / "20261023-153614"
if real.exists() and dinamico.informe(real):
    informe_real = dinamico.informe(real)
    indicadores_reales = analisis.indicadores(informe_real["hosts_muestra"], sin_red=True)
    veredicto_real = decidir({"nombre": "argos-red-inyeccion.cmd"}, informe_real, indicadores_reales, "ok")
    mr = mapa.construir(informe_real, indicadores_reales, veredicto_real)
    comprobar(mr)
    assert veredicto_real["veredicto"] == "sospechoso" and mr["recortado"] is False and mr["resumen"] == "4 procesos, 2 hosts, 2 maliciosos, 1 sospechoso", mr["resumen"]
    # cmd.exe (la muestra) lanza ping (DNS a argos-prueba.example) y python.exe (TCP y UDP a 203.0.113.5), que lanza otro ping.exe y le inyecta
    assert riesgos(mr) == {"cmd.exe": "sospechoso", "ping": "sin datos", "python.exe": "malicioso", "ping.exe": "malicioso", "argos-prueba.example": "sin datos", "203.0.113.5": "sin datos"}
    assert flechas(mr) == [("a0", "a1", "lanza"), ("a0", "a2", "lanza"), ("a2", "a3", "lanza"), ("a1", "h0", "conecta"), ("a2", "h1", "conecta"), ("a2", "a3", "inyecta")]  # la inyección, la última
    assert [(n["etiqueta"], n["detalle"]) for n in mr["nodos"]] == [("cmd.exe", "pid 2416 · la muestra"), ("ping", "pid 3408"), ("python.exe", "pid 3900 · inyecta"),
                                                                    ("ping.exe", "pid 6272 · inyectado"), ("argos-prueba.example", "DNS"), ("203.0.113.5", "TCP y UDP")]
    assert [a["protocolos"] for a in mr["aristas"] if a["tipo"] == "conecta"] == [["DNS"], ["TCP", "UDP"]]
    # la inyección a un hijo suyo va sobre la flecha de lanza
    assert next(a for a in mr["aristas"] if a["tipo"] == "inyecta")["ruta"] == next(a for a in mr["aristas"] if (a["de"], a["a"], a["tipo"]) == ("a2", "a3", "lanza"))["ruta"]
real = dinamico.CARPETA / "20261021-193827"  # argos-prueba.cmd: escribe un fichero y una clave de registro; ni red ni inyección
if real.exists() and dinamico.informe(real):
    assert mapa.construir(dinamico.informe(real), analisis.indicadores(dinamico.informe(real)["hosts_muestra"], sin_red=True)) is None

# El ruido del montaje no es un host de la muestra (dinamico.ruido_del_montaje): ni el socket interno de curl (127.0.0.1), ni la IP de la VM a la que FakeNet-NG pone el DNS,
# ni la IP de sus respuestas falsas (192.0.2.123), ni la búsqueda inversa de la VM; sí lo que pidió de verdad, por ETW y por FakeNet-NG (el caso real del 2026-11-04)
ruidoso = informe([proceso("1", "0", "cmd.exe /K remany-red-prueba.cmd"), proceso("2", "cmd.exe", "nslookup remany-prueba.example"), proceso("3", "cmd.exe", "curl.exe -s ...")], [
    intento("TCP", "nslookup.exe", "192.168.249.123:53 (éxito)"), intento("DNS", "nslookup.exe", "123.249.168.192.in-addr.arpa (PTR) (sin registros en la caché)"),
    intento("TCP", "curl.exe", "127.0.0.1:64114"), intento("TCP", "curl.exe", "192.0.2.123:80 (éxito)"), intento("TCP", "curl.exe", "198.51.100.7:80 (éxito)"),
    intento("DNS", "curl.exe", "remany-prueba.example (A) (sin registros en la caché)")])
ruidoso["fakenet"] = {"dns": [{"proceso": "nslookup.exe", "dominio": "123.249.168.192.in-addr.arpa", "tipo": "PTR"}],
                      "http": [{"proceso": "curl.exe", "host": "remany-prueba.example", "metodo": "GET"}, {"proceso": "curl.exe", "host": "192.0.2.123", "metodo": "GET"}]}
m = mapa.construir(ruidoso, indicadores())
assert sorted(n["completo"] for n in m["nodos"] if n["tipo"] == "host") == ["198.51.100.7", "remany-prueba.example"], [n["completo"] for n in m["nodos"]]

print("OK")
