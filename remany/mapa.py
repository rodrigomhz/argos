"""El mapa de conexiones del análisis dinámico (hito 7): a la izquierda el árbol de procesos de la muestra, en medio los procesos de fuera en los que inyectó (o que abrió con
permiso para inyectar) y a la derecha los hosts que intentó contactar. Cada nodo lleva el color de su riesgo (malicioso, sospechoso, sin datos).

Este módulo solo LEE el informe de dinamico.informe() y los indicadores de analisis.indicadores(): no consulta ni ejecuta nada. Y todo lo que lee lo ha podido escribir la
muestra (nombres de procesos y de hosts): lo que dibuja va recortado, con el texto completo aparte. Devuelve un dict JSON con las cajas ya colocadas y el trazo de cada
flecha, de modo que la ventana solo dibuja y el trazo que se comprueba aquí es el que se ve.
"""
import math
import ntpath
import re

from remany import dinamico as modulo_dinamico  # con otro nombre: construir() tiene un parámetro «dinamico»
from remany import limpieza, listas, veredicto

INYECCION, INDICIO = limpieza.MARCAS_DE_INYECCION
RIESGOS = ("sin datos", "sospechoso", "malicioso")  # de menos a más
TOPE_ARBOL, TOPE_FUERA, TOPE_HOSTS = 12, 6, 12  # nodos que se dibujan por columna; los demás se juntan en un «y N más»
PROFUNDIDAD = 8  # niveles de sangrado del árbol que se dibujan; lo más hondo también cae en el «y N más»
# Medidas del dibujo, en unidades del SVG. El PASO deja 12 entre cajas y el HUECO es por donde se doblan las flechas. Las cajas del árbol acaban todas en el mismo borde derecho
# Tres líneas por caja (nombre, su papel y el detalle) y, arriba, una franja de CABECERA para el título de cada columna; ICONO es lo que ocupa el dibujo de la izquierda
ALTO, PASO, MARGEN, HUECO, CABECERA, ICONO = 56, 68, 12, 70, 22, 22
ANCHO_ARBOL, SANGRIA, ANCHO_FUERA, ANCHO_HOST = 250, 14, 200, 210
CODO, RADIO, ARCO = 6, 4, 24  # lo que se separa del borde de la caja el trazo vertical de «lanza», su esquina redondeada y cuánto se abomba un arco entre dos cajas de una columna
LETRA, LETRA_DETALLE = 7, 6  # ancho medio, en unidades, de un carácter de la etiqueta y del detalle: con él se calcula cuánto cabe en una caja


def _con_textos(valor, *campos):
    return isinstance(valor, dict) and all(isinstance(valor.get(campo), str) for campo in campos)


def _nombre(orden):
    """El ejecutable de una línea de órdenes: «"C:\\a b\\x.exe" -i» → x.exe; sin comillas, el de su primera palabra."""
    m = re.match(r'\s*(?:"([^"]*)"|(\S+))', orden)
    return ntpath.basename((m[1] or m[2] or "") if m else "")


def _clave(nombre):
    """Con lo que se reconoce un proceso por su nombre: sin mayúsculas ni «.exe» (ETW dice PING.EXE y la orden de Noriben, ping)."""
    nombre = nombre.lower()
    return nombre[:-4] if nombre.endswith(".exe") else nombre


def _normal(host):
    """El host en su forma normal (la que usa analisis.indicadores, y con la que se casan sus filas); tal cual si no es un indicador bien formado."""
    try:
        return listas.analizar(host)[2]
    except (ValueError, AttributeError):
        return host


def _peor(*riesgos):
    return max(riesgos, key=RIESGOS.index)


def _recortar(texto, tope):
    return veredicto._texto(texto, max(tope, 4))


def _inyeccion(p):
    """(nombre del proceso inyectado o None, pid de quien inyecta o None) de «INYECCIÓN: hilo remoto en D (pid N) desde O (pid M), inicio X». D y O los escribe la muestra: se parte
    por el pid que ya trae la entrada (el de D) y no con una expresión regular, que un nombre hecho a propósito podría atascar."""
    cuerpo = p["orden"][len(INYECCION):].rsplit(", inicio ", 1)[0]
    destino, marca, origen = cuerpo.removeprefix("hilo remoto en ").partition(f" (pid {p['pid']}) desde ")
    pid = origen.rpartition(" (pid ")[2].removesuffix(")")
    return (destino if marca else None), (pid if pid.isdecimal() else None)


def _indicio(p):
    """El nombre del proceso abierto de «INDICIO: abrió D (pid N) con permiso de…», o None si no se puede leer."""
    destino, marca, _ = p["orden"][len(INDICIO):].removeprefix("abrió ").partition(f" (pid {p['pid']}) con permiso")
    return destino if marca else None


# ponytail: el informe solo dice de cada proceso su nombre y, de quien lo creó, también solo el nombre (ni el pid del padre ni el de quien hizo un intento de red). Así que el padre es el
# último proceso anterior con ese nombre, y un intento de red se atribuye al primero que se llame así (mal si dos procesos comparten ejecutable). Mejorar: que dinamico.informe()
# lleve también el pid del padre y el de cada intento
class _Procesos:
    """Los procesos del informe. arbol: los que creó la muestra, en el orden de Noriben; fuera: los demás que salen en una inyección, un indicio o un intento de red.
    Cada uno es {"pid", "nombre", "completo", "padre"} (padre: posición en arbol, o None). Sus ids son «a0», «a1»... (árbol) y «f0», «f1»... (fuera).
    enlaces: {(de, a, tipo): protocolos} de las inyecciones («inyecta») y los indicios, y luego las conexiones («conecta»).
    """

    def __init__(self, procesos):
        self.arbol, self.fuera, self.enlaces = [], [], {}
        marcados = []
        for p in procesos:
            if p["orden"].startswith(limpieza.MARCAS_DE_INYECCION):
                marcados.append(p)
            else:
                padre = self._ultimo(self.arbol, None, p["padre"])
                self.arbol.append({"pid": p["pid"], "nombre": _nombre(p["orden"]) or "?", "completo": p["orden"], "padre": padre})
        for p in marcados:
            if p["orden"].startswith(INYECCION):
                tipo, (destino, pid_origen) = "inyecta", _inyeccion(p)
            else:
                tipo, destino, pid_origen = "indicio", _indicio(p), None
            de, a = self.id_de(pid_origen, p["padre"]), self.id_de(p["pid"], destino)
            if de != a:
                self.enlaces.setdefault((de, a, tipo), set())

    @staticmethod
    def _ultimo(lista, pid, nombre):
        """La posición del último de la lista con ese pid y ese nombre (None: da igual); None si no hay."""
        clave = None if nombre is None else _clave(nombre)
        return next((i for i in range(len(lista) - 1, -1, -1) if (pid is None or lista[i]["pid"] == pid) and (clave is None or _clave(lista[i]["nombre"]) == clave)), None)

    def buscar(self, pid, nombre):
        """El id del proceso con ese pid (None: solo se sabe el nombre) y ese nombre (None: solo se sabe el pid), o None si no está. Por pid vale el último (los pid se reciclan);
        por nombre, el primero."""
        for prefijo, lista in (("a", self.arbol), ("f", self.fuera)):
            if pid is None:
                clave = _clave(nombre)
                i = next((i for i, n in enumerate(lista) if _clave(n["nombre"]) == clave), None)
            else:
                i = self._ultimo(lista, pid, nombre)
            if i is not None:
                return f"{prefijo}{i}"
        return None

    def id_de(self, pid, nombre):
        """buscar(), y si no está lo añade a los de fuera."""
        id_ = self.buscar(pid, nombre)
        if id_ is None:
            nombre = nombre if nombre is not None else f"pid {pid}"
            self.fuera.append({"pid": pid or "?", "nombre": nombre, "completo": nombre, "padre": None})
            id_ = f"f{len(self.fuera) - 1}"
        return id_

    def de_red(self, proceso):
        """El id de quien hizo un intento de red: ETW pone «pid 123» si no supo el ejecutable; si no, es su nombre."""
        m = re.fullmatch(r"pid (\d+)", proceso)
        return self.id_de(m[1], None) if m else self.id_de(None, proceso)

    def proceso(self, id_):
        return (self.arbol if id_[0] == "a" else self.fuera)[int(id_[1:])]

    def recorrido(self):
        """[(posición en arbol, profundidad)] en orden de recorrido: cada proceso tras su padre y antes de su hermano siguiente."""
        hijos = {}
        for i, n in enumerate(self.arbol):
            hijos.setdefault(n["padre"], []).append(i)
        orden, pila = [], [(i, 0) for i in reversed(hijos.get(None, ()))]
        while pila:
            i, nivel = pila.pop()
            orden.append((i, nivel))
            pila.extend((j, nivel + 1) for j in reversed(hijos.get(i, ())))
        return orden


def _separar(ideales, paso):
    """Las posiciones más cercanas a `ideales` (mínimos cuadrados) que guardan el orden y distan al menos `paso`: los que chocan se reparten alrededor de su media."""
    bloques = []  # [suma, cuántos]: la suma de (ideal - i * paso) de los nodos del bloque; su media es dónde empieza
    for i, ideal in enumerate(ideales):
        bloques.append([ideal - i * paso, 1])
        while len(bloques) > 1 and bloques[-2][0] / bloques[-2][1] > bloques[-1][0] / bloques[-1][1]:
            suma, n = bloques.pop()
            bloques[-1][0] += suma
            bloques[-1][1] += n
    posiciones = []
    for suma, n in bloques:
        posiciones += [suma / n + (len(posiciones) + k) * paso for k in range(n)]
    return posiciones


def _der(caja):
    return [caja["x"] + caja["ancho"], caja["y"] + caja["alto"] // 2]


def _izq(caja):
    return [caja["x"], caja["y"] + caja["alto"] // 2]


# Los trazos son cadenas de curvas de Bézier cúbicas: [p0, c1, c2, p1, c3, c4, p2...]. Una recta es una cúbica con los controles en sus extremos
def _ruta_lanza(padre, hijo):
    """Del padre al hijo, como en un árbol de carpetas: baja por la izquierda del padre y entra por el lado izquierdo del hijo."""
    x, y0, y1 = padre["x"] + CODO, padre["y"] + padre["alto"], hijo["y"] + hijo["alto"] // 2
    return [[x, y0], [x, y0], [x, y1 - RADIO], [x, y1 - RADIO], [x, y1], [x, y1], [x + RADIO, y1], [x + RADIO, y1], [hijo["x"], y1], [hijo["x"], y1]]


def _ruta_arco(origen, destino):
    """Entre dos cajas que no son padre e hijo y no van de izquierda a derecha: un arco por la derecha, que entra en la caja de destino mirando a la izquierda."""
    (x0, y0), (x1, y1) = _der(origen), _der(destino)
    x = max(x0, x1) + ARCO
    return [[x0, y0], [x, y0], [x, y1], [x1, y1]]


def _ruta_cruzada(origen, destino):
    """De una columna a otra de su derecha: recta a la altura del origen hasta el hueco que precede al destino, y allí una S que baja o sube hasta él. Así, aunque haya una
    columna de por medio, la flecha no pasa por detrás de una caja que no esté a la altura del origen."""
    (x0, y0), (x1, y1) = _der(origen), _izq(destino)
    doblez = x1 - HUECO
    llano = [[x0, y0], [x0, y0], [doblez, y0]] if doblez > x0 else []
    return llano + [[doblez, y0], [doblez + HUECO // 2, y0], [doblez + HUECO // 2, y1], [x1, y1]]


def _enumerar(textos):
    """['DNS', 'TCP', 'UDP'] → «DNS, TCP y UDP»."""
    return textos[0] if len(textos) == 1 else ", ".join(textos[:-1]) + " y " + textos[-1] if textos else ""


# Carpetas desde las que un proceso hijo se ejecuta y que delatan que la muestra lo soltó ahí: el papel de la caja lo dice («ejecutado desde %Temp%»)
CARPETAS_SOLTADO = (("%temp%", "%Temp%"), ("\\temp\\", "%Temp%"), ("\\appdata\\local\\", "%LocalAppData%"), ("%localappdata%", "%LocalAppData%"),
                    ("\\appdata\\roaming\\", "%AppData%"), ("%appdata%", "%AppData%"), ("%programdata%", "%ProgramData%"), ("%allusersprofile%", "%ProgramData%"),
                    ("\\programdata\\", "%ProgramData%"), ("\\users\\public\\", "Public"), ("\\downloads\\", "Descargas"))


def _carpeta_soltado(completo):
    texto = str(completo or "").lower()
    return next((etiqueta for marca, etiqueta in CARPETAS_SOLTADO if marca in texto), None)


def construir(dinamico, indicadores, veredicto_fichero=None):
    """El mapa de conexiones de dinamico.informe() ({"procesos", "red", "hosts_muestra"}) con los indicadores de analisis.indicadores() (None: sin consultar), o None si no hay
    ni conexiones ni inyecciones ni indicios (no hay mapa que dibujar). veredicto_fichero: el de veredicto.decidir(); la muestra tiene como mínimo su nivel.

    {"nodos": [{"id", "tipo": "proceso" | "host", "etiqueta" (recortada), "completo", "detalle", "rol" (su papel, para leer el mapa sin leyenda: «Proceso principal: la muestra»,
                «Lanzado por X» o «Soltado en %Temp%», «Inyectado por la muestra», «Servidor contactado»), "principal": bool, "riesgo": "malicioso" | "sospechoso" | "sin datos",
                "x", "y", "ancho", "alto"}],
     "aristas": [{"de", "a", "tipo": "lanza" | "inyecta" | "indicio" | "conecta", "riesgo", "protocolos": [...], "ruta": [[x, y]...]}], "columnas": [{"x", "titulo"}], "ancho", "alto",
     "recortado": bool, "resumen": str}.

    Riesgo de un host: veredicto.riesgo_host, lo mismo que deciden las reglas RED-*. De un proceso: malicioso si inyectó o recibió una inyección o contactó un host malicioso;
    sospechoso si abrió o fue abierto con permiso para inyectar (INDICIO) o contactó uno sospechoso; si no, sin datos. Las flechas: lanza (padre a hijo), inyecta (malicioso),
    indicio (sospechoso) y conecta (del riesgo del host), de menos a más grave: la inyección a un hijo suyo va sobre la flecha de lanza. Cada columna lleva como mucho TOPE_* nodos (los de más riesgo;
    el árbol, en orden de recorrido): el resto, un «y N más» con el riesgo del peor y con las flechas de todos ellos. Determinista. No lanza por datos con otra forma.
    """
    if not isinstance(dinamico, dict):
        return None
    gente = _Procesos(p for p in veredicto._lista(dinamico.get("procesos")) if _con_textos(p, "pid", "padre", "orden"))
    enlaces, ids_host = gente.enlaces, {}  # ids_host: host (en su forma normal) → id, en el orden en que aparecen
    for intento in veredicto._lista(dinamico.get("red")):
        if _con_textos(intento, "protocolo", "proceso", "servidor") and (palabras := intento["servidor"].split()):
            host = _normal(palabras[0] if intento["protocolo"] == "DNS" else modulo_dinamico._ip(palabras[0]))
            if modulo_dinamico.ruido_del_montaje(host):  # el bucle local y la red falsa de la VM no son hosts que contactara la muestra
                continue
            id_host = ids_host.setdefault(host, f"h{len(ids_host)}")
            enlaces.setdefault((gente.de_red(intento["proceso"]), id_host, "conecta"), set()).add(intento["protocolo"])
    fakenet = dinamico.get("fakenet") if isinstance(dinamico.get("fakenet"), dict) else {}
    for consulta in veredicto._lista(fakenet.get("dns")):
        if _con_textos(consulta, "proceso", "dominio") and (de := gente.de_red(consulta["proceso"])):
            host = _normal(consulta["dominio"])
            if modulo_dinamico.ruido_del_montaje(host):
                continue
            id_host = ids_host.setdefault(host, f"h{len(ids_host)}")
            enlaces.setdefault((de, id_host, "conecta"), set()).add("DNS")
    for peticion in veredicto._lista(fakenet.get("http")):
        if _con_textos(peticion, "proceso", "host") and (de := gente.de_red(peticion["proceso"])):
            host = _normal(peticion["host"])
            if modulo_dinamico.ruido_del_montaje(host):
                continue
            id_host = ids_host.setdefault(host, f"h{len(ids_host)}")
            enlaces.setdefault((de, id_host, "conecta"), set()).add("HTTP")
    if not enlaces:
        return None
    for host in veredicto._lista(dinamico.get("hosts_muestra")):  # los que ningún intento de la lista cuenta (las listas se recortan por separado)
        if isinstance(host, str) and not modulo_dinamico.ruido_del_montaje(host):  # un informe de antes del filtro aún puede traerlo
            ids_host.setdefault(_normal(host), f"h{len(ids_host)}")
    nombre_host = {id_host: host for host, id_host in ids_host.items()}

    # --- Riesgo: el de cada host, y de ahí el de cada proceso ---
    # Las filas de cada host: la suya y las de sus URL. Una URL fichada pinta su host, igual que cuenta para RED-FICHADO (Vidar contactó con una URL de telegram.me que ThreatFox da
    # como su C2, 2026-11-11: sin esto el veredicto subía y el host salía gris)
    filas = {}
    for fila in veredicto._filas(veredicto._dict(indicadores)):
        filas.setdefault(_normal(fila.get("host")), []).append(fila)
    riesgo, servicios, protocolos = {}, {}, {}
    for host, id_host in ids_host.items():
        niveles = [(veredicto.riesgo_host(fila), veredicto.servicios_de_riesgo(fila)) for fila in filas.get(host, [])]
        riesgo[id_host] = _peor("sin datos", *(nivel for nivel, _ in niveles))
        servicios[id_host] = list(dict.fromkeys(s for nivel, dicen in niveles if nivel == riesgo[id_host] for s in dicen))
    ids = {"a": [f"a{i}" for i in range(len(gente.arbol))], "f": [f"f{j}" for j in range(len(gente.fuera))], "h": list(ids_host.values())}
    riesgo.update(dict.fromkeys(ids["a"] + ids["f"], "sin datos"))
    funcion = {id_: [] for id_ in ids["a"] + ids["f"]}  # lo que hizo cada proceso, para su detalle
    for (de, a, tipo), protos in enlaces.items():
        if tipo == "conecta":
            riesgo[de] = _peor(riesgo[de], riesgo[a])
            protocolos.setdefault(a, set()).update(protos)
        else:
            nivel, quien, que = ("malicioso", "inyecta", "inyectado") if tipo == "inyecta" else ("sospechoso", "abrió con permiso", "abierto")
            riesgo[de], riesgo[a] = _peor(riesgo[de], nivel), _peor(riesgo[a], nivel)
            funcion[de].append(quien)
            funcion[a].append(que)
    del_fichero = {"malicioso": "malicioso", "sospechoso": "sospechoso"}.get(veredicto._dict(veredicto_fichero).get("veredicto"), "sin datos")
    for i, n in enumerate(gente.arbol):
        if n["padre"] is None:  # la muestra
            riesgo[f"a{i}"] = _peor(riesgo[f"a{i}"], del_fichero)
            funcion[f"a{i}"].insert(0, "la muestra")

    # --- Qué se dibuja: los TOPE_* nodos que más importan de cada columna, y los demás juntos en un «y N más» que hereda sus flechas ---
    recorrido = [(i, nivel) for i, nivel in gente.recorrido() if nivel <= PROFUNDIDAD]
    primero_el_grave = lambda lista: sorted(lista, key=lambda id_: -RIESGOS.index(riesgo[id_]))  # estable: a igual riesgo, el orden de aparición
    importancia = {"a": [f"a{i}" for i, _ in recorrido], "f": primero_el_grave(ids["f"]), "h": primero_el_grave(ids["h"])}
    visibles, mas, juntos = {}, {}, {}  # mas: id oculto → id del «y N más» de su columna; juntos: id del «y N más» → (cuántos, riesgo del peor)
    for prefijo, tope in (("a", TOPE_ARBOL), ("f", TOPE_FUERA), ("h", TOPE_HOSTS)):
        visibles[prefijo] = importancia[prefijo][:tope]
        if ocultos := [id_ for id_ in ids[prefijo] if id_ not in visibles[prefijo]]:
            mas.update(dict.fromkeys(ocultos, prefijo + "m"))
            juntos[prefijo + "m"] = (len(ocultos), _peor(*(riesgo[id_] for id_ in ocultos)))
    riesgo.update({id_: nivel for id_, (_, nivel) in juntos.items()})
    unidas = {}  # (de, a, tipo) → protocolos, con las flechas de los ocultos puestas en su «y N más»
    for (de, a, tipo), protos in enlaces.items():
        clave = (mas.get(de, de), mas.get(a, a), tipo)
        if clave[0] != clave[1]:
            unidas.setdefault(clave, set()).update(protos)
    lanzas = [(f"a{gente.arbol[i]['padre']}", f"a{i}", "lanza") for i, _ in recorrido if f"a{i}" in visibles["a"] and gente.arbol[i]["padre"] is not None]

    # --- Colocación: tres columnas, sin la de en medio si no hay procesos de fuera ---
    x_fuera = MARGEN + ANCHO_ARBOL + HUECO
    x_host = (x_fuera + ANCHO_FUERA if visibles["f"] else MARGEN + ANCHO_ARBOL) + HUECO
    caja, columna = {}, {}
    arbol = visibles["a"] + (["am"] if "am" in juntos else [])
    nivel_de = {f"a{i}": nivel for i, nivel in recorrido}
    for fila, id_ in enumerate(arbol):  # una fila por proceso, en orden de recorrido y sangrado por profundidad
        nivel = nivel_de.get(id_, 0)
        caja[id_], columna[id_] = {"x": MARGEN + nivel * SANGRIA, "y": MARGEN + fila * PASO, "ancho": ANCHO_ARBOL - nivel * SANGRIA, "alto": ALTO}, 0
    # Los de fuera y los hosts van por el baricentro de quien los toca, para que las flechas no se crucen; en un empate, el más grave primero, el «y N más» el último y por nombre
    def ordenar(ids_, baricentro):
        nombre = lambda id_: "" if id_ in juntos else (nombre_host[id_] if id_[0] == "h" else gente.proceso(id_)["nombre"]).lower()
        return sorted(ids_, key=lambda id_: (baricentro[id_], -RIESGOS.index(riesgo[id_]), id_ in juntos, nombre(id_), id_))

    # Los de fuera, por las filas del árbol de quien los tocó (los que nadie toca, al final), cada uno en el hueco entre dos filas: las flechas rectas de los procesos del árbol a
    # los hosts van por las filas, así que ninguna pasa por detrás de una de estas cajas
    filas_arbol = {id_: fila for fila, id_ in enumerate(arbol)}
    fuera, baricentro = visibles["f"] + (["fm"] if "fm" in juntos else []), {}
    for id_ in fuera:
        filas_de = [filas_arbol[de] for (de, a, tipo) in unidas if a == id_ and tipo != "conecta" and de in filas_arbol]
        baricentro[id_] = sum(filas_de) / len(filas_de) if filas_de else len(arbol)
    hueco = -1
    for id_ in ordenar(fuera, baricentro):
        hueco = max(int(baricentro[id_]), hueco + 1)
        caja[id_], columna[id_] = {"x": x_fuera, "y": MARGEN + (hueco + 0.5) * PASO, "ancho": ANCHO_FUERA, "alto": ALTO}, 1
    # Los hosts, por la altura de quien los contactó; los que chocan se reparten alrededor de su media
    centro = lambda id_: caja[id_]["y"] + ALTO / 2
    fondo = max(centro(id_) for id_ in caja)
    hosts, baricentro = visibles["h"] + (["hm"] if "hm" in juntos else []), {}
    for id_ in hosts:
        alturas = [centro(de) for (de, a, tipo) in unidas if a == id_ and tipo == "conecta"]
        baricentro[id_] = sum(alturas) / len(alturas) if alturas else fondo + PASO  # sin quien lo contacte (la lista de intentos se recortó), al final
    hosts = ordenar(hosts, baricentro)
    for id_, centro_y in zip(hosts, _separar([baricentro[id_] for id_ in hosts], PASO)):
        caja[id_], columna[id_] = {"x": x_host, "y": centro_y - ALTO / 2, "ancho": ANCHO_HOST, "alto": ALTO}, 2
    bajar = max(0, math.ceil(MARGEN + CABECERA - min(c["y"] for c in caja.values())))  # y arriba, la franja de los títulos de columna  # si los hosts se reparten por encima del árbol, todo baja (un número entero de unidades) para que quepan
    for c in caja.values():
        c["y"] = round(c["y"] + bajar)

    # --- Los nodos y las flechas ---
    nodos = []
    cabe = lambda c, letra: (c["ancho"] - 16 - ICONO) // letra  # lo que cabe al lado del icono

    def papel(id_):
        if id_ in juntos:
            return ""
        if id_[0] == "h":
            return "Servidor contactado"
        if id_[0] == "f":
            return "Inyectado por la muestra" if "inyectado" in funcion[id_] else "Abierto para inyectar" if "abierto" in funcion[id_] else "Tocado por la muestra"
        padre = gente.arbol[int(id_[1:])]["padre"]
        if padre is None:
            return "Proceso principal: la muestra"
        # Quién lo lanzó ya lo dice la línea del árbol: si se ejecutó desde donde el malware suelta lo suyo, eso explica más (y cabe en la caja)
        desde = _carpeta_soltado(gente.proceso(id_)["completo"])
        return f"Soltado en {desde}" if desde else f"Lanzado por {gente.proceso(f'a{padre}')['nombre']}"

    for id_, c in caja.items():
        if id_ in juntos:
            cuantos, nivel = juntos[id_]
            tipo, cosa = ("host", "host" if cuantos == 1 else "hosts") if id_[0] == "h" else ("proceso", "proceso" if cuantos == 1 else "procesos")
            etiqueta, completo, detalle = f"y {cuantos} más", f"y {cuantos} {cosa} más", "ver el informe completo"
        elif id_[0] == "h":
            tipo, nivel, completo = "host", riesgo[id_], nombre_host[id_]
            etiqueta, detalle = _recortar(completo, cabe(c, LETRA)), " · ".join(filter(None, (_enumerar(sorted(protocolos.get(id_, ()))), ", ".join(servicios[id_]))))
        else:
            n = gente.proceso(id_)
            tipo, nivel, completo = "proceso", riesgo[id_], n["completo"]
            etiqueta, detalle = _recortar(n["nombre"], cabe(c, LETRA)), " · ".join(filter(None, (f"pid {n['pid']}", ", ".join(dict.fromkeys(funcion[id_])))))
        principal = id_[0] == "a" and id_ not in juntos and gente.arbol[int(id_[1:])]["padre"] is None
        nodos.append({"id": id_, "tipo": tipo, "etiqueta": etiqueta, "completo": completo, "detalle": _recortar(detalle, cabe(c, LETRA_DETALLE)),
                      "rol": _recortar(papel(id_), cabe(c, LETRA_DETALLE)), "principal": principal, "riesgo": nivel, "x": c["x"], "y": c["y"], "ancho": c["ancho"], "alto": c["alto"]})
    riesgo_de = {n["id"]: n["riesgo"] for n in nodos}
    hijos = {(de, a) for de, a, _ in lanzas}
    aristas = []
    for de, a, tipo in lanzas + list(unidas):
        if columna[de] < columna[a]:
            ruta = _ruta_cruzada(caja[de], caja[a])
        else:
            ruta = (_ruta_lanza if (de, a) in hijos else _ruta_arco)(caja[de], caja[a])
        aristas.append({"de": de, "a": a, "tipo": tipo, "riesgo": {"lanza": "sin datos", "inyecta": "malicioso", "indicio": "sospechoso"}.get(tipo) or riesgo_de[a],
                        "protocolos": sorted(unidas.get((de, a, tipo), ())), "ruta": ruta})
    aristas.sort(key=lambda a: RIESGOS.index(a["riesgo"]))  # de menos a más grave, que es el orden en que se dibujan: la peor queda encima donde varias comparten tramo (las de un mismo proceso)
    cuenta = lambda n, uno, varios: f"{n} {uno if n == 1 else varios}"
    resumen = [cuenta(len(ids["a"]) + len(ids["f"]), "proceso", "procesos"), cuenta(len(ids["h"]), "host", "hosts")]
    for nivel, uno, varios in (("malicioso", "malicioso", "maliciosos"), ("sospechoso", "sospechoso", "sospechosos")):
        if n := sum(riesgo[id_] == nivel for id_ in ids["a"] + ids["f"] + ids["h"]):
            resumen.append(cuenta(n, uno, varios))
    columnas = [{"x": MARGEN, "titulo": "Procesos de la muestra"}] + ([{"x": x_fuera, "titulo": "Procesos de Windows tocados"}] if fuera else []) + (
        [{"x": x_host, "titulo": "Servidores contactados"}] if hosts else [])
    return {"nodos": nodos, "aristas": aristas, "columnas": columnas, "ancho": x_host + ANCHO_HOST + MARGEN, "alto": max(n["y"] + n["alto"] for n in nodos) + MARGEN,
            "recortado": bool(juntos), "resumen": ", ".join(resumen)}
