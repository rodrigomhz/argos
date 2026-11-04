"""El veredicto de remAny (hito 7): reglas EXPLÍCITAS que combinan lo que dicen todas las capas. Nunca una IA.

Decisión de Calvo (septiembre): todas las capas se ejecutan siempre; el veredicto lo dan reglas explícitas; cada conclusión se puede seguir hasta la prueba que la produjo
(cada regla disparada lleva el dato concreto) y «sin indicios» nunca es «seguro» (siempre va con la lista de lo que no se pudo comprobar).

Este módulo solo LEE el informe: no consulta ni ejecuta nada. Y todo lo que lee viene de fuentes no fiables (el nombre de un fichero, la descripción de una regla de YARA,
lo que contesta un servicio en línea, lo que escribió la muestra en el Espacio aislado): lo que cita va recortado, y la terminal lo escapa con visible() al imprimirlo.
"""
import math
import re

from remany import estatico, limpieza, listas

# enlinea._virustotal da «N de M motores lo detectan»: los que dicen malware y los que llegaron a analizar
MOTORES = re.compile(r"(\d{1,6}) de (\d{1,6}) motores lo detectan")
# Medidos el 04-11-2026 con las 261 muestras de la evaluación 7.3 (evaluacion/calibrar_vt.py; los números, en evaluacion/calibracion-vt.json): el malware da de
# 17 a 71 motores (mediana 52) y los benignos 0 (los 100 de System32) o como mucho 1 (2 de los 61 programas de otros editores; antes, rockyou.txt también dio 1).
# Cualquier umbral de 2 a 17 los separa: se quedan 2 y 5, bajos para no perder malware reciente, que aún tiene pocas detecciones.
# ponytail: medido con familias conocidas (sus detecciones ya son altas) y solo para ficheros; para hosts (RED-VT-ALTO) siguen sin medir
VT_MALICIOSO = 5
VT_SOSPECHOSO = 2
# Medido con el test de EMBER2024 (PE: Win32, Win64 y .NET; 539.940 muestras sin duplicados), puntuado con el mismo modelo y camino que remany/ember.py
# (evaluacion/calibrar_ember.py; los números, en evaluacion/calibracion.json). Con 0,63 el FPR es 1,02 %, el TPR 96,8 % y el AUC 0,998; con 0,96, el FPR baja a 0,09 % y el TPR a 88 %.
# Es UN solo umbral, como el modelo: con él el FPR real de .NET es 2,5 % (el de Win32, 0,7 %). La deriva en el test es leve y casi toda en Win32.
# EMBER-ALTO es solo «sospechoso» y nunca «malicioso» por sí sola: los benignos de EMBER no son un Windows limpio. Y por debajo del umbral no dice nada, tampoco «limpio»:
# con el malware evasivo de EMBER2024 (su challenge) 0,63 solo detecta el 58 % (el 23 % en las semanas del periodo de test), así que el 42 % pasa por debajo
# ponytail: un umbral para los tres tipos de PE. Mejorar: uno por tipo (.NET alcanzaría el 1 % de FPR en 0,86, con un TPR del 94 %) o recalibrarlo con un Windows limpio
EMBER_UMBRAL = 0.63
EMBER_FPR = 1.02  # % de los benignos del test de EMBER2024 que puntúan por encima de EMBER_UMBRAL: va en la prueba de EMBER-ALTO
TOPE_PRUEBA = 300  # caracteres de la prueba de cada regla
TOPE_NOMBRES = 3  # cuántos nombres (hosts, reglas de YARA...) cita una prueba; el resto solo se cuenta
INYECCION, INDICIO = limpieza.MARCAS_DE_INYECCION  # con lo que dinamico.informe() empieza la orden de los procesos que añade con ETW
# Las técnicas de ATT&CK de las persistencias de la guía de limpieza (sus tablas de registro y de ficheros): un paso con otra técnica (T1055, la inyección) o sin ella no es una persistencia
TECNICAS_PERSISTENCIA = frozenset(regla[1] for regla in (*limpieza.PERSISTENCIAS_REGISTRO, *limpieza.PERSISTENCIAS_FICHEROS))
FIRMAS_NO_VALIDAS = (estatico.ESTADOS_FIRMA["HashMismatch"], estatico.ESTADOS_FIRMA["NotTrusted"])  # firma presente, pero Windows no la da por buena
ETW_GRABADO = "grabado en todo el sistema"  # con lo que empieza dinamico._leer_etw cuando ETW grabó; si no, lo que dice es por qué no
SIN_RESPUESTA = ("sin clave", "límite", "error")  # estados de un servicio en línea que no contestó
# Por cada parte del estático que se mira como herramienta: su nombre y los estados con los que sí se comprobó (el resto es un límite: «no disponible», «error», «omitido»...)
HERRAMIENTAS = {
    "defender": ("Microsoft Defender", ("sin amenazas", "DETECTADO")),
    "ember": ("EMBER2024", ("ok", "no aplica")),
    "die": ("Detect It Easy", ("ok", "no aplica")),
    "capa": ("capa", ("ok", "no aplica")),
}
NIVELES = ("nota", "sospechoso", "malicioso")  # de menos a más


def _texto(valor, tope=TOPE_PRUEBA):
    """El valor como texto, recortado a `tope` caracteres: lo que llega de fuera no puede inflar el veredicto."""
    texto = valor if isinstance(valor, str) else str(valor)
    return texto if len(texto) <= tope else texto[:tope - 1] + "…"


def _nombrar(valores, tope=TOPE_NOMBRES, largo=80, separador=", "):
    """«a, b, c y 2 más»: los primeros `tope` valores (cada uno recortado a `largo`) y cuántos quedan."""
    valores = [_texto(valor, largo) for valor in valores]
    return separador.join(valores[:tope]) + (f" y {len(valores) - tope} más" if len(valores) > tope else "")


def _dict(valor):
    return valor if isinstance(valor, dict) else {}


def _lista(valor):
    return valor if isinstance(valor, list) else []


def _parte(informe, nombre):
    """Una parte del estático (el dict de Defender, la lista de YARA...), o None si falta."""
    return _dict(informe.get("estatico")).get(nombre)


def _servicio(informe, nombre):
    """{"estado", "detalle"} de un servicio en línea de la huella, o {} si no se consultó."""
    return _dict(_dict(informe.get("en_linea")).get(nombre))


def _cuenta(r):
    """(los que lo detectan, los que lo analizaron) de una respuesta de VirusTotal ({"estado", "detalle"}, de un fichero o de un host); None si no dice «malware» o no se puede leer."""
    cuadra = MOTORES.match(r["detalle"]) if r.get("estado") == "malware" and isinstance(r.get("detalle"), str) else None
    return (int(cuadra[1]), int(cuadra[2])) if cuadra else None


def _motores(informe):
    """(los que lo detectan, los que lo analizaron) según VirusTotal; None si no dice «malware» o no se puede leer."""
    return _cuenta(_servicio(informe, "VirusTotal"))


def _virustotal(informe, minimo, maximo=math.inf):
    motores = _motores(informe)
    return f"VirusTotal: {motores[0]} de {motores[1]} motores" if motores and minimo <= motores[0] <= maximo else None


def _malwarebazaar(informe, dinamico, indicadores):
    local = _dict(informe.get("identificacion")).get("malwarebazaar")  # (está, fecha de la lista) o None; una lista tras pasar por JSON
    donde = []
    if isinstance(local, (list, tuple)) and len(local) == 2 and local[0] is True:
        donde.append(f"lista local del {_texto(local[1], 40)}")
    if (linea := _servicio(informe, "MalwareBazaar")).get("estado") == "malware":
        donde.append("consulta en línea: " + _texto(linea.get("detalle")))
    return "MalwareBazaar: " + "; ".join(donde) if donde else None


def _defender(informe, dinamico, indicadores):
    r = _dict(_parte(informe, "defender"))
    return "Defender: " + _texto(r.get("detalle") or "DETECTADO") if r.get("estado") == "DETECTADO" else None


def _yara(informe, dinamico, indicadores):
    nombres = [c[0] for c in _lista(_parte(informe, "yara")) if isinstance(c, (list, tuple)) and c and isinstance(c[0], str)]
    return f"YARA: {len(nombres)} {'regla' if len(nombres) == 1 else 'reglas'}: {_nombrar(nombres)}" if nombres else None


def _suplantacion(informe, dinamico, indicadores):
    avisos = [a for a in _lista(_parte(informe, "suplantacion")) if isinstance(a, str)]
    return "Suplantación: " + _nombrar(avisos, 2, 150, "; ") if avisos else None


def _extension(informe, dinamico, indicadores):
    ident = _dict(informe.get("identificacion"))
    if ident.get("extension_engana") is not True:
        return None
    esperadas = ", ".join("." + _texto(e, 10) for e in _lista(ident.get("extensiones_esperadas")))
    return f"«{_texto(informe.get('nombre', '?'), 80)}» es {_texto(ident.get('tipo', '?'), 80)}; se esperaba {esperadas or '?'}"


def _firma(informe, dinamico, indicadores):
    firma = _dict(_parte(informe, "firma"))
    if firma.get("estado") not in FIRMAS_NO_VALIDAS:
        return None
    firmante = estatico.nombre_firmante(firma) if isinstance(firma.get("firmante"), str) else ""
    return f"Firma: {firma['estado']}" + (f" (firmante: {_texto(firmante, 80)})" if firmante else "")


def _circl_malware(informe, dinamico, indicadores):
    r = _servicio(informe, "CIRCL")
    return "CIRCL: " + _texto(r.get("detalle")) if r.get("estado") == "malware" else None


def _puntuacion_ember(informe):
    r = _dict(_parte(informe, "ember"))
    p = r.get("puntuacion") if r.get("estado") == "ok" else None
    return p if isinstance(p, (int, float)) and not isinstance(p, bool) else None


def _coma(numero):
    return f"{numero:.2f}".replace(".", ",")  # como la terminal y la ventana


def _ember_alto(informe, dinamico, indicadores):
    p = _puntuacion_ember(informe)
    return f"EMBER2024: {_coma(p)} (umbral {_coma(EMBER_UMBRAL)}; falsos positivos medidos con él: {_coma(EMBER_FPR)} %)" if p is not None and p >= EMBER_UMBRAL else None


def _circl_conocido(informe, dinamico, indicadores):
    local = _dict(informe.get("identificacion")).get("circl")  # (está, fecha de la descarga) o None
    donde = []
    if isinstance(local, (list, tuple)) and len(local) == 2 and local[0] is True:
        donde.append(f"lista local del {_texto(local[1], 40)}")
    if _servicio(informe, "CIRCL").get("estado") == "conocido":
        donde.append("consulta en línea")
    return "CIRCL: figura como software conocido (" + ", ".join(donde) + "); conocido no es lo mismo que legítimo" if donde else None


def _procesos_marcados(dinamico, marca):
    return [p["orden"] for p in _lista(dinamico.get("procesos")) if isinstance(p, dict) and isinstance(p.get("orden"), str) and p["orden"].startswith(marca)]


def _inyeccion(informe, dinamico, indicadores):
    marcados = _procesos_marcados(dinamico, INYECCION)
    return _nombrar(marcados, 1, 220) + (f" ({len(marcados)} inyecciones)" if len(marcados) > 1 else "") if marcados else None


def _indicio_de_inyeccion(informe, dinamico, indicadores):
    marcados = _procesos_marcados(dinamico, INDICIO)
    return _nombrar(marcados, 1, 220) + (f" ({len(marcados)} aperturas)" if len(marcados) > 1 else "") if marcados else None


def _persistencia(informe, dinamico, indicadores):
    pasos = [f"{p['tecnica'].split()[0]}: {p['que']}" for p in limpieza.guia(dinamico) if p["tecnica"] in TECNICAS_PERSISTENCIA]  # «T1547.001: Arranque automático: el valor…»
    return _nombrar(pasos, 2, 160, "; ") if pasos else None


def _filas(indicadores):
    """Las filas de analisis.indicadores: un dict por host de la muestra."""
    return [fila for fila in _lista(indicadores.get("hosts")) if isinstance(fila, dict)]


# Qué hace a un host de la muestra malicioso o sospechoso: (nivel, servicios en línea, estado con el que lo dicen). Lo comparten las reglas RED-MALWARE y RED-VISTA y riesgo_host()
# (el color del host en el mapa de conexiones): así el mapa y el veredicto no pueden darse distintos. Además, VirusTotal con VT_MALICIOSO motores o más hace a un host sospechoso
# (RED-VT-ALTO, _vt_alto); con menos es una nota (RED-VT), y las listas locales también (RED-LISTAS): no pintan
RED_MALA = ("malicioso", ("URLhaus", "ThreatFox"), "malware")
RED_VISTA = ("sospechoso", ("URLhaus",), "visto antes")


def _dicen(fila, servicios, estado):
    """[(servicio, respuesta)] de los servicios en línea de esa fila de analisis.indicadores que dan ese estado."""
    return [(servicio, r) for servicio in servicios if (r := _dict(_dict(fila.get("en_linea")).get(servicio))).get("estado") == estado]


def _vt_alto(fila):
    """La respuesta de VirusTotal de esa fila si VT_MALICIOSO motores o más marcan el host; None si no.
    Hace al host sospechoso y no malicioso: los umbrales de VirusTotal se midieron para ficheros, no para hosts, así que malicioso solo lo dicen URLhaus y ThreatFox
    (Calvo, 2026-10-31)."""
    r = _dict(_dict(fila.get("en_linea")).get("VirusTotal"))
    cuenta = _cuenta(r)
    return r if cuenta and cuenta[0] >= VT_MALICIOSO else None


def riesgo_host(fila):
    """«malicioso», «sospechoso» o «sin datos» para una fila de analisis.indicadores: lo que deciden para ese host las reglas RED-MALWARE, RED-VISTA y RED-VT-ALTO."""
    nivel = next((nivel for nivel, servicios, estado in (RED_MALA, RED_VISTA) if _dicen(fila, servicios, estado)), "sin datos")
    return "sospechoso" if nivel == "sin datos" and _vt_alto(fila) else nivel


def servicios_de_riesgo(fila):
    """Los servicios en línea que ponen a ese host en su nivel (['URLhaus', 'ThreatFox'] si es malicioso; ['URLhaus', 'VirusTotal'] o uno de los dos si es sospechoso); [] si ninguno."""
    nivel = riesgo_host(fila)
    if nivel == "malicioso":
        return [servicio for servicio, _ in _dicen(fila, *RED_MALA[1:])]
    if nivel == "sospechoso":
        return [servicio for servicio, _ in _dicen(fila, *RED_VISTA[1:])] + (["VirusTotal"] if _vt_alto(fila) else [])
    return []


def _hosts_que_dicen(indicadores, servicios, estado):
    """['host (URLhaus: detalle)', ...] de los hosts de la muestra que alguno de esos servicios en línea da con ese estado."""
    return [f"{_texto(fila.get('host'), 80)} ({servicio}: {_texto(r.get('detalle'), 120)})" for fila in _filas(indicadores) for servicio, r in _dicen(fila, servicios, estado)]


def _red_malware(informe, dinamico, indicadores):
    dicen = _hosts_que_dicen(indicadores, *RED_MALA[1:])
    return "Intentó contactar con " + _nombrar(dicen, 2, 200, "; ") if dicen else None


def _red_vista(informe, dinamico, indicadores):
    dicen = _hosts_que_dicen(indicadores, *RED_VISTA[1:])
    return "Intentó contactar con " + _nombrar(dicen, 2, 200, "; ") if dicen else None


def _red_intentos(informe, dinamico, indicadores):
    """Los intentos de red de la muestra, cuando ningún host sale como malo en URLhaus ni ThreatFox (si no, ya lo dice RED-MALWARE o RED-VISTO)."""
    hosts = [h for h in _lista(dinamico.get("hosts_muestra")) if isinstance(h, str)]
    malo = _hosts_que_dicen(indicadores, *RED_MALA[1:]) or _hosts_que_dicen(indicadores, *RED_VISTA[1:])
    return f"La muestra intentó contactar con {len(hosts)} {'host' if len(hosts) == 1 else 'hosts'}: {_nombrar(hosts)}" if hosts and not malo else None


def _red_vt_alto(informe, dinamico, indicadores):
    dicen = [f"{_texto(fila.get('host'), 80)} (VirusTotal: {_texto(r.get('detalle'), 120)})" for fila in _filas(indicadores) if (r := _vt_alto(fila))]
    return "Intentó contactar con " + _nombrar(dicen, 2, 200, "; ") if dicen else None


def _red_virustotal(informe, dinamico, indicadores):
    """Los hosts que VirusTotal marca con menos de VT_MALICIOSO motores (o sin decir cuántos): con más, ya lo dice RED-VT-ALTO."""
    dicen = [f"{_texto(fila.get('host'), 80)} (VirusTotal: {_texto(r.get('detalle'), 120)})"
             for fila in _filas(indicadores) if not _vt_alto(fila) for _, r in _dicen(fila, ("VirusTotal",), "malware")]
    return "VirusTotal marca " + _nombrar(dicen, 2, 200, "; ") if dicen else None


def _red_listas(informe, dinamico, indicadores):
    """Los hosts de la muestra que figuran en las listas locales de URLhaus o ThreatFox (que no dicen si la URL sigue activa)."""
    figuran = []
    for fila in _filas(indicadores):
        local = fila.get("listas")  # [coincidencias, {lista: fecha}] o None
        coincidencias = local[0] if isinstance(local, list) and local and isinstance(local[0], list) else []
        nombres = sorted({c["lista"] for c in coincidencias if isinstance(c, dict) and isinstance(c.get("lista"), str)})
        if nombres:
            figuran.append(f"{_texto(fila.get('host'), 80)} ({', '.join(_texto(n, 20) for n in nombres)})")
    return "Figuran en las listas locales: " + _nombrar(figuran, 3, 120) if figuran else None


# Cada regla: (id corto y estable, nivel, qué dice, comprobar(informe, dinamico, indicadores) → la prueba, un texto con el dato concreto, o None si no se dispara).
# informe es el de analisis.informes(); dinamico, el de dinamico.informe(); indicadores, el de analisis.indicadores() ({} si no hay). El veredicto es el nivel más alto de las
# reglas disparadas; las notas no lo cambian. Van ordenadas de más a menos grave, y así salen. Para cambiar una regla o un umbral basta tocar esta tabla y las constantes de arriba
REGLAS = (
    ("MB", "malicioso", "MalwareBazaar lo tiene como malware", _malwarebazaar),
    ("DEFENDER", "malicioso", "Microsoft Defender lo detecta", _defender),
    ("VT-MALICIOSO", "malicioso", f"VirusTotal: {VT_MALICIOSO} o más motores lo detectan", lambda i, d, ind: _virustotal(i, VT_MALICIOSO)),
    ("RED-MALWARE", "malicioso", "La muestra intentó contactar con un host que URLhaus o ThreatFox dan como malware", _red_malware),
    ("YARA", "sospechoso", "Coincide alguna regla de YARA", _yara),
    ("SUPLANTACION", "sospechoso", "Indicios de suplantación", _suplantacion),
    ("EXTENSION", "sospechoso", "La extensión no corresponde al contenido", _extension),
    ("FIRMA", "sospechoso", "Lleva firma, pero no es válida", _firma),
    ("VT-SOSPECHOSO", "sospechoso", f"VirusTotal: de {VT_SOSPECHOSO} a {VT_MALICIOSO - 1} motores lo detectan", lambda i, d, ind: _virustotal(i, VT_SOSPECHOSO, VT_MALICIOSO - 1)),
    ("CIRCL-MALWARE", "sospechoso", "CIRCL lo tiene marcado como malicioso", _circl_malware),
    ("EMBER-ALTO", "sospechoso", "EMBER2024 puntúa por encima del umbral", _ember_alto),
    ("INYECCION", "sospechoso", "La muestra inyectó código en otro proceso (hilo remoto)", _inyeccion),
    ("PERSISTENCIA", "sospechoso", "La muestra dejó una persistencia (ver la guía de limpieza)", _persistencia),
    ("RED-VISTA", "sospechoso", "La muestra intentó contactar con un host que URLhaus tuvo («visto antes»)", _red_vista),
    ("RED-VT-ALTO", "sospechoso", f"La muestra intentó contactar con un host que {VT_MALICIOSO} o más motores de VirusTotal marcan", _red_vt_alto),
    ("VT-UNO", "nota", "VirusTotal: un solo motor lo detecta (medido: rockyou.txt dio 1, un falso positivo)", lambda i, d, ind: _virustotal(i, 1, VT_SOSPECHOSO - 1)),
    ("CIRCL-CONOCIDO", "nota", "CIRCL lo conoce como software publicado (no es lo mismo que legítimo)", _circl_conocido),
    ("INDICIO", "nota", "La muestra abrió otro proceso con permiso para inyectar, sin llegar a crearle un hilo", _indicio_de_inyeccion),
    ("RED-INTENTOS", "nota", "La muestra intentó contactar con hosts; en lo consultado, ninguno sale como malo en URLhaus ni ThreatFox", _red_intentos),
    ("RED-VT", "nota", f"VirusTotal marca algún host que contactó la muestra, con menos de {VT_MALICIOSO} motores", _red_virustotal),
    ("RED-LISTAS", "nota", "Algún host de la muestra figura en las listas locales de URLhaus o ThreatFox", _red_listas),
)


def _sin_respuesta(servicios, etiqueta=""):
    """['MalwareBazaar: sin clave', ...] de los servicios en línea ({nombre: {"estado", "detalle"}}) que no contestaron."""
    return [f"{etiqueta}{_texto(nombre, 40)}: {r['estado']}" + (f" ({_texto(r.get('detalle'), 120)})" if r["estado"] == "error" else "")
            for nombre, r in _dict(servicios).items() if isinstance(r, dict) and r.get("estado") in SIN_RESPUESTA]


def _no_comprobado(informe, dinamico, indicadores, estado, maquina=None, red_falsa=None):
    """Lo que no se pudo comprobar, tomado de los estados de cada parte: «sin indicios» siempre va con esta lista."""
    falta = []
    ident = informe.get("identificacion")
    if not isinstance(ident, dict):
        falta.append("identificación (huellas, tipo, listas locales) y consulta en línea de la huella: no se ejecutaron")
    else:
        if ident.get("malwarebazaar") is None:
            falta.append("lista local de MalwareBazaar: no disponible (ejecuta «remany actualiza»)")
        if informe.get("en_linea") is None:
            falta.append("consulta en línea de la huella: omitida (sin red)")
        falta += _sin_respuesta(informe.get("en_linea"))
    est = informe.get("estatico")
    if not isinstance(est, dict):
        falta.append("análisis estático (firma, Defender, YARA, EMBER2024...): no se ejecutó")
    else:
        for parte, (nombre, comprobados) in HERRAMIENTAS.items():
            r = est.get(parte)
            if not isinstance(r, dict):
                falta.append(f"{nombre}: sin resultado")
            elif r.get("estado") not in comprobados:
                falta.append(f"{nombre}: {_texto(r.get('estado'), 60)}" + (f" ({_texto(r.get('detalle'), 160)})" if r.get("detalle") else ""))
        if est.get("yara") is None:
            falta.append("YARA: reglas no disponibles (ejecuta «remany actualiza»)")
        if est.get("pe") is not None:
            firma = est.get("firma")
            if firma is None:
                falta.append("firma y suplantación: sin verificar (el fichero está en memoria)")
            elif isinstance(firma, dict) and firma.get("estado") not in estatico.ESTADOS_FIRMA.values():
                falta.append(f"firma: estado «{_texto(firma.get('estado'), 60)}» que remAny no interpreta")
    if dinamico is None:
        falta.append("análisis dinámico (Espacio aislado): no se ejecutó" if estado is None else f"análisis dinámico: sin informe legible (estado: {_texto(estado, 60)})")
        return falta
    if estado not in (None, "ok"):
        falta.append(f"análisis dinámico: terminó con «{_texto(estado, 60)}»; puede faltar lo que hizo la muestra")
    etw = dinamico.get("etw")
    if not (isinstance(etw, str) and etw.startswith(ETW_GRABADO)):
        falta.append("ETW (intentos de red e inyecciones): " + _texto(etw if isinstance(etw, str) else "sin dato", 160))
    if red_falsa is False:
        falta.append("peticiones HTTP/DNS de la muestra: sin red falsa (FakeNet-NG), no se ven")
    if dinamico.get("recortado") is True:
        falta.append("informe dinámico recortado: lo que falta está en el informe completo de Noriben")
    if [h for h in _lista(dinamico.get("hosts_muestra")) if isinstance(h, str)]:
        if not isinstance(indicadores, dict):
            falta.append("hosts de la muestra: no se pudieron contrastar")
        else:
            filas = [f for f in _filas(indicadores) if not f.get("motivo")]  # con motivo (una IP privada...) no se consulta en ningún sitio
            if indicadores.get("recortado") is True:
                falta.append("hosts de la muestra: solo se contrastaron los primeros")
            if any(f.get("en_linea") is None for f in filas):
                falta.append("hosts de la muestra: sin consulta en línea (sin red)")
            for fila in filas:
                falta += _sin_respuesta(fila.get("en_linea"), "hosts de la muestra, ")
            faltan = {nombre for nombre, _ in listas.LISTAS_INDICADORES for f in filas
                      if not (isinstance(f.get("listas"), list) and len(f["listas"]) == 2 and nombre in _dict(f["listas"][1]))}
            if faltan:
                falta.append(f"hosts de la muestra: listas locales de {', '.join(sorted(faltan))} no disponibles (ejecuta «remany actualiza»)")
    return list(dict.fromkeys(falta))


def decidir(informe, dinamico=None, indicadores=None, estado_dinamico=None, maquina=None, red_falsa=None):
    """El veredicto: {"veredicto": "malicioso" | "sospechoso" | "sin indicios", "reglas": [{"id", "nivel", "que", "prueba"}], "no_comprobado": [str]}. Todo es JSON.

    informe: el de analisis.informes() (puede traer solo algunas secciones, o ninguna: lo que falta sale en no_comprobado). dinamico: el de dinamico.informe() y
    indicadores el de analisis.indicadores(), si se hizo el análisis dinámico (None: no se hizo). estado_dinamico: cómo acabó (dinamico.analizar()["estado"]); con él y
    sin dinamico, el análisis se intentó pero no dejó informe legible. «sin indicios» no es «seguro»: solo dice que las reglas no encontraron nada en lo que se pudo comprobar.
    No lanza por datos con una forma que no espera: la regla afectada sale en no_comprobado.
    """
    informe = informe if isinstance(informe, dict) else {}
    falta = _no_comprobado(informe, dinamico if isinstance(dinamico, dict) else None, indicadores, estado_dinamico, maquina, red_falsa)
    reglas = []
    for id_, nivel, que, comprobar in REGLAS:
        try:
            prueba = comprobar(informe, _dict(dinamico), _dict(indicadores))
        except Exception as error:  # los datos son de fuera: una forma rara no tumba el veredicto, pero tampoco se calla
            falta.append(f"regla {id_}: no se pudo evaluar ({type(error).__name__})")
            continue
        if prueba:
            reglas.append({"id": id_, "nivel": nivel, "que": que, "prueba": _texto(prueba)})
    mas_alto = max((r["nivel"] for r in reglas), key=NIVELES.index, default="nota")
    return {"veredicto": "sin indicios" if mas_alto == "nota" else mas_alto, "reglas": reglas, "no_comprobado": falta}

