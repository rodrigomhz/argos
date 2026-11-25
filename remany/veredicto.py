"""El veredicto de remAny (hito 7): reglas EXPLÍCITAS que combinan lo que dicen todas las capas. Nunca una IA.

Decisión de Calvo (septiembre): todas las capas se ejecutan siempre; el veredicto lo dan reglas explícitas; cada conclusión se puede seguir hasta la prueba que la produjo
(cada regla disparada lleva el dato concreto) y «sin indicios» nunca es «seguro» (siempre va con la lista de lo que no se pudo comprobar).

Este módulo solo LEE el informe: no consulta ni ejecuta nada. Y todo lo que lee viene de fuentes no fiables (el nombre de un fichero, la descripción de una regla de YARA,
lo que contesta un servicio en línea, lo que escribió la muestra en el Espacio aislado): lo que cita va recortado, y la terminal lo escapa con visible() al imprimirlo.
"""
import ipaddress
import math
import re

from remany import estatico, limpieza, listas

# enlinea._virustotal da «N de M motores lo detectan»: los que dicen malware y los que llegaron a analizar
MOTORES = re.compile(r"(\d{1,6}) de (\d{1,6}) motores lo detectan")
# Medidos el 04-11-2026 con las 261 muestras de la evaluación 7.3 (evaluacion/calibrar_vt.py; los números, en evaluacion/calibracion-vt.json): el malware da de
# 17 a 71 motores (mediana 52) y los benignos 0 (los 100 de System32) o como mucho 1 (2 de los 61 programas de otros editores; antes, rockyou.txt también dio 1).
# Cualquier umbral de 2 a 17 los separa: se quedan 2 y 5, bajos para no perder malware reciente, que aún tiene pocas detecciones.
# Para hosts (RED-VT-ALTO) medido el 2026-11-23 (evaluacion/calibrar_vt_red.py): 100 servidores de malware de abuse.ch y 100 hosts legítimos, también los que usa el
# malware para esconderse. Con 5, 72 de 100 y ningún legítimo; con 4, 82 y ninguno, pero el legítimo más alto (dl.dropboxusercontent.com) ya tiene 3: se queda 5
# ponytail: los de ficheros, medidos con familias conocidas (sus detecciones ya son altas)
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


# Defender pone el tipo delante del nombre de lo que detecta (Tipo:Plataforma/Familia: «HackTool:Win32/Keygen», «Trojan:Win32/Lumma»). Estos tipos son herramientas o
# programas no deseados, no malware por sí mismos: el crack o el keygen de un juego, un minero, un programa con publicidad (2026-11-26, Calvo: que remAny sirva para
# juegos de fuentes no oficiales). Salen «sospechoso» (DEFENDER-HERRAMIENTA); el resto (troyanos, stealers, puertas traseras, ransomware, gusanos, exploits, y un
# nombre que no se sabe), «malicioso» como siempre
TIPOS_DEFENDER_HERRAMIENTA = {"hacktool", "pua", "puadlmanager", "puabundler", "puaminer", "puamisc", "program", "softwarebundler", "adware", "browsermodifier",
                              "monitoringtool", "remoteaccess", "tool", "settingsmodifier", "joke", "misleading"}


def _detectado_por_defender(informe):
    """(nombre de lo detectado, si es una herramienta o un programa no deseado) si Defender lo detecta; None si no."""
    r = _dict(_parte(informe, "defender"))
    if r.get("estado") != "DETECTADO":
        return None
    nombre = str(r.get("detalle") or "DETECTADO")
    tipo = nombre.split(":", 1)[0].strip().lower() if ":" in nombre else ""
    return nombre, tipo in TIPOS_DEFENDER_HERRAMIENTA


def _defender(informe, dinamico, indicadores):
    detectado = _detectado_por_defender(informe)
    return "Defender: " + _texto(detectado[0]) if detectado and not detectado[1] else None


def _defender_herramienta(informe, dinamico, indicadores):
    detectado = _detectado_por_defender(informe)
    return "Defender: " + _texto(detectado[0]) if detectado and detectado[1] else None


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


def _certificado_malware(informe, dinamico, indicadores):
    firma = _dict(_parte(informe, "firma"))
    if not isinstance(firma.get("serie"), str) or not firma["serie"]:
        return None
    hallado = listas.en_cscb(firma["serie"], firma.get("emisor") if isinstance(firma.get("emisor"), str) else "")
    if not hallado or not hallado[0]:
        return None
    firmante = estatico.nombre_firmante({"firmante": firma.get("firmante") if isinstance(firma.get("firmante"), str) else ""})
    return f"el certificado que lo firma («{firmante}», serie {firma['serie']}) está en la lista de MalwareBazaar de certificados que firman malware ({hallado[0]}; lista del {hallado[1]})"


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


# Qué dicen de un host de la muestra los servicios en línea: (servicios, estado con el que lo dicen). Malicioso: URLhaus o ThreatFox lo dan como malware (RED_MALA, regla RED-MALWARE).
# Sospechoso: VirusTotal con VT_MALICIOSO motores o más (RED-VT-ALTO, _vt_alto). Eso mismo decide riesgo_host() (el color del host en el mapa de conexiones): así el mapa y el
# veredicto no pueden darse distintos. Son notas y no pintan: «visto antes» en URLhaus (RED_VISTA, regla RED-VISTA; Calvo, 2026-11-10: example.com salía por un honeypot),
# VirusTotal con menos motores (RED-VT) y las listas locales (RED-LISTAS)
RED_MALA = (("URLhaus", "ThreatFox"), "malware")
RED_VISTA = (("URLhaus",), "visto antes")


def _dicen(fila, servicios, estado):
    """[(servicio, respuesta)] de los servicios en línea de esa fila de analisis.indicadores que dan ese estado."""
    return [(servicio, r) for servicio in servicios if (r := _dict(_dict(fila.get("en_linea")).get(servicio))).get("estado") == estado]


def _c2_local(fila):
    """Las coincidencias de esa fila en las listas LOCALES de URLhaus y ThreatFox que señalan a un servidor de la muestra (regla RED-FICHADO): el indicador exacto (un dominio, una
    URL o un ip:puerto fichados) o, si el host es una IP, una entrada ip:puerto o URL de esa misma IP. Un dominio que solo coincide como host (otra URL del mismo sitio,
    p. ej. un servicio compartido) no cuenta: se queda en la nota RED-LISTAS. Medido el 2026-11-11: dos RedLine contactaron con 146.19.49.35, que ThreatFox tiene como
    botnet_cc de RedLine, y el veredicto salía «sin indicios»."""
    local = fila.get("listas")
    coincidencias = local[0] if isinstance(local, list) and local and isinstance(local[0], list) else []
    es_ip = _es_ip(fila.get("host"))
    return [c for c in coincidencias if isinstance(c, dict) and (c.get("coincide") == "exacta" or (es_ip and c.get("tipo") in ("ip:puerto", "url")))]


def _es_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _red_c2(informe, dinamico, indicadores):
    fichados = [f"{_texto(fila.get('host'), 80)} ({_texto(c.get('lista'), 20)}: {_texto(c.get('tipo'), 20)}, {_texto(c.get('amenaza'), 40)}"
                + (f", {_texto(c.get('familia'), 60)}" if c.get("familia") else "") + ")"
                for fila in _filas(indicadores) for c in _c2_local(fila)[:1]]
    return "Contactó con " + _nombrar(fichados, 2, 200, "; ") if fichados else None


# Ejecutables y scripts que una muestra suelta donde no hace falta permiso de administrador: lo que hacen los RAT y los stealers para quedarse o lanzar su siguiente fase
# (medido el 2026-11-11: QuasarRAT soltó %AppData%\SubDir\holyaura.exe y AsyncRAT, %LocalAppData%\YuDunPCManager\YuDun.exe). Noriben escribe las carpetas como %AppData%; CAPEsolo, con
# la ruta entera. ponytail: un instalador legítimo también suelta ejecutables ahí; por eso es «sospechoso» y no «malicioso», y hay que medirlo con legítimos.
# C:\Windows\Temp no cuenta (2026-11-12): ahí dejan su motor los instaladores elevados (Python y VC++, firmados, salían «sospechoso» con CAPEsolo), y con
# Noriben, que la escribe %WinDir%\Temp, nunca contó. Medido con 5 legítimos en la VM y los dos motores: 0 falsas alarmas de 10; malware: 9 de 20, igual que antes
CARPETAS_USUARIO = re.compile(r"^(%(AppData|LocalAppData|AllUsersProfile|ProgramData|Temp|UserProfile)%|[a-z]:\\users\\[^\\]+\\appdata|[a-z]:\\programdata)\\", re.I)
EXTENSIONES_EJECUTABLES = (".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".msi")
# Tampoco cuentan las carpetas donde se desempaquetan PyInstaller (Temp\_MEI1234\) y NSIS (Temp\nsiCBB6.tmp\) al arrancar (2026-11-12): eran 3 de las falsas alarmas
# con 15 legítimos sin firma difíciles y ninguna de las 20 muestras de malware soltaba ahí. ponytail: un malware empaquetado así también saca ahí sus piezas, pero lo
# que suelte después en otra carpeta sigue contando
EXTRACCION_EMPAQUETADOR = re.compile(r"(\\|%)temp%?\\(_mei\d+|ns[a-z][0-9a-f]+\.tmp)\\", re.I)


# Firmas de CAPEsolo que cuentan (2026-11-12, decididas por Calvo). Con las 20 muestras de malware: las de familia (CAPE reconoce la familia con sus reglas y saca
# su configuración) en 4 de 19 y en ningún legítimo; Unpacker en 16 de 19, en 0 de 5 legítimos sencillos y en 2 de 15 legítimos sin firma de los difíciles (los
# que el estático ya marcaba). Por eso Unpacker es «sospechoso» y no «malicioso»: con ella, CAPEsolo solo con el dinámico pasa de 8 a 16 de 20 («mejóralo»)
FIRMAS_CAPE_FAMILIA = ("cape_detected_threat", "cape_extracted_config")
FIRMAS_CAPE_DESEMPAQUETA = ("Unpacker",)


def _firmas_cape(dinamico, nombres):
    dichas = [f for f in _lista(dinamico.get("firmas_capesolo")) if isinstance(f, dict) and f.get("nombre") in nombres]
    return "CAPEsolo: " + _nombrar([_texto(f"{f['nombre']} ({f.get('descripcion')})", 160) for f in dichas], 3, 300, "; ") if dichas else None


# Servicios gratuitos de túnel y de DNS dinámico: dan un nombre fijo a un PC casero sin abrir puertos, y por eso los usan los troyanos de control remoto para su
# servidor (2026-11-12: las QuasarRAT de la evaluación llamaban a *.portmap.host; una lo intentó 26 veces y ninguna regla lo veía). Se compara el final del nombre.
# ponytail: lista fija de los más conocidos, no completa; un legítimo que los use (un servidor casero de juegos, por ejemplo) saldría sospechoso
TUNELES = ("portmap.host", "portmap.io", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "serveo.net", "playit.gg", "duckdns.org", "ddns.net",
           "no-ip.org", "hopto.org", "zapto.org", "sytes.net",
           # Dynu (2026-11-15: una QuasarRAT de la evaluación llamaba a un nombre de theworkpc.com)
           "theworkpc.com", "freeddns.org", "mywire.org", "ddnsfree.com")


def _red_tunel(informe, dinamico, indicadores):
    hosts = [h for h in _lista(dinamico.get("hosts_muestra")) if isinstance(h, str)]
    dichos = [h for h in hosts if any(h.lower().rstrip(".") == t or h.lower().rstrip(".").endswith("." + t) for t in TUNELES)]
    return "Contactó con " + _nombrar([_texto(h, 120) for h in dichos], 3, 120) if dichos else None


def _suelta_ejecutable(informe, dinamico, indicadores):
    soltados = []
    for evento in _lista(dinamico.get("ficheros")):
        if not isinstance(evento, dict) or evento.get("operacion") not in ("CreateFile", "RenameFile") or not isinstance(evento.get("ruta"), str):
            continue
        ruta = evento["ruta"].rsplit(" => ", 1)[-1]  # en RenameFile, a donde lo movió
        if CARPETAS_USUARIO.match(ruta) and ruta.lower().endswith(EXTENSIONES_EJECUTABLES) and not EXTRACCION_EMPAQUETADOR.search(ruta) and ruta not in soltados:
            soltados.append(ruta)
    return "Escribió " + _nombrar([_texto(r, 120) for r in soltados], 3, 200, "; ") if soltados else None


def _vt_alto(fila):
    """La respuesta de VirusTotal de esa fila si VT_MALICIOSO motores o más marcan el host; None si no.
    Hace al host sospechoso y no malicioso: los umbrales de VirusTotal se midieron para ficheros, no para hosts, así que malicioso solo lo dicen URLhaus y ThreatFox
    (Calvo, 2026-10-31)."""
    r = _dict(_dict(fila.get("en_linea")).get("VirusTotal"))
    cuenta = _cuenta(r)
    return r if cuenta and cuenta[0] >= VT_MALICIOSO else None


def riesgo_host(fila):
    """«malicioso», «sospechoso» o «sin datos» para una fila de analisis.indicadores: lo que deciden para ese host las reglas RED-MALWARE, RED-VT-ALTO y RED-FICHADO («visto antes» es una nota: no pinta)."""
    if _dicen(fila, *RED_MALA):
        return "malicioso"
    return "sospechoso" if _vt_alto(fila) or _c2_local(fila) else "sin datos"


def servicios_de_riesgo(fila):
    """Los servicios en línea que ponen a ese host en su nivel (['URLhaus', 'ThreatFox'] o uno de los dos si es malicioso; ['VirusTotal'] si es sospechoso); [] si ninguno."""
    nivel = riesgo_host(fila)
    if nivel == "malicioso":
        return [servicio for servicio, _ in _dicen(fila, *RED_MALA)]
    if nivel != "sospechoso":
        return []
    return (["VirusTotal"] if _vt_alto(fila) else []) + sorted({c["lista"] for c in _c2_local(fila) if isinstance(c.get("lista"), str)})


def _hosts_que_dicen(indicadores, servicios, estado):
    """['host (URLhaus: detalle)', ...] de los hosts de la muestra que alguno de esos servicios en línea da con ese estado."""
    return [f"{_texto(fila.get('host'), 80)} ({servicio}: {_texto(r.get('detalle'), 120)})" for fila in _filas(indicadores) for servicio, r in _dicen(fila, servicios, estado)]


def _red_malware(informe, dinamico, indicadores):
    dicen = _hosts_que_dicen(indicadores, *RED_MALA)
    return "Intentó contactar con " + _nombrar(dicen, 2, 200, "; ") if dicen else None


def _red_vista(informe, dinamico, indicadores):
    dicen = _hosts_que_dicen(indicadores, *RED_VISTA)
    return "Intentó contactar con " + _nombrar(dicen, 2, 200, "; ") if dicen else None


def _red_intentos(informe, dinamico, indicadores):
    """Los intentos de red de la muestra, cuando ningún host sale como malo en URLhaus ni ThreatFox (si no, ya lo dice RED-MALWARE). «visto antes» no es malo: sale además su nota."""
    hosts = [h for h in _lista(dinamico.get("hosts_muestra")) if isinstance(h, str)]
    malo = _hosts_que_dicen(indicadores, *RED_MALA)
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
    ("CERTIFICADO-MALWARE", "malicioso", "Lo firma un certificado que MalwareBazaar tiene fichado por firmar malware (CSCB)", _certificado_malware),
    ("VT-MALICIOSO", "malicioso", f"VirusTotal: {VT_MALICIOSO} o más motores lo detectan", lambda i, d, ind: _virustotal(i, VT_MALICIOSO)),
    ("RED-MALWARE", "malicioso", "La muestra intentó contactar con un host que URLhaus o ThreatFox dan como malware", _red_malware),
    ("CAPE-FAMILIA", "malicioso", "CAPEsolo reconoce la familia de malware y saca su configuración", lambda i, d, ind: _firmas_cape(d, FIRMAS_CAPE_FAMILIA)),
    ("DEFENDER-HERRAMIENTA", "sospechoso", "Microsoft Defender lo detecta como herramienta o programa no deseado (un crack, un keygen, un minero...): no es un troyano por "
     "sí mismo, pero eso no quiere decir que no lleve nada más", _defender_herramienta),
    ("YARA", "sospechoso", "Coincide alguna regla de YARA", _yara),
    ("SUPLANTACION", "sospechoso", "Indicios de suplantación", _suplantacion),
    ("EXTENSION", "sospechoso", "La extensión no corresponde al contenido", _extension),
    ("FIRMA", "sospechoso", "Lleva firma, pero no es válida", _firma),
    ("VT-SOSPECHOSO", "sospechoso", f"VirusTotal: de {VT_SOSPECHOSO} a {VT_MALICIOSO - 1} motores lo detectan", lambda i, d, ind: _virustotal(i, VT_SOSPECHOSO, VT_MALICIOSO - 1)),
    ("CIRCL-MALWARE", "sospechoso", "CIRCL lo tiene marcado como malicioso", _circl_malware),
    ("EMBER-ALTO", "sospechoso", "EMBER2024 puntúa por encima del umbral", _ember_alto),
    ("INYECCION", "sospechoso", "La muestra inyectó código en otro proceso (hilo remoto)", _inyeccion),
    ("PERSISTENCIA", "sospechoso", "La muestra dejó una persistencia (ver la guía de limpieza)", _persistencia),
    ("SUELTA-EJECUTABLE", "sospechoso", "La muestra escribió un ejecutable o un script en una carpeta del usuario (AppData, Temp o ProgramData)", _suelta_ejecutable),
    ("RED-FICHADO", "sospechoso", "La muestra intentó contactar con un servidor que las listas locales de ThreatFox o URLhaus tienen fichado (el indicador exacto o su IP)", _red_c2),
    ("RED-VT-ALTO", "sospechoso", f"La muestra intentó contactar con un host que {VT_MALICIOSO} o más motores de VirusTotal marcan", _red_vt_alto),
    ("RED-TUNEL", "sospechoso", "La muestra intentó contactar con un servicio gratuito de túnel o de DNS dinámico (portmap, ngrok, DuckDNS, No-IP…), de los que usan los troyanos de control remoto",
     _red_tunel),
    ("CAPE-DESEMPAQUETA", "sospechoso", "CAPEsolo vio a la muestra desempaquetar código en memoria (también lo hacen algunos programas legítimos empaquetados)",
     lambda i, d, ind: _firmas_cape(d, FIRMAS_CAPE_DESEMPAQUETA)),
    ("VT-UNO", "nota", "VirusTotal: un solo motor lo detecta (medido: rockyou.txt dio 1, un falso positivo)", lambda i, d, ind: _virustotal(i, 1, VT_SOSPECHOSO - 1)),
    ("CIRCL-CONOCIDO", "nota", "CIRCL lo conoce como software publicado (no es lo mismo que legítimo)", _circl_conocido),
    ("INDICIO", "nota", "La muestra abrió otro proceso con permiso para inyectar, sin llegar a crearle un hilo", _indicio_de_inyeccion),
    ("RED-INTENTOS", "nota", "La muestra intentó contactar con hosts; en lo consultado, ninguno sale como malo en URLhaus ni ThreatFox", _red_intentos),
    ("RED-VISTA", "nota", "La muestra intentó contactar con un host que URLhaus tuvo («visto antes», sin ninguna URL activa)", _red_vista),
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
        if ident.get("sin_abrir"):  # un repack (identificacion.sin_abrir): lo de dentro no se ha mirado
            falta.append("lo de dentro: " + _texto(ident["sin_abrir"], 200))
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
    # Medido el 2026-11-13 con las 20 muestras en la VM y Noriben: a una Vidar Windows le contestó «Access is denied» y no arrancó, y 4 (3 AsyncRAT y una QuasarRAT) se
    # cerraron solas con un fallo; acababan «ok» y el veredicto era un «sin indicios» que no lo decía
    if _dict(dinamico.get("de_la_muestra")).get("procesos") == 0:
        falta.append("análisis dinámico: no se vio ningún proceso de la muestra (no llegó a arrancar, o no se la pudo seguir); el informe no dice qué hace")
    if dinamico.get("fallos"):
        falta.append("análisis dinámico: un proceso de la muestra se cerró con un fallo (Windows lanzó su informe de errores, WerFault); puede que no llegara a hacer "
                     "todo lo que hace en un equipo real")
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


def combinar(*veredictos):
    """Un veredicto de varios de decidir() sobre el MISMO fichero (el dinámico con Noriben y con CAPEsolo: el motor «ambos»). Una regla cuenta si salta en cualquiera
    (sin repetir la misma con la misma prueba), el veredicto es el del nivel más alto y «no comprobado» queda solo lo que no comprobó ninguno."""
    reglas = list({(r["id"], r["prueba"]): r for v in veredictos for r in v["reglas"]}.values())
    orden = {regla[0]: i for i, regla in enumerate(REGLAS)}
    reglas.sort(key=lambda r: orden.get(r["id"], len(REGLAS)))  # en el orden de REGLAS, como las da decidir()
    mas_alto = max((r["nivel"] for r in reglas), key=NIVELES.index, default="nota")
    falta = [x for x in veredictos[0]["no_comprobado"] if all(x in v["no_comprobado"] for v in veredictos[1:])]
    # Cómo le fue a cada ejecución («análisis dinámico: …») lo dice cada motor con sus palabras: si a ninguno le fue bien, se quedan todas. Medido el 2026-11-13: la Vidar
    # que no arranca daba «no se vio ningún proceso» con Noriben y «sin informe legible» con CAPEsolo, y juntos, un «sin indicios» sin ninguna de las dos
    ejecuciones = [[x for x in v["no_comprobado"] if x.startswith("análisis dinámico")] for v in veredictos]
    if all(ejecuciones):
        falta += [x for lineas in ejecuciones for x in lineas if x not in falta]
    return {"veredicto": "sin indicios" if mas_alto == "nota" else mas_alto, "reglas": reglas, "no_comprobado": falta}

