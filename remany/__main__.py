import argparse
import subprocess
import sys
from http.client import HTTPException
from pathlib import Path

from remany import identificacion, __version__, analisis, comparar, dinamico, enlinea, limpieza, listas, mcp, migrar_datos, recomposicion, requisitos, veredicto, vm
from remany.actualiza import actualizar, avisar
from remany.estatico import ENTROPIA_ALTA, nombre_firmante

# La terminal en español también en lo que escribe argparse (2026-11-23): «usage:» o «the following arguments are required» salían en inglés entre los mensajes de remAny.
# argparse busca _ y ngettext en su propio módulo al escribir cada texto, así que basta con darle los nuestros. ponytail: solo los que ve quien usa remAny
TRADUCCIONES_ARGPARSE = {
    "usage: ": "uso: ",
    "options": "opciones",
    "positional arguments": "argumentos",
    "subcommands": "órdenes",
    "show this help message and exit": "enseña esta ayuda y sale",
    "show program's version number and exit": "enseña la versión y sale",
    " (default: %(default)s)": " (por defecto: %(default)s)",
    "the following arguments are required: %s": "faltan estos argumentos: %s",
    "unrecognized arguments: %s": "argumentos que no se conocen: %s",
    "invalid choice: %(value)r (choose from %(choices)s)": "valor no válido: %(value)r (elige entre %(choices)s)",
    "invalid %(type)s value: %(value)r": "valor no válido: %(value)r",
    "argument %(argument_name)s: %(message)s": "argumento %(argument_name)s: %(message)s",
    "expected one argument": "falta su valor",
    "expected at least one argument": "falta al menos un valor",
    "expected at most one argument": "lleva como mucho un valor",
    "expected %s argument": "lleva %s valor",
    "expected %s arguments": "lleva %s valores",
    "ambiguous option: %(option)s could match %(matches)s": "opción ambigua: %(option)s puede ser %(matches)s",
    "not allowed with argument %s": "no se puede usar junto con %s",
    "one of the arguments %s is required": "falta uno de estos argumentos: %s",
}
argparse._ = lambda texto: TRADUCCIONES_ARGPARSE.get(texto, texto)
argparse.ngettext = lambda uno, varios, n: (lambda t: TRADUCCIONES_ARGPARSE.get(t, t))(uno if n == 1 else varios)


def no_es_fichero(ruta):
    """Por qué una ruta no vale para comparar o ejecutar: no existe, o es una carpeta (antes las dos decían «no existe el fichero»)."""
    return f"eso es una carpeta: aquí va un fichero: {ruta}" if Path(ruta).is_dir() else f"no existe el fichero: {ruta}"


def progreso(texto):
    """Una línea de progreso que se va pisando, en la salida de errores y solo en una consola (en un fichero o un tubo no ensucia nada)."""
    if sys.stderr.isatty():
        print(f"\r{texto[:110]:<110}", end="", file=sys.stderr, flush=True)


MOSTRAR_CAPACIDADES = 3  # cuántas capacidades de capa se enseñan; el resto solo se cuenta
MOSTRAR_LINEAS = 20  # cuántas líneas de cada sección del análisis dinámico se enseñan; el resto solo se cuenta
MOSTRAR_COINCIDENCIAS = 5  # cuántas coincidencias de cada lista de indicadores se enseñan; el resto solo se cuenta
# (cabecera, clave en dinamico.informe(), cómo se escribe una entrada). Todo lo que sale de aquí pasa luego por visible()
LINEAS_DINAMICO = (
    ("Procesos", "procesos", lambda p: f"{p['pid']}  {p['orden']}  (padre: {p['padre']})"),
    ("Ficheros", "ficheros", lambda f: f"{f['operacion']}  {f['proceso']}  {f['ruta']}"),
    ("Registro", "registro", lambda r: f"{r['operacion']}  {r['proceso']}  {r['ruta']}" + (f"  =  {r['dato']}" if r["dato"] else "")),
    ("Red", "red", lambda r: f"{r['protocolo']} {r['direccion']}  {r['proceso']}  {r['servidor']}"),
)


def visible(texto):
    """Un texto que puede venir del atacante (nombres dentro de un zip, datos de versión) listo para la terminal.

    Los caracteres de control salen escapados («\\n», «\\x1b»): un nombre con un salto de línea no puede fingir una línea
    del informe («Defender: sin amenazas») ni una secuencia de escape tocar la terminal.
    """
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in texto)


ROTULOS = {"malicioso": "MALICIOSO", "sospechoso": "SOSPECHOSO", "sin indicios": "SIN INDICIOS (no es una garantía de que sea seguro)"}


def mostrar_veredicto(resultado):
    """La cabecera del informe: el veredicto, las reglas que lo dan, cada una con su prueba, y lo que no se pudo comprobar (veredicto.decidir).
    Las pruebas salen de datos no fiables (nombres de fichero, servicios, la muestra): todo se imprime con visible()."""
    print(visible(f"Veredicto:  {ROTULOS.get(resultado['veredicto'], resultado['veredicto'].upper())}"))
    for regla in resultado["reglas"]:
        print(visible(f"  {regla['id']} ({regla['nivel']}): {regla['que']}"))
        print(visible(f"    Prueba: {regla['prueba']}"))
    if resultado["no_comprobado"]:
        print("No se pudo comprobar:")
        for texto in resultado["no_comprobado"]:
            print(visible(f"  {texto}"))


def mostrar(informe):
    datos = informe["identificacion"]
    print(f"SHA-256: {datos['sha256']}")
    print(f"SHA-1:   {datos['sha1']}")
    print(f"Tamaño:  {datos['bytes']:,} bytes".replace(",", "."))
    print(f"Tipo:    {datos['tipo']}, según Magika")
    if datos["extension_engana"]:
        esperadas = ", ".join("." + e for e in datos["extensiones_esperadas"])
        print(f"AVISO:   la extensión no corresponde al contenido (se esperaba {esperadas})")

    # Cada lista da None (falta el fichero) o (está, fecha)
    if datos["malwarebazaar"] is None:
        malware = f": no disponible (falta {listas.MALWAREBAZAAR}; ejecuta «remany actualiza»)"
    else:
        esta, fecha = datos["malwarebazaar"]
        malware = f" (lista del {fecha}): " + ("MALWARE CONOCIDO" if esta else "no figura como malware conocido")
    if datos["circl"] is None:
        legitimo = f": no disponible (falta {listas.CIRCL}; ejecuta «remany actualiza»)"
    else:
        esta, fecha = datos["circl"]
        # CIRCL (NSRL) recoge software publicado, no software seguro: EICAR figura porque venía en una distribución de Linux
        legitimo = f" (descargada el {fecha}): " + (
            "software conocido; no garantiza que sea seguro (indicio: se equivoca 1 de cada 10.000)"
            if esta
            else "no figura como software conocido"
        )
    print(f"Listas:  MalwareBazaar{malware}")
    print(f"         CIRCL{legitimo}")
    mostrar_en_linea(informe["en_linea"])


def mostrar_en_linea(consultas):
    """Lo que dicen los servicios por huella (None: no se consultó, --sin-red). Es información aparte: no cambia nada más del informe."""
    if consultas is None:
        print("En línea: omitido (--sin-red)")
        return
    print("En línea (solo sale la huella, nunca el fichero):")
    for servicio, resultado in consultas.items():
        print(f"         {servicio}: {resultado['detalle']}")


def texto_coincidencia(c):
    """«ESTE INDICADOR FIGURA (url, malware_download, etiquetas Mozi, desde 2026-10-22)» o «EL HOST FIGURA en 8 entradas (…)»: una coincidencia de listas.indicador."""
    etiqueta = "etiquetas" if c["lista"] == "URLhaus" else "familia"  # la «familia» de URLhaus son sus etiquetas
    datos = ", ".join(x for x in (c["tipo"], c["amenaza"], c["familia"] and f"{etiqueta} {c['familia']}", c["fecha"] and f"desde {c['fecha']}") if x)
    if c["coincide"] == "exacta":
        return f"ESTE INDICADOR FIGURA ({datos})"
    return f"EL HOST FIGURA en {c['cuantas']} {'entrada' if c['cuantas'] == 1 else 'entradas'} ({datos})"


def mostrar_indicador(valor, sin_red):
    """Lo que dicen de un dominio, una IP o una URL las listas locales de URLhaus y ThreatFox y, salvo con sin_red, esos servicios y VirusTotal (solo sale el host).
    Todo lo que viene de las listas o de los servicios es dato no fiable: se imprime con visible()."""
    try:
        tipo, normal, _host = listas.analizar(valor)
    except ValueError:
        sys.exit(f"error: «{visible(valor)}» no es un dominio, una IP, ip:puerto ni una URL bien formados")
    print(visible(f"Indicador: {normal} ({tipo})"))
    mostrar_listas(listas.indicador(valor))
    if sin_red:
        print("En línea: omitido (--sin-red)")
        return
    print("En línea (solo sale el host, nunca la ruta de una URL ni ningún fichero):")
    mostrar_servicios(enlinea.reputacion(valor))


def mostrar_listas(local, sangria=""):
    """Lo que dicen las listas locales de indicadores (lo que da listas.indicador: None si no hay ninguna descargada), una lista por línea y con el resto de coincidencias debajo."""
    for i, (lista, fichero) in enumerate(listas.LISTAS_INDICADORES):
        margen = sangria + ("Listas:  " if i == 0 else "         ")
        if local is None or lista not in local[1]:
            print(f"{margen}{lista}: no disponible (falta {fichero}; ejecuta «remany actualiza»)")
            continue
        textos = [texto_coincidencia(c) for c in local[0] if c["lista"] == lista] or ["no figura"]
        resto = len(textos) - MOSTRAR_COINCIDENCIAS
        if resto > 0:
            textos[MOSTRAR_COINCIDENCIAS:] = [f"… y {resto} más"]
        print(visible(f"{margen}{lista} (lista del {local[1][lista]}): {textos[0]}"))
        for texto in textos[1:]:
            print(visible(f"{sangria}           {texto}"))


def mostrar_servicios(servicios, sangria=""):
    """Lo que dice cada servicio en línea de un indicador de red (enlinea.reputacion), una línea por servicio."""
    for servicio, resultado in servicios.items():
        print(visible(f"{sangria}         {servicio}: {resultado['detalle']}"))


def mostrar_defender(antivirus):
    detalle = f" ({antivirus['detalle']})" if antivirus["detalle"] else ""
    print(f"Defender:      {antivirus['estado']}{detalle}")


def mostrar_yara(coincidencias):
    if coincidencias is None:
        resultado = "no disponible (ejecuta «remany actualiza»)"
    elif not coincidencias:
        resultado = "sin coincidencias"
    else:
        reglas = ", ".join(f"{nombre} ({descripcion})" if descripcion else nombre for nombre, descripcion in coincidencias)
        resultado = f"{len(coincidencias)} {'regla' if len(coincidencias) == 1 else 'reglas'}: {reglas}"
    print(f"YARA:          {resultado}")


def mostrar_herramienta(titulo, resultado, texto):
    """Una línea de capa, Detect It Easy o EMBER2024: texto(resultado) si funcionó; si no, el estado y su motivo."""
    estado = resultado["estado"]
    if estado == "ok":
        linea = texto(resultado)
    elif estado == "no disponible":
        linea = "no disponible (ejecuta «remany actualiza»)"
    else:
        linea = estado + (f": {resultado['detalle']}" if resultado["detalle"] else "")
    print(f"{titulo}{linea}")


def texto_capa(resultado):
    """«12 (create process [T1106 Native API], …, y 9 más)»: pocas capacidades, con su técnica ATT&CK, y cuántas quedan."""
    capacidades = resultado["capacidades"]
    if not capacidades:
        return "ninguna"
    muestra = ", ".join(f"{nombre} [{tecnica}]" if tecnica else nombre for nombre, tecnica in capacidades[:MOSTRAR_CAPACIDADES])
    resto = len(capacidades) - MOSTRAR_CAPACIDADES
    return f"{len(capacidades)} ({muestra}{f', y {resto} más' if resto > 0 else ''})"


def texto_die(resultado):
    """«compilador: Microsoft Visual C/C++ 19.38.33145; …»: lo que DIE detectó y, de lo que no, que no detectó nada."""
    detectado = [f"{etiqueta}: {', '.join(valores)}" for etiqueta, valores in resultado["detectado"].items() if valores]
    return "; ".join(detectado) or "no detecta compilador, lenguaje ni empaquetador"


def texto_ember(resultado):
    """«0,03 (0 = parece legítimo, 1 = parece malware; umbral 0,63)»: la puntuación y el umbral (el de EMBER-ALTO) con coma decimal y dos decimales."""
    puntuacion = f"{resultado['puntuacion']:.2f}".replace(".", ",")
    umbral = f"{veredicto.EMBER_UMBRAL:.2f}".replace(".", ",")
    return f"{puntuacion} (0 = parece legítimo, 1 = parece malware; umbral {umbral})"


def mostrar_herramientas(capa, die, puntuacion):
    mostrar_herramienta("Capacidades:   ", capa, texto_capa)
    mostrar_herramienta("Detect It Easy: ", die, texto_die)
    mostrar_herramienta("EMBER2024:     ", puntuacion, texto_ember)


def mostrar_suplantacion(avisos, firma_leida):
    if not avisos:
        falta = "sin indicios" if firma_leida else "sin comprobar (no se leyó la firma: el fichero está en memoria)"
        print(f"Suplantación:  {falta}")
        return
    for i, aviso in enumerate(avisos):
        print(("Suplantación:  " if i == 0 else "               ") + visible(aviso))  # el aviso cita la empresa que dice ser el fichero


def mostrar_estatico(informe):
    e = informe["estatico"]
    datos, firma = e["pe"], e["firma"]
    if datos is None:
        print("No es un ejecutable de Windows (PE): no hay análisis estático de ejecutable.")
        mostrar_defender(e["defender"])
        mostrar_yara(e["yara"])
        mostrar_herramientas(e["capa"], e["die"], e["ember"])
        return
    print(f"Arquitectura:  {datos['arquitectura']}")
    print(f"Compilado:     {datos['compilado']} (lo escribe el compilador: puede ser falso)")
    if firma is None:
        incrustada = "lleva firma incrustada" if datos["firma_incrustada"] else "no lleva firma incrustada"
        print(f"Firma:         {incrustada}; sin verificar (el fichero está en memoria)")
    else:
        firmante = nombre_firmante(firma)  # "CN=Microsoft Windows, O=..." → "Microsoft Windows"
        detalles = ", ".join(x for x in (firma["tipo"], firmante and f"firmante: {firmante}") if x)
        print(f"Firma:         {firma['estado']}" + (f" ({detalles})" if detalles else ""))
    mostrar_suplantacion(e["suplantacion"], firma is not None)
    mostrar_defender(e["defender"])
    mostrar_yara(e["yara"])
    mostrar_herramientas(e["capa"], e["die"], e["ember"])
    print("Secciones:")
    for s in datos["secciones"]:
        alta = "  ← ENTROPÍA ALTA" if s["entropia"] > ENTROPIA_ALTA else ""
        print(f"  {s['nombre']:<9}{s['bytes']:>12,} bytes   entropía {s['entropia']:.2f}{alta}".replace(",", "."))
    total = sum(len(funciones) for funciones in datos["importaciones"].values())
    print(f"Importaciones: {total} funciones de {len(datos['importaciones'])} DLL")
    for dll, funciones in datos["importaciones"].items():
        print(f"  {dll} ({len(funciones)}): {', '.join(funciones[:5])}{', …' if len(funciones) > 5 else ''}")


def tiempo_valido(texto):
    tiempo = int(texto)  # si no es un número, argparse lo da por valor no válido
    if not dinamico.TIEMPO_MINIMO <= tiempo <= dinamico.TIEMPO_MAXIMO:
        raise argparse.ArgumentTypeError(f"tiene que estar entre {dinamico.TIEMPO_MINIMO} y {dinamico.TIEMPO_MAXIMO} segundos")
    return tiempo


def mostrar_indicadores(resultado, sin_red):
    """La sección «Indicadores» del dinámico: cada host que tocó la muestra, con lo que dicen las listas locales y, salvo con sin_red, los servicios en línea
    (resultado es lo de analisis.indicadores). Los hosts los eligió la muestra y lo que dicen los servicios es de un tercero: todo se imprime con visible()."""
    if not resultado["hosts"]:
        print(f"{'Indicadores:':<13}la muestra no intentó contactar con ningún host")
        return
    en_linea = "omitido (--sin-red)" if sin_red else "URLhaus, ThreatFox y VirusTotal; solo sale el host"
    print(f"{'Indicadores:':<13}{len(resultado['hosts'])} de la muestra contrastados con las listas locales de URLhaus y ThreatFox; en línea: {en_linea}")
    for fila in resultado["hosts"]:
        print("  " + visible(str(fila["host"])))
        if fila["motivo"]:
            print(visible(f"    no se consulta ({fila['motivo']})"))
            continue
        mostrar_listas(fila["listas"], "    ")
        if fila["en_linea"] is not None:
            print("    En línea:")
            mostrar_servicios(fila["en_linea"], "    ")
    if resultado["recortado"]:
        print(f"  … y más hosts: solo se consultan los primeros {analisis.TOPE_INDICADORES}")


def mostrar_guia(informe):
    """La «Guía de limpieza» del dinámico: qué dejaría la muestra en un equipo real y cómo quitarlo a mano. Solo texto: remAny no ejecuta nada de esto."""
    pasos = limpieza.guia(informe)
    print(f"{'Guía:':<13}qué dejaría la muestra en un equipo real y cómo quitarlo a mano (remAny no ejecuta nada)")
    for paso in pasos:
        tecnica = f" [{paso['tecnica']}]" if paso["tecnica"] else ""
        print(visible(f"  {paso['que']}{tecnica}"))
        print(visible(f"    {paso['como']}"))


def mostrar_dinamico(resultado, sin_red=True):
    """Dónde quedaron los resultados, cómo acabó y qué hizo la muestra según Noriben. Todo lo que vuelve del Espacio aislado es dato no fiable: se imprime escapado.

    Tras «Estado», el veredicto con lo dinámico (veredicto.decidir; el estático no se hace aquí, y su "no_comprobado" lo dice). Tras «Red», «Indicadores» (los hosts de la
    muestra contra las listas locales y, salvo con sin_red, en línea) y «Guía de limpieza» (solo texto: remAny no ejecuta nada).
    Por defecto sin red: quien no lo diga no saca ningún host."""
    motivo = f" ({visible(resultado['motivo'])})" if resultado["motivo"] else ""
    print(f"Resultados:  {resultado['resultados']}")
    print(f"Estado:      {resultado['estado']}{motivo}")
    informe = dinamico.informe(resultado["resultados"])
    indicadores = analisis.indicadores(informe.get("hosts_muestra", []), sin_red, informe.get("urls_muestra", ())) if informe is not None else None  # antes que el veredicto, que los usa
    decidido = veredicto.decidir({}, informe, indicadores, resultado["estado"], resultado.get("maquina"), resultado.get("red_falsa"))
    mostrar_veredicto(decidido)
    motor = "CAPEsolo:" if (Path(resultado["resultados"]) / dinamico.INFORME_CAPESOLO).is_file() else "Noriben:"
    if informe is None:
        print(f"{motor:<13}sin informe legible")
    else:
        nombre = visible(informe["informe"] or "ninguno")
        print(f"{motor:<13}informe completo en {nombre}; abajo, solo lo que hizo el árbol de procesos de la muestra")
        for firma in dinamico.firmas_capesolo(Path(resultado["resultados"]))[:MOSTRAR_LINEAS]:  # solo informan: el veredicto no las cuenta
            print(visible(f"  firma de CAPE: {firma['nombre']} ({firma['descripcion']}; gravedad {firma['gravedad']})"))
        print(f"ETW:         {visible(informe['etw'])}")  # la red va apagada: lo que intentó conectar solo lo ve ETW. Sin esta línea, una grabación que falló parecería «no hizo nada»
        fakenet = informe.get("fakenet") or {}
        if fakenet.get("dns") or fakenet.get("http"):
            print(f"{'FakeNet:':<13}{len(fakenet.get('dns', []))} consultas DNS y {len(fakenet.get('http', []))} peticiones HTTP de la muestra")
            for consulta in fakenet.get("dns", [])[:MOSTRAR_LINEAS]:
                print(visible(f"  DNS {consulta['tipo']} {consulta['dominio']}  ({consulta['proceso']}, pid {consulta['pid']})"))
            for peticion in fakenet.get("http", [])[:MOSTRAR_LINEAS]:
                agente = f"  User-Agent: {peticion['agente']}" if peticion.get("agente") else ""
                print(visible(f"  HTTP {peticion['metodo']} {peticion.get('url') or peticion.get('ruta')}  ({peticion['proceso']}, pid {peticion['pid']}){agente}"))
        for titulo, clave, linea in LINEAS_DINAMICO:
            propios = informe["de_la_muestra"][clave]
            print(f"{titulo + ':':<13}{propios} de la muestra (de {informe['totales'][clave]} en total)")
            for entrada in informe[clave][:MOSTRAR_LINEAS]:
                print("  " + visible(linea(entrada)))
            if propios > MOSTRAR_LINEAS:
                print(f"  … y {propios - MOSTRAR_LINEAS} más (todo en {nombre})")
        mostrar_indicadores(indicadores, sin_red)
        mostrar_guia(informe)
    print("Los resultados los ha escrito la máquina que ejecutó la muestra: son datos no fiables. Léelos como texto y no los abras con nada que los interprete.")
    return decidido  # para juntarlo con el del otro motor («ambos»)


TEXTO_ESTADO = {
    "NO RECUPERABLE": "no queda nada que se pueda recuperar",
    "SIN CAMBIOS": "no se ha quitado ni recortado nada",
    "SIN VERIFICAR": "hubo cambios, pero algo de lo que queda no se puede verificar; remAny no lo da por limpio",
}


def mostrar_recomposicion(resultado):
    """El informe de `remany recompone`. Los nombres de los componentes, las evidencias, el firmante y las rutas son datos no fiables: cada línea sale por visible()."""
    def decir(texto):
        print(visible(texto))

    decir(f"Recomposición de {resultado['entrada']['nombre']}:")
    componentes = resultado["componentes"]
    # Un paquete grande (un juego: miles de ficheros): solo lo que cambia o lleva algo; lo que se queda tal cual y sin nada se cuenta (el detalle va en el .json)
    tal_cual = [c for c in componentes if c["decision"] == "conservado" and not c["evidencias"] and not c.get("sospechas")] \
        if len(componentes) > identificacion.A_FONDO_TODO else []
    for c in (c for c in componentes if c not in tal_cual):
        linea = [f"{c['decision']} ({c['motivo']})"]
        if c["evidencias"]:
            linea.append("evidencias: " + " | ".join(c["evidencias"]))
        elif c["decision"] != "quitado":  # el motivo de un quitado ya dice si no tenía evidencias
            linea.append("sin evidencias")
        if c.get("sospechas"):
            linea.append("sospechas (proponen, no deciden): " + " | ".join(c["sospechas"]))
        if c["verificado"]:
            linea.append("verificado")
        if c["sin_comprobar"]:
            linea.append("sin comprobar: " + ", ".join(c["sin_comprobar"]))
        programa = f" ({c['programa']})" if c.get("programa") else ""  # qué programa es: «CutePDF Writer Setup 4.0.1.2»
        decir(f"  {c['nombre']}{programa}: " + "; ".join(linea))
    if tal_cual:
        decir(f"  …y {len(tal_cual)} componentes más que se quedan tal cual y sin evidencias (uno a uno, en el .json de la recomposición)")
    estado = resultado["estado"]
    if estado == "VERIFICADO":
        firmantes = ", ".join(f"«{f}»" for f in sorted({nombre_firmante(c["firma"]) for c in componentes if c["verificado"]}))
        texto = f"íntegro: idéntico a lo que firmó {firmantes} (íntegro no quiere decir seguro)"
    else:
        texto = TEXTO_ESTADO[estado]
    decir(f"Estado: {estado} ({texto})")
    if resultado.get("aviso"):
        decir(f"Aviso: {resultado['aviso']}")
    if resultado.get("con_malware"):  # lo quitado por eso no hace falta nombrarlo (recomposicion.CON_MALWARE_FUERA)
        decir(f"OJO: {resultado['con_malware']}")
    if resultado["propuesta"]:
        decir("remAny propone quitar (no quita nada por su cuenta): " + " ".join(f'--quitar "{nombre}"' for nombre in resultado["propuesta"]))
    if resultado["salidas"]:
        decir("Escrito:")
        for salida in resultado["salidas"]:
            decir(f"  {salida}")
    else:
        decir(f"No se ha escrito nada: {resultado['no_escrito']}")
    decir("La recomposición no cambia el veredicto del análisis.")


def main():
    try:
        migrar_datos()  # lo primero, también con --version o --help: la primera orden tras el cambio de nombre pasa los datos
    except OSError as error:
        sys.exit(f"error: {error}")
    parser = argparse.ArgumentParser(prog="remany", description="Analizador local de ficheros sospechosos")
    parser.add_argument("--version", action="version", version=f"remany {__version__}")
    ordenes = parser.add_subparsers(dest="orden")
    actualiza = ordenes.add_parser("actualiza", help="descarga y pone al día las reglas YARA, las listas, capa, Detect It Easy, el modelo EMBER2024 y lo del análisis dinámico (Python embebible, Noriben, Process Monitor)")
    actualiza.add_argument("--sin-circl", action="store_true", help="no descarga el filtro de CIRCL (1 GB)")
    ordenes.add_parser("comprueba", help="lista de comprobación: qué tiene este equipo para usar remAny entero y, de lo que falta, qué hacer (sin red)")
    din = ordenes.add_parser("dinamico", help="(provisional, hito 6) ejecuta un fichero (o un zip cifrado) en un Espacio aislado de Windows o en la VM, sin red, con Noriben")
    din.add_argument("fichero", help="la muestra: entra a la máquina tal cual (con --clave, el zip cifrado, que se abre allí dentro; sin ella, el fichero suelto) y nunca se abre en este equipo")
    din.add_argument("--clave", help="contraseña del zip cifrado; sin ella, el fichero entra suelto y se ejecuta tal cual (un .exe, o un zip sin contraseña como un fichero más)")
    din.add_argument("--tiempo", type=tiempo_valido, default=dinamico.TIEMPO, help=f"segundos que Process Monitor graba la ejecución (por defecto {dinamico.TIEMPO})")
    din.add_argument("--sin-red", action="store_true", help="no consulta en línea los hosts que tocó la muestra: solo las listas locales de URLhaus y ThreatFox")
    din.add_argument("--vm", action="store_true", help="en la VM de VMware (la de «remany vm crear», con Defender apagado dentro) en lugar del Espacio aislado")
    din.add_argument("--motor", choices=(*vm.MOTORES, "ambos"), default="noriben",
                     help="quién ejecuta y vigila la muestra: noriben (por defecto), capesolo o ambos (uno detrás de otro, con un veredicto de los dos); "
                          "capesolo y ambos, solo con --vm y si lo aceptas («remany comprueba» dice cómo)")
    comp = ordenes.add_parser("compara", help="(rama B) ejecuta el original y una reconstrucción en la máquina aislada y dice qué comportamiento malicioso desaparece, "
                                                 "cuál sigue y cuál aparece; no dice «limpio»")
    comp.add_argument("original", help="la muestra original (con --clave, el zip cifrado)")
    comp.add_argument("candidata", help="la reconstrucción que se quiere probar (con --clave-candidata, o si no con --clave, un zip cifrado)")
    comp.add_argument("--clave", help="contraseña del zip cifrado del original (y de la candidata, si no se da --clave-candidata)")
    comp.add_argument("--clave-candidata", help="contraseña del zip cifrado de la candidata; vacía (\"\") si va suelta")
    comp.add_argument("--tiempo", type=tiempo_valido, default=dinamico.TIEMPO, help=f"segundos que corre cada una (por defecto {dinamico.TIEMPO})")
    comp.add_argument("--vm", action="store_true", help="en la VM de VMware en lugar del Espacio aislado")
    comp.add_argument("--sin-red", action="store_true", help="no consulta en línea los hosts que tocaron: solo las listas locales")
    ind = ordenes.add_parser("indicador", help="mira un dominio, una IP o una URL en las listas locales de URLhaus y ThreatFox (abuse.ch) y, en línea, en esos servicios y VirusTotal")
    ind.add_argument("valor", help="un dominio, una IP, ip:puerto o una URL; en línea solo sale su host (de una URL, sin ruta ni consulta)")
    ind.add_argument("--sin-red", action="store_true", help="solo las listas locales: no consulta ningún servicio")
    ordenes.add_parser("mcp", help="sirve «identifica», «estatico» y «recomposicion» (la propuesta) a un agente por MCP (stdio); no ejecuta nada")
    maquina = ordenes.add_parser("vm", help="máquina virtual de análisis con VMware Workstation")
    ordenes_vm = maquina.add_subparsers(dest="orden_vm", required=True, metavar="{crear,borrar}")  # el metavar: el error dice qué falta, no «orden_vm»
    crear = ordenes_vm.add_parser("crear", help="monta sola la VM (sin red y con Defender apagado dentro) desde la ISO de evaluación de Windows 11 IoT Enterprise LTSC y guarda su instantánea limpia")
    crear.add_argument("--iso", help="ruta de la ISO (x64); sin ella, se busca en Descargas")
    ordenes_vm.add_parser("borrar", help="apaga y borra la VM (para rehacerla, p. ej. cuando caduquen los 90 días de la evaluación)")
    for orden, ayuda in (("identifica", "huella, tipo y listas de un fichero"), ("estatico", "mira dentro de un ejecutable sin ejecutarlo")):
        sub = ordenes.add_parser(orden, help=ayuda)
        sub.add_argument("fichero")
        sub.add_argument("--clave", help="contraseña: abre el fichero como zip y analiza cada fichero de dentro, sin extraerlo")
        sub.add_argument("--sin-red", action="store_true",
                         help="no comprueba por red si hay datos nuevos ni consulta la huella en CIRCL, MalwareBazaar y VirusTotal")
    recompone = ordenes.add_parser("recompone", help="(experimental) copia de un fichero o zip sin lo malicioso: desarma los documentos (Office modernos y antiguos, PDF), recorta la zona de firma, "
                                                       "saca lo legítimo de ejecutables y contenedores y quita lo que nombres")
    recompone.add_argument("fichero")
    recompone.add_argument("--clave", help="contraseña: abre el fichero como zip y recompone cada fichero de dentro, sin extraerlo")
    recompone.add_argument("--quitar", action="append", default=[], metavar="NOMBRE",
                           help="quita del zip el fichero con ese nombre (repetible); remAny propone cuáles, pero no quita nada por su cuenta")
    recompone.add_argument("--abrir", action="store_true",
                           help="el fichero (o, con --clave, el único fichero de un zip, que se abre en memoria) es un paquete: de un ejecutable, recompone por separado los "
                                "ejecutables que lleva dentro (a la vista, en base64, cifrados o los que instala); de un contenedor (ISO, IMG, 7z, RAR, cabinet), todos "
                                "sus ficheros. Él mismo, el envoltorio, no se conserva")
    recompone.add_argument("--clave-contenedor", metavar="CLAVE",
                           help="con --abrir, la contraseña de un 7z o RAR que va cifrado con la suya propia (la que manda el atacante aparte, en el correo; "
                                "no es la de --clave)")
    recompone.add_argument("--solo-verificados", action="store_true",
                           help="de lo que quedaría, quita también todo lo que no esté verificado por la firma de su fabricante")
    recompone.add_argument("--ejecutar", choices=("sandbox", "vm"),
                           help="(rama B) además de abrirlo, lo ejecuta en esa máquina aislada y recompone también lo que suelte (un instalador que 7-Zip no "
                                "abre, una carga cifrada): lo soltado sale cifrado de la máquina y se verifica por su firma, igual que lo demás. Implica --abrir")
    recompone.add_argument("--salida", metavar="CARPETA", help="carpeta donde escribir la copia y su manifiesto (por defecto, junto al fichero)")
    recompone.add_argument("--sin-red", action="store_true",
                           help="no comprueba por red si hay datos nuevos ni consulta la huella de cada fichero en CIRCL, MalwareBazaar y VirusTotal")
    args = parser.parse_args()
    if args.orden is None:
        parser.print_help()
        print("\nPara abrir la ventana, sin terminal: remany-ventana (junto a remany, en la carpeta Scripts del entorno)")
        return
    if args.orden == "actualiza":
        try:
            actualizar(args.sin_circl)
        except (OSError, HTTPException) as error:  # sin red, servidor caído, disco lleno...: un mensaje, sin traza
            sys.exit(f"error: no se pudo actualizar: {error}")
        print("\n" + requisitos.texto(requisitos.lista()))  # lo que «actualiza» no puede poner solo: claves, máquina para el dinámico...
        return
    if args.orden == "comprueba":
        print(requisitos.texto(requisitos.lista()))
        return
    if args.orden == "indicador":
        mostrar_indicador(args.valor, args.sin_red)
        return
    if args.orden == "mcp":
        mcp.servir()
        return
    if args.orden == "vm":
        try:
            if args.orden_vm == "borrar":
                print(f"VM borrada: {vm.borrar()}")
            else:
                print(f"VM lista, con su instantánea «{vm.INSTANTANEA}»: {vm.crear(args.iso)}")
        except (vm.ErrorVM, OSError, subprocess.CalledProcessError) as error:
            sys.exit(f"error: no se pudo {args.orden_vm} la VM: {error}")
        return
    if args.orden == "compara":
        for fichero in (args.original, args.candidata):
            if not Path(fichero).is_file():
                parser.error(no_es_fichero(fichero))
        clave_candidata = args.clave if args.clave_candidata is None else (args.clave_candidata or None)
        print(f"Ejecutando el original y después la candidata en {'la VM' if args.vm else 'el Espacio aislado'}, cada una desde limpio (unos minutos cada una)...")
        try:
            c = comparar.comparar(args.original, args.candidata, args.clave, clave_candidata, "vm" if args.vm else "sandbox", args.tiempo, args.sin_red)
        except comparar.ErrorComparar as error:
            sys.exit(f"error: {visible(str(error))}")
        for titulo, clave in (("Original", "original"), ("Candidata", "candidata")):
            hecho = c[clave]
            print(f"{titulo + ':':<11}{hecho['estado']}{' (' + visible(hecho['motivo']) + ')' if hecho['motivo'] else ''}")
            for regla in hecho["reglas"]:
                print(visible(f"  {regla['id']} ({regla['nivel']}): {regla['prueba']}"))
        for titulo, clave in (("Desaparece", "desaparece"), ("Sigue", "sigue"), ("Aparece", "aparece")):
            print(f"{titulo + ':':<11}{', '.join(c[clave]) or 'nada'}")
        print(f"Conclusión: {c['conclusion']}")
        print(c["nota"])
        return
    # Una carpeta (2026-11-24: un juego instalado) se identifica, se analiza y se recompone como un paquete; no se ejecuta, y no lleva --clave
    carpeta = Path(args.fichero).is_dir()
    if carpeta and (args.orden == "dinamico" or args.clave is not None):
        parser.error(f"una carpeta se analiza o se recompone, no se ejecuta ni lleva --clave: {args.fichero}")
    if not carpeta and not Path(args.fichero).is_file():
        parser.error(f"no existe el fichero ni la carpeta: {args.fichero}")
    if args.orden == "dinamico":
        if args.motor != "noriben" and not args.vm:
            parser.error("CAPEsolo solo va en la VM de VMware: añade --vm")
        if args.motor != "noriben":
            print("Con CAPEsolo, la primera vez se instala en la VM y se guarda en su instantánea (unos 10 minutos más).")
        if args.vm:
            print("Volviendo a la instantánea limpia de la VM (sin red; al terminar vuelve a ella). Tarda como mínimo un minuto...")
        else:
            print("Arrancando el Espacio aislado de Windows (sin red; se cierra solo al terminar). Tarda como mínimo un minuto...")
        # «ambos»: Noriben y después CAPEsolo, cada uno desde su instantánea limpia (a la vez se ensuciarían el uno al otro); al final, el veredicto de los dos
        motores = ("noriben", "capesolo") if args.motor == "ambos" else (args.motor,)
        veredictos, bien = [], True
        for motor in motores:
            if len(motores) > 1:
                print(f"\n=== Motor: {'CAPEsolo' if motor == 'capesolo' else 'Noriben'} ===")
            try:
                if args.vm:
                    resultado = vm.analizar(args.fichero, args.clave, args.tiempo, motor=motor)
                else:
                    resultado = dinamico.analizar(args.fichero, args.clave, args.tiempo)
            except (dinamico.ErrorDinamico, vm.ErrorVM) as error:
                sys.exit(f"error: {error}")
            veredictos.append(mostrar_dinamico(resultado, args.sin_red))
            bien &= resultado["estado"] == "ok"
        if len(veredictos) > 1:
            print("\n=== Veredicto con los dos motores ===")
            mostrar_veredicto(veredicto.combinar(*veredictos))
        if not bien:
            sys.exit(1)
        return
    if not args.sin_red:
        avisar()

    if args.orden == "recompone":
        if args.clave_contenedor is not None and not args.abrir:
            sys.exit("error: --clave-contenedor va con --abrir: sin abrirlo, el contenedor se trata como un fichero")
        def avanzar(evento):  # en un paquete grande, por dónde va
            if evento.get("fase") == "midiendo" and "hecho" in evento:
                progreso(f"Midiendo {evento['hecho'] + 1} de {evento['componentes']}…")
            elif evento.get("fase") == "medido":
                progreso("")
        try:
            mostrar_recomposicion(recomposicion.recomponer(args.fichero, args.clave, args.quitar, args.sin_red, abrir=args.abrir, solo_verificados=args.solo_verificados,
                                                             carpeta=args.salida, ejecutar=args.ejecutar, clave_contenedor=args.clave_contenedor, avisar=avanzar))
        except recomposicion.ContenedorCifrado as error:
            sys.exit(f"error: {visible(str(error))} (la contraseña del contenedor se da con --clave-contenedor)")
        except recomposicion.ErrorRecomposicion as error:
            sys.exit(f"error: {visible(str(error))}")  # el mensaje puede citar nombres del zip
        return

    # El veredicto combina las capas: estatico lleva también la identificación y la consulta en línea (baratas), para no dar un veredicto a medias; identifica se queda en
    # la identificación y su veredicto dice en «No se pudo comprobar» que el estático no se ejecutó
    secciones, mostrar_seccion = (("identificacion",), mostrar) if args.orden == "identifica" else (analisis.SECCIONES, mostrar_estatico)
    try:
        # Uno a uno: cada fichero de un zip se imprime en cuanto está, sin esperar a los demás (capa tarda minutos por ejecutable). En un paquete grande (un juego, una
        # carpeta: miles de ficheros) solo sale entero lo que tiene indicios, y al final un resumen
        suelto = args.clave is None and analisis.zip_suelto(args.fichero)  # un zip sin contraseña: él y lo de dentro (analisis.informes)
        paquete, omitidos, cuenta, impresos, sin_abrir = args.clave is not None or carpeta or suelto, [], {}, 0, 0
        for i, informe in enumerate(analisis.informes(args.fichero, args.clave, args.sin_red, secciones=secciones, omitidos=omitidos)):
            nivel = informe["veredicto"]["veredicto"]
            cuenta[nivel] = cuenta.get(nivel, 0) + 1
            no_mirado = bool((informe.get("identificacion") or {}).get("sin_abrir"))  # un repack: lo de dentro no se ha mirado
            sin_abrir += no_mirado
            if paquete and i >= identificacion.A_FONDO_TODO and nivel == "sin indicios" and not no_mirado:
                progreso(f"Analizados {i + 1}: {visible(informe['nombre'])}")
                continue
            progreso("")
            if paquete:  # un fichero suelto no lleva cabecera; uno de un zip o de una carpeta, sí
                if impresos:
                    print()
                print(f"Dentro de {Path(args.fichero).name}: {visible(informe['nombre'])}" if not (suelto and i == 0) else f"El zip entero: {visible(informe['nombre'])}")
            impresos += 1
            mostrar_veredicto(informe["veredicto"])
            mostrar_seccion(informe)
        progreso("")
        total = sum(cuenta.values())
        if paquete and total > identificacion.A_FONDO_TODO:
            print(f"\nPaquete: {total} ficheros; " + ", ".join(f"{n} {nivel}" for nivel, n in sorted(cuenta.items())) +
                  f". Sale entero lo que tiene indicios (y los {identificacion.A_FONDO_TODO} primeros); lo demás, sin indicios. De más de {identificacion.A_FONDO_TODO} "
                  "ficheros, lo que no se ejecuta solo (texturas, sonido, datos) se mira por su huella y YARA, sin Defender, DIE, EMBER2024 ni capa.")
        if paquete and sin_abrir:
            print(f"OJO: {sin_abrir} {'fichero es' if sin_abrir == 1 else 'ficheros son'} de un repack que remAny no puede abrir (FreeArc, o su desempaquetador): lo "
                  "que instalaría no se ha mirado, así que «sin indicios» no cubre lo más importante.")
        for dentro, motivo in omitidos:
            print(visible(f"No se pudo leer {dentro}: {motivo}"))
    except analisis.ErrorAnalisis as error:  # contraseña mala o zip roto: salta antes del primer fichero, con nada impreso
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
