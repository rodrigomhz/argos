"""Guía de limpieza (hito 6): qué persistencias y ficheros dejaría la muestra en un equipo REAL y cómo quitarlos a mano.

remAny NUNCA limpia nada por su cuenta: este módulo solo devuelve texto. El Espacio aislado se tira entero al terminar; la guía es para quien ejecutó la muestra
en su equipo de verdad. Parte del dict de dinamico.informe(), que en buena parte lo escribió la propia muestra (rutas, nombres y datos): es dato NO fiable.
Por eso una orden de consola solo se sugiere si todo lo que lleva es de un juego corto de caracteres (ver _seguro); si no, solo la instrucción en palabras.
"""
import ntpath
import re

from remany import dinamico

# Lo que se puede lanzar (o lanza a otro: .lnk, .hta) y la muestra deja en el disco
EJECUTABLES = frozenset((".exe", ".dll", ".sys", ".ps1", ".vbs", ".js", ".jse", ".bat", ".cmd", ".lnk", ".hta", ".scr"))
# Las carpetas de DENTRO del Espacio aislado (la de la muestra y la de remAny, y sus nombres de cuando la app se llamaba Argos, que llevan los resultados ya grabados):
# en un equipo real no existen. Con la barra final: «C:\remany-trabajo-x» no es de remAny
CARPETAS_DE_REMANY = tuple(carpeta.lower() + "\\" for carpeta in (
    dinamico.INVITADO_TRABAJO, ntpath.dirname(dinamico.INVITADO_ENTRADA), dinamico.INVITADO_TRABAJO_ANTES, dinamico.INVITADO_RAIZ_ANTES))
MARCAS_DE_INYECCION = ("INYECCIÓN: ", "INDICIO: ")  # con lo que empieza la orden de los procesos que añade dinamico.informe() con ETW
TOPE_HOSTS = 20  # hosts que se nombran en el paso de la red
# Las variables que Noriben pone en las rutas (generalize_vars_init); cmd.exe las expande solo, así que una ruta que empieza por una vale en una orden
VARIABLES = "|".join(map(re.escape, (
    "AllUsersProfile", "LocalAppData", "AppData", "CommonProgramFiles", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "Public", "Temp", "UserProfile", "WinDir",
)))
RAIZ_DE_RUTA = re.compile(rf"(?:%(?:{VARIABLES})%|[A-Za-z]:)\\", re.I)  # cmd expande las variables sin mirar mayúsculas
# Lo único que puede llevar un nombre dentro de las comillas de una orden: letras (de cualquier idioma), cifras, espacio y . , @ # + = ( ) { } [ ] \ -
# Quedan fuera las comillas, % (se expande), & | < > ^ ! $ ` (los usan cmd y PowerShell), / (opciones), los saltos de línea y todo carácter de control
NOMBRE_SEGURO = re.compile(r"[\w .,@#+=(){}\[\]\\-]+")

SIN_ORDEN = "No se sugiere ningún comando: el nombre lleva caracteres que podrían alterar la orden en la consola; hazlo a mano como se indica."
COMO_INYECCION = "No hay nada que borrar a mano: el código inyectado solo vive en la memoria del otro proceso. Reinicia el equipo."
COMO_RED = ("No hay nada que borrar en tu equipo por esto. Bloquea esos hosts en el cortafuegos o en el DNS de tu red y vigila si algún equipo vuelve a contactarlos.")
AVISO_FINAL = "La guía sale de lo que vio el análisis; una muestra puede hacer cosas que no se registraron. Ante la duda, reinstala el sistema."

# Cada regla: (patrón sobre la ruta, técnica de MITRE ATT&CK, qué es, cómo se quita a mano, orden para copiar o None). Los patrones se aplican enteros (fullmatch), sin mirar
# mayúsculas y con el punto también para el salto de línea (un nombre hostil no los esquiva). Sus grupos con nombre (clave, valor, x) y {ruta}, {dato}, {proceso} rellenan los textos.
# La orden va con el valor entre comillas y SOLO se da si todo lo que lleva es seguro. Si una regla no tiene orden es porque restaurar a ciegas puede romper algo
# ponytail: solo HKCU, HKLM y Wow6432Node (no HKU\<sid> ni otros perfiles). Y las tareas y los servicios los crean schtasks.exe y sc.exe pero los escribe otro proceso (el Programador
# de tareas, services.exe), fuera del árbol de la muestra: solo salen si la propia muestra escribió ahí. Mejorar: leer también «schtasks /create» y «sc create» de los procesos
TAREA = (
    "T1053.005 Scheduled Task",
    "Tarea programada «{x}»",
    "Abre el Programador de tareas (taskschd.msc), busca «{x}», mira qué programa lanza y, si la creó la muestra, bórrala.",
    'schtasks /delete /tn "{x}" /f',
)
PERSISTENCIAS_REGISTRO = tuple((re.compile(patron, re.I | re.S), *resto) for patron, *resto in (
    (r"(?P<clave>HK(?:CU|LM)\\Software\\(?:Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once|Services(?:Once)?)?)\\(?P<valor>.+)",
     "T1547.001 Registry Run Keys / Startup Folder",
     "Arranque automático: el valor «{valor}» de {clave} lanza «{dato}» al iniciar sesión",
     "En el Editor del Registro (regedit), ve a {clave} y borra el valor «{valor}».",
     'reg delete "{clave}" /v "{valor}" /f'),
    (r"(?P<clave>HK(?:CU|LM)\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon)\\(?P<valor>Shell|Userinit)",
     "T1547.004 Winlogon Helper DLL",
     "Winlogon: el valor «{valor}» de {clave} ahora es «{dato}» y Windows lo ejecuta al iniciar sesión",
     r"En el Editor del Registro (regedit), ve a {clave} y devuelve «{valor}» a su valor normal: «explorer.exe» en Shell y «C:\Windows\system32\userinit.exe,» en Userinit "
     "(en HKCU no debería existir: bórralo).",
     None),
    (r"(?P<clave>HKLM\\System\\(?:CurrentControlSet|ControlSet[0-9]{3})\\Services\\(?P<x>[^\\]+))\\ImagePath",
     "T1543.003 Windows Service",
     "Servicio «{x}» que ejecuta «{dato}»",
     "Abre services.msc (o el Editor del Registro, en {clave}) y comprueba que «{x}» no es un servicio tuyo y que su programa es el de la muestra; si lo es, "
     "detén el servicio, bórralo y reinicia.",
     'sc delete "{x}"'),
    (r"(?P<clave>HKLM\\Software\\(?:Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\(?P<x>[^\\]+))\\(?P<valor>Debugger)",
     "T1546.012 Image File Execution Options Injection",
     "Cada vez que se abra «{x}», Windows lanzará «{dato}» en su lugar (valor Debugger)",
     "En el Editor del Registro (regedit), ve a {clave} y borra el valor «{valor}».",
     'reg delete "{clave}" /v "{valor}" /f'),
    (r"(?P<clave>HKLM\\Software\\(?:Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Windows)\\(?P<valor>AppInit_DLLs)",
     "T1546.010 AppInit DLLs",
     "AppInit_DLLs carga «{dato}» en los programas que usan user32.dll",
     "En el Editor del Registro (regedit), ve a {clave} y deja vacío el valor «{valor}» (vacío es lo normal).",
     'reg add "{clave}" /v "{valor}" /t REG_SZ /d "" /f'),
    (r"(?P<clave>(?:HKCU\\Software\\Classes|HKLM\\Software\\Classes|HKCR)\\(?P<x>[^\\]+)\\shell\\open\\command)(?:\\\(Default\))?",
     "T1546.001 Change Default File Association",
     "Al abrir «{x}» Windows ejecutará «{dato}» (shell\\open\\command)",
     "En el Editor del Registro (regedit), ve a {clave}: si la asociación no existía antes de ejecutar la muestra, borra esa clave; si existía, "
     "restaura su valor (Predeterminado) al programa que le corresponde.",
     None),
    (r"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\(?P<x>.+?)(?:\\(?:Id|Index|SD))?", *TAREA),
))
PERSISTENCIAS_FICHEROS = tuple((re.compile(patron, re.I | re.S), *resto) for patron, *resto in (
    (r".*\\Start Menu\\Programs\\Startup\\(?P<x>.+)",
     "T1547.001 Registry Run Keys / Startup Folder",
     "Fichero «{x}» en la carpeta Inicio: se ejecuta al iniciar sesión",
     "Borra el fichero {ruta}.",
     'del /f "{ruta}"'),
    (r"(?:%WinDir%|[A-Za-z]:\\Windows)\\System32\\Tasks\\(?P<x>.+)", *TAREA),
))
# Un ejecutable o script que la muestra creó (o al que renombró un fichero) fuera de las carpetas del Espacio aislado
FICHERO_CREADO = (None, "", "Ejecutable o script creado por {proceso}: {ruta}",
                  "Borra el fichero {ruta}; si quieres analizarlo antes, cópialo a un sitio seguro sin abrirlo.", 'del /f "{ruta}"')
FICHERO_RENOMBRADO = (None, "", "Fichero renombrado por {proceso} a ejecutable o script: {ruta}",
                      "Borra el fichero {ruta}; si quieres analizarlo antes, cópialo a un sitio seguro sin abrirlo.", 'del /f "{ruta}"')


def _visible(texto):
    """El texto con los caracteres de control escapados («\\n», «\\x1b»): un nombre hostil no puede fingir una línea de la guía ni tocar la terminal.
    Es lo mismo que visible() de __main__, que no se importa: __main__ importa este módulo."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in texto)


def _seguro(texto, ruta=False):
    """¿Puede `texto`, entre comillas, ir en una orden de consola sin cambiarla? Con ruta=True, una ruta absoluta (C:\\ o una variable de Noriben, que cmd expande)."""
    if len(texto) >= dinamico.TOPE_CADENA:  # informe() lo recortó: la orden apuntaría a otro nombre
        return False
    if ruta:
        raiz = RAIZ_DE_RUTA.match(texto)
        texto = texto[raiz.end():] if raiz else ""
    return NOMBRE_SEGURO.fullmatch(texto) is not None and not texto.endswith("\\")  # una barra antes de la comilla final la escapa


def _paso(regla, grupos, ruta, dato, proceso):
    """El paso de limpieza de `regla` con los grupos de su patrón. La orden solo si TODO lo que lleva es seguro (se comprueba con el texto crudo, antes de escapar)."""
    _, tecnica, que, como, orden = regla
    textos = {**grupos, "ruta": ruta, "dato": dato, "proceso": proceso}
    visibles = {nombre: _visible(texto) for nombre, texto in textos.items()}
    como = como.format(**visibles)
    if orden:
        if all(_seguro(textos[nombre], ruta=nombre == "ruta") for nombre in re.findall(r"{(\w+)}", orden)):
            como += f" Comando (Símbolo del sistema, como administrador si lo pide): {orden.format(**textos)}"
        else:
            como += " " + SIN_ORDEN
    return {"tecnica": tecnica, "que": que.format(**visibles), "como": como}


def _persistencias_registro(registro):
    """Los pasos de las persistencias que quedan en el registro: lo que la muestra escribió y no borró después (Noriben da los eventos en orden)."""
    vivos = {}  # ruta en minúsculas → (ruta, dato)
    for evento in registro:
        ruta, minusculas = evento["ruta"], evento["ruta"].lower()
        if evento["operacion"] in ("RegSetValue", "RegCreateKey"):
            vivos[minusculas] = (ruta, evento["dato"])
        elif evento["operacion"] == "RegDeleteValue":
            vivos.pop(minusculas, None)
        elif evento["operacion"] == "RegDeleteKey":  # y todo lo que colgaba de esa clave
            for otra in [otra for otra in vivos if otra == minusculas or otra.startswith(minusculas + "\\")]:
                del vivos[otra]
    for ruta, dato in vivos.values():
        for regla in PERSISTENCIAS_REGISTRO:
            cuadra = regla[0].fullmatch(ruta)
            if cuadra:
                yield _paso(regla, cuadra.groupdict(), ruta, dato, "")
                break


def _ficheros_dejados(ficheros):
    """(ruta, proceso, ¿renombrado?) de cada fichero que la muestra creó (o al que renombró otro) y no borró después."""
    vivos = {}  # ruta en minúsculas → (ruta, proceso, renombrado)
    for evento in ficheros:
        ruta, operacion = evento["ruta"], evento["operacion"]
        if operacion == "RenameFile" and ruta.count(" => ") == 1:  # «origen => destino»: un nombre de Windows no puede llevar «>»; con más de uno, el evento es ambiguo y la ruta entera no es segura para una orden
            origen, _, ruta = ruta.partition(" => ")
            vivos.pop(origen.lower(), None)
        if operacion in ("CreateFile", "RenameFile") and not ruta.lower().startswith("\\device\\"):  # \Device\NamedPipe\... no es un fichero del disco
            vivos[ruta.lower()] = (ruta, evento["proceso"], operacion == "RenameFile")
        elif operacion == "DeleteFile":
            vivos.pop(ruta.lower(), None)
    return list(vivos.values())


def _hosts(red):
    """Los nombres e IP (sin repetir y en orden) de los intentos de red de la muestra: «203.0.113.5:443 (red inalcanzable)» → 203.0.113.5; las consultas DNS ya traen el nombre."""
    hosts = []
    for intento in red:
        palabras = intento["servidor"].split()
        if palabras:
            host = palabras[0] if intento["protocolo"] == "DNS" else dinamico._ip(palabras[0])
            # Sin lo del montaje: la IP con la que FakeNet-NG contesta a todo salía en 5 de las 20 muestras de la evaluación como host que bloquear (2026-11-13)
            if host not in hosts and not dinamico.ruido_del_montaje(host):
                hosts.append(host)
    return hosts


def guia(informe):
    """La guía de limpieza a partir de lo que devolvió dinamico.informe(): una lista de {"tecnica": "T1547.001 …" o "", "que": texto, "como": instrucción manual}.

    Sin repetir y en un orden estable: persistencias (registro, luego ficheros), ejecutables y scripts que deja la muestra, cuántos ficheros más creó, inyecciones,
    intentos de red y, siempre la última, AVISO_FINAL. Solo texto: remAny no ejecuta nada de esto. Los nombres que vienen de la muestra van con los caracteres de control escapados.
    """
    pasos = list(_persistencias_registro(informe.get("registro", ())))
    dejados, otros = [], 0
    for ruta, proceso, renombrado in _ficheros_dejados(informe.get("ficheros", ())):
        if ruta.lower().startswith(CARPETAS_DE_REMANY):
            continue
        for regla in PERSISTENCIAS_FICHEROS:
            cuadra = regla[0].fullmatch(ruta)
            if cuadra:
                pasos.append(_paso(regla, cuadra.groupdict(), ruta, "", proceso))
                break
        else:  # sin break: no es una persistencia conocida
            if ntpath.splitext(ruta)[1].lower() in EJECUTABLES:
                dejados.append(_paso(FICHERO_RENOMBRADO if renombrado else FICHERO_CREADO, {}, ruta, "", proceso))
            else:
                otros += 1
    pasos += dejados
    if otros:
        nombre = informe.get("informe")
        pasos.append({"tecnica": "", "que": f"Otros ficheros creados (ni ejecutables ni scripts): {otros}",
                      "como": f"Lista completa en el informe de Noriben{f' ({_visible(nombre)})' if nombre else ''}; revisa las rutas y borra a mano las que no reconozcas."})
    pasos += [{"tecnica": "T1055 Process Injection", "que": _visible(proceso["orden"]), "como": COMO_INYECCION}
              for proceso in informe.get("procesos", ()) if proceso["orden"].startswith(MARCAS_DE_INYECCION)]
    hosts = _hosts(informe.get("red", ()))
    if hosts:
        mas = f" y {len(hosts) - TOPE_HOSTS} más" if len(hosts) > TOPE_HOSTS else ""
        pasos.append({"tecnica": "", "que": "La muestra intentó conectar con: " + _visible(", ".join(hosts[:TOPE_HOSTS])) + mas, "como": COMO_RED})
    sin_repetir = {(paso["tecnica"], paso["que"], paso["como"]): paso for paso in pasos}  # la misma tarea por fichero y por registro, p. ej.
    return [*sin_repetir.values(), {"tecnica": "", "que": "Lo que esta guía no cubre", "como": AVISO_FINAL}]
