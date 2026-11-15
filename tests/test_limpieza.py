# Se lanza con: python tests/test_limpieza.py (sin red ni Espacio aislado; los informes reales de tu remany-datos, si están, solo se leen)
import copy
import json
import re

from remany import dinamico, limpieza
from remany.limpieza import AVISO_FINAL, SIN_ORDEN, guia


def reg(operacion, ruta, dato=""):
    return {"operacion": operacion, "proceso": "reg.exe", "ruta": ruta, "dato": dato}


def fic(operacion, ruta, proceso="muestra.exe"):
    return {"operacion": operacion, "proceso": proceso, "ruta": ruta}


def informe(procesos=(), ficheros=(), registro=(), red=()):
    return {"informe": "Noriben_x.txt", "procesos": list(procesos), "ficheros": list(ficheros), "registro": list(registro), "red": list(red)}


def paso(pasos, tecnica, texto):
    """El único paso de esa técnica cuyo «que» contiene `texto`."""
    [encontrado] = [p for p in pasos if p["tecnica"].startswith(tecnica) and texto in p["que"]]
    return encontrado


RUN = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
SERVICIOS = r"HKLM\System\CurrentControlSet\Services"
TAREAS = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
INICIO = r"%AppData%\Microsoft\Windows\Start Menu\Programs\Startup"

# 1. Cada persistencia: su técnica, su texto y su orden (con los nombres entre comillas)
pasos = guia(informe(registro=[
    reg("RegSetValue", RUN + r"\Actualiza", r"%AppData%\upd.exe"),
    reg("RegSetValue", r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce\Una", "c:\\una.exe"),
    reg("RegSetValue", r"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run\Wow", "c:\\wow.exe"),
    reg("RegSetValue", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell", "explorer.exe, c:\\malo.exe"),
    reg("RegSetValue", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit", "c:\\windows\\system32\\userinit.exe,c:\\malo.exe"),
    reg("RegSetValue", SERVICIOS + r"\MiServicio\ImagePath", r"c:\malo\svc.exe"),
    reg("RegSetValue", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\notepad.exe\Debugger", "c:\\malo.exe"),
    reg("RegSetValue", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs", "c:\\malo.dll"),
    reg("RegSetValue", TAREAS + r"\Mantenimiento\Index", "3"),
    reg("RegSetValue", r"HKCU\Software\Classes\.txt\shell\open\command\(Default)", "c:\\malo.exe %1"),
    reg("RegSetValue", r"HKCU\Software\Classes\.txt\shell\open\command\(Default)", "c:\\malo.exe %1"),  # repetido: un solo paso
], ficheros=[
    fic("CreateFile", INICIO + r"\arranque.lnk"),
    fic("CreateFile", r"%WinDir%\System32\Tasks\Mantenimiento", "svchost.exe"),  # la misma tarea que la del registro: un solo paso
]))
paso_run = paso(pasos, "T1547.001", "«Actualiza»")
assert paso_run["tecnica"] == "T1547.001 Registry Run Keys / Startup Folder"
assert "«%AppData%\\upd.exe»" in paso_run["que"] and RUN in paso_run["que"]
assert paso_run["como"] == f'En el Editor del Registro (regedit), ve a {RUN} y borra el valor «Actualiza». Comando (Símbolo del sistema, como administrador si lo pide): reg delete "{RUN}" /v "Actualiza" /f'
assert paso(pasos, "T1547.001", "«Una»")["como"].endswith('reg delete "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" /v "Una" /f')
assert paso(pasos, "T1547.001", "«Wow»")["como"].endswith('reg delete "HKLM\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run" /v "Wow" /f')
assert "Comando" not in paso(pasos, "T1547.004", "«Shell»")["como"] and "explorer.exe" in paso(pasos, "T1547.004", "«Shell»")["como"]  # restaurar a ciegas puede romper el arranque: sin orden
assert paso(pasos, "T1547.004", "«Userinit»")["tecnica"] == "T1547.004 Winlogon Helper DLL"
assert paso(pasos, "T1543.003", "MiServicio")["como"].endswith('sc delete "MiServicio"') and "c:\\malo\\svc.exe" in paso(pasos, "T1543.003", "MiServicio")["que"]
assert paso(pasos, "T1546.012", "notepad.exe")["como"].endswith('reg delete "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe" /v "Debugger" /f')
assert paso(pasos, "T1546.010", "AppInit_DLLs")["como"].endswith('/v "AppInit_DLLs" /t REG_SZ /d "" /f')
assert paso(pasos, "T1546.001", ".txt")["tecnica"] == "T1546.001 Change Default File Association" and "Comando" not in paso(pasos, "T1546.001", ".txt")["como"]
assert paso(pasos, "T1547.001", "arranque.lnk")["como"].endswith(f'del /f "{INICIO}\\arranque.lnk"')
assert paso(pasos, "T1053.005", "Mantenimiento")["como"].endswith('schtasks /delete /tn "Mantenimiento" /f')  # por el registro y por el fichero: uno solo
assert len([p for p in pasos if p["tecnica"].startswith("T1053")]) == 1
assert sum(p["tecnica"].startswith("T1547.001") for p in pasos) == 4 and len(pasos) == 11 + 1  # 11 persistencias distintas (la tarea y la asociación, una vez) y la línea final
assert pasos[-1] == {"tecnica": "", "que": "Lo que esta guía no cubre", "como": AVISO_FINAL}
assert "reinstala el sistema" in AVISO_FINAL and "no se registraron" in AVISO_FINAL

# La tarea dentro de carpetas: la ruta entera menos el valor que escribe el Programador (Id, Index, SD)
assert paso(guia(informe(registro=[reg("RegSetValue", TAREAS + r"\Microsoft\Windows\Foo\Bar\Id", "{x}")])), "T1053", "Foo")["que"] == "Tarea programada «Microsoft\\Windows\\Foo\\Bar»"

# Lo que NO es una persistencia: «Run» dentro de otro nombre, el servicio bam (lo escribe Windows con la ruta de cada programa), otros valores de un servicio...
nada = guia(informe(registro=[
    reg("RegSetValue", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarStateLastRun", "x"),
    reg("RegSetValue", SERVICIOS + r"\bam\State\UserSettings\S-1-5-21-1-2-3-504\\Device\HarddiskVolume2\Windows\System32\conhost.exe", "E1 2F"),
    reg("RegSetValue", SERVICIOS + r"\Otro\Start", "2"),
    reg("RegSetValue", SERVICIOS + r"\Otro\Parameters\ImagePath", "x"),
    reg("RegSetValue", r"HKCU\Software\RemanyPrueba\Valor", "remany"),
    reg("RegSetValue", r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunMRU\a", "x"),
]))
assert nada == [guia({})[0]] and len(nada) == 1

# Lo que la propia muestra borró después no se deja en el equipo: ni el valor, ni lo que colgaba de una clave borrada, ni el fichero
borrado = guia(informe(registro=[
    reg("RegSetValue", RUN + r"\Efimero", "c:\\a.exe"),
    reg("RegDeleteValue", RUN + r"\Efimero"),
    reg("RegSetValue", RUN + r"\Cuelga", "c:\\b.exe"),
    reg("RegDeleteKey", RUN),
    reg("RegSetValue", RUN + r"\Vuelve", "c:\\c.exe"),  # escrito DESPUÉS del borrado: sí queda
    reg("RegSetValue", RUN + r"\Cambia", "c:\\viejo.exe"),
    reg("RegSetValue", RUN + r"\Cambia", "c:\\nuevo.exe"),  # dos escrituras del mismo valor: un paso, con lo último
], ficheros=[
    fic("CreateFile", r"%Public%\temporal.exe"), fic("DeleteFile", r"%Public%\temporal.exe"),
    fic("CreateFile", r"%Public%\NO-existe.txt"), fic("DeleteFile", r"%PUBLIC%\no-EXISTE.txt"),  # Windows no distingue mayúsculas
]))
assert [p["que"] for p in borrado[:-1]] == [paso(borrado, "T1547", "«Vuelve»")["que"], paso(borrado, "T1547", "«Cambia»")["que"]]
assert "nuevo.exe" in paso(borrado, "T1547", "«Cambia»")["que"] and "viejo.exe" not in paso(borrado, "T1547", "«Cambia»")["que"]

# 2. Ficheros: ejecutables y scripts fuera de las carpetas del Espacio aislado; dentro, nada; renombrados; el resto, contado
EXTENSIONES = ("exe", "dll", "sys", "ps1", "vbs", "js", "jse", "bat", "cmd", "lnk", "hta", "scr")
dejados = guia(informe(ficheros=[
    *[fic("CreateFile", rf"%Public%\drop.{extension}") for extension in EXTENSIONES],
    fic("CreateFile", r"%Public%\MAYUS.EXE"),
    fic("CreateFile", "C:\\remany-trabajo\\muestra\\desempaquetado.exe"),  # la carpeta de la muestra: no existe en un equipo real
    fic("CreateFile", "C:\\remany-trabajo\\otra.dll"),
    fic("CreateFile", "c:\\REMANY-TRABAJO\\muestra\\y.exe"),
    fic("CreateFile", "C:\\remany\\herramientas\\python\\python.exe"),  # la de remAny
    fic("CreateFile", "C:\\remany\\resultados\\x.js"),
    fic("CreateFile", "C:\\argos-trabajo\\muestra\\desempaquetado.exe"), fic("CreateFile", "C:\\argos\\resultados\\x.js"),  # las de cuando la app se llamaba Argos (resultados ya grabados)
    fic("CreateFile", "C:\\remany-trabajo-falso\\z.exe"),  # parece, pero NO es la carpeta de la muestra
    fic("CreateFile", "C:\\remanyX\\w.exe"),
    fic("CreateFile", r"%LocalAppData%\Temp\a.tmp"), fic("RenameFile", r"%LocalAppData%\Temp\a.tmp => %LocalAppData%\Temp\a.exe"),  # renombrado a ejecutable
    fic("CreateFile", r"%LocalAppData%\Temp\b.exe"), fic("RenameFile", r"%LocalAppData%\Temp\b.exe => %LocalAppData%\Temp\b.bak"),  # y al revés: ya no es ejecutable
    fic("RenameFile", r"%WinDir%\fontcache.dat => %WinDir%\fontcache.old"),
    fic("CreateFile", r"%Public%\a.txt"), fic("CreateFile", r"%Public%\b.txt"), fic("CreateFile", r"%Public%\B.TXT"), fic("CreateFolder", r"%Public%\carpeta"),
    fic("CreateFile", r"\Device\NamedPipe\LOCAL\crashpad_1_ABC"), fic("CreateFile", r"\Device\NamedPipe\x.exe"),  # tuberías: no son ficheros del disco
]))
quedan = [p["que"] for p in dejados if p["que"].startswith(("Ejecutable", "Fichero renombrado"))]
assert quedan == [f"Ejecutable o script creado por muestra.exe: %Public%\\drop.{extension}" for extension in EXTENSIONES] + [
    "Ejecutable o script creado por muestra.exe: %Public%\\MAYUS.EXE", "Ejecutable o script creado por muestra.exe: C:\\remany-trabajo-falso\\z.exe",
    "Ejecutable o script creado por muestra.exe: C:\\remanyX\\w.exe", "Fichero renombrado por muestra.exe a ejecutable o script: %LocalAppData%\\Temp\\a.exe",
], quedan
assert paso(dejados, "", "drop.exe")["como"].endswith('del /f "%Public%\\drop.exe"') and paso(dejados, "", "C:\\remanyX")["como"].endswith('del /f "C:\\remanyX\\w.exe"')
otros = [p for p in dejados if p["que"].startswith("Otros ficheros")]
assert [p["que"] for p in otros] == ["Otros ficheros creados (ni ejecutables ni scripts): 4"], otros  # a.txt, b.txt (B.TXT es el mismo), b.bak y fontcache.old
assert "informe de Noriben (Noriben_x.txt)" in otros[0]["como"] and "Comando" not in otros[0]["como"]
sin_nombre = [p for p in guia({"ficheros": [fic("CreateFile", r"%Public%\a.txt")]}) if p["que"].startswith("Otros")][0]  # sin nombre de informe, no revienta
assert sin_nombre["como"].startswith("Lista completa en el informe de Noriben; revisa")

# 3. Lo que no se limpia a mano: inyecciones y red, sin orden
informativos = guia(informe(procesos=[
    {"pid": "7", "padre": "muestra.exe", "orden": "INYECCIÓN: hilo remoto en notepad.exe (pid 7) desde muestra.exe (pid 6), inicio 0x1"},
    {"pid": "8", "padre": "muestra.exe", "orden": "INDICIO: abrió explorer.exe (pid 8) con permiso de crear hilos (0x2)"},
    {"pid": "9", "padre": "cmd.exe", "orden": 'cmd.exe /c echo "INYECCIÓN: falso"'},  # no empieza por la marca
], red=[
    {"protocolo": "DNS", "direccion": "intento", "proceso": "m.exe", "servidor": "malo.example (A) (sin registros en la caché)"},
    {"protocolo": "DNS", "direccion": "intento", "proceso": "m.exe", "servidor": "malo.example (AAAA) (sin registros en la caché)"},
    {"protocolo": "TCP", "direccion": "intento", "proceso": "m.exe", "servidor": "203.0.113.5:443 (red inalcanzable)"},
    {"protocolo": "UDP", "direccion": "intento", "proceso": "m.exe", "servidor": "[2001:db8::1]:53 (red inalcanzable)"},
    {"protocolo": "TCP", "direccion": "Send", "proceso": "m.exe", "servidor": "2001:db8:0:0:0:0:0:2:5985"},
    # Lo del montaje no se manda bloquear (2026-11-13): el bucle local y la red falsa de la VM (la IP con la que FakeNet-NG contesta a todo salía en 5 de 20 muestras)
    {"protocolo": "TCP", "direccion": "Send", "proceso": "m.exe", "servidor": "0:0:0:0:0:0:0:1:5985"},
    {"protocolo": "TCP", "direccion": "intento", "proceso": "m.exe", "servidor": "192.0.2.123:443 (éxito)"},
    {"protocolo": "DNS", "direccion": "intento", "proceso": "m.exe", "servidor": "123.249.168.192.in-addr.arpa (PTR)"},
    {"protocolo": "TCP", "direccion": "Send", "proceso": "m.exe", "servidor": ""},
]))
assert [p["tecnica"] for p in informativos] == ["T1055 Process Injection", "T1055 Process Injection", "", ""]
assert informativos[0]["que"].startswith("INYECCIÓN: hilo remoto en notepad.exe") and informativos[1]["que"].startswith("INDICIO: abrió explorer.exe")
assert informativos[0]["como"] == limpieza.COMO_INYECCION and "Reinicia el equipo" in informativos[0]["como"]
assert informativos[2]["que"] == "La muestra intentó conectar con: malo.example, 203.0.113.5, 2001:db8::1, 2001:db8:0:0:0:0:0:2", informativos[2]["que"]
assert "Bloquea esos hosts" in informativos[2]["como"]
for p in informativos[:-1]:
    assert "Comando" not in p["como"] and not re.search(r"\b(?:reg|sc|schtasks|netsh)\b|\bdel\s+/", p["como"]), p  # nada peligroso en lo informativo («del» de «del otro proceso» no es la orden)
muchos = guia(informe(red=[{"protocolo": "DNS", "direccion": "intento", "proceso": "m.exe", "servidor": f"h{n}.example (A)"} for n in range(25)]))
assert muchos[0]["que"].endswith("h19.example y 5 más") and "h20.example" not in muchos[0]["que"]

# 4. Nombres hostiles: se ven en las palabras (con los caracteres de control escapados) pero NUNCA en una orden
HOSTILES = {
    "comillas y &": 'x" & calc & "', "porcentaje": "a%PATH%b", "tubería": "a|b", "menor": "a<b", "mayor": "a>b", "circunflejo": "a^b", "salto de línea": "a\nb",
    "retorno": "a\rb", "escape": "a\x1b[2Jb", "nulo": "a\x00b", "pestaña": "a\tb", "dólar": "a$(calc)", "comilla simple": "a'b", "invertida": "a`b", "admiración": "a!b",
    "barra de opción": "a /f /v b", "punto y coma": "a;b", "barra final": "abc\\", "recortado": "n" * dinamico.TOPE_CADENA, "bidi": "a\u202eexe.b", "ancho completo": "a\uff06b",
}
for nombre, hostil in HOSTILES.items():
    pasos = guia(informe(registro=[reg("RegSetValue", RUN + "\\" + hostil, "c:\\x.exe"), reg("RegSetValue", RUN + r"\Bueno", "c:\\y.exe")]))
    malo = [p for p in pasos if "Bueno" not in p["que"] and p["tecnica"].startswith("T1547.001")]
    assert len(malo) == 1, (nombre, pasos)  # el salto de línea no esquiva el patrón
    assert "reg delete" not in malo[0]["como"] and "Comando" not in malo[0]["como"] and malo[0]["como"].endswith(SIN_ORDEN), (nombre, malo[0])
    assert paso(pasos, "T1547.001", "«Bueno»")["como"].endswith('reg delete "' + RUN + '" /v "Bueno" /f')  # el de al lado, sí
    assert all(c.isprintable() for p in pasos for texto in p.values() for c in texto), (nombre, pasos)  # ni un carácter de control crudo en la guía
assert "a\\nb" in guia(informe(registro=[reg("RegSetValue", RUN + "\\a\nb", "c:\\x.exe")]))[0]["que"]  # escapado, no perdido
assert "a\\x1b[2Jb" in guia(informe(registro=[reg("RegSetValue", RUN + "\\a\x1b[2Jb", "c:\\x.exe")]))[0]["como"]
# ...en el dato, en las claves de servicio y de tarea, en las rutas de ficheros y en el proceso
assert guia(informe(registro=[reg("RegSetValue", RUN + r"\Ok", "c:\\x.exe\nFalso: línea")]))[0]["que"].endswith("«c:\\x.exe\\nFalso: línea» al iniciar sesión")
for hostil in ('a"b', "a&b", "a%b", "a\nb"):
    for pasos in (guia(informe(registro=[reg("RegSetValue", SERVICIOS + "\\" + hostil + r"\ImagePath", "c:\\x.exe")])),
                  guia(informe(registro=[reg("RegSetValue", TAREAS + "\\" + hostil + r"\Index", "1")])),
                  guia(informe(registro=[reg("RegSetValue", r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" + "\\" + hostil + r"\Debugger", "x")])),
                  guia(informe(ficheros=[fic("CreateFile", rf"{INICIO}\{hostil}.lnk")])),
                  guia(informe(ficheros=[fic("CreateFile", rf"%Public%\{hostil}.exe")])),
                  guia(informe(ficheros=[fic("CreateFile", rf"%Public%\a.tmp"), fic("RenameFile", rf"%Public%\a.tmp => %Public%\{hostil}.exe")])),
                  guia(informe(ficheros=[fic("CreateFile", rf"%Public%\{hostil}.exe", hostil)]))):
        assert len(pasos) == 2, (hostil, pasos)  # el paso y la línea final
        assert not re.search(r"\b(?:reg|sc|schtasks)\s+|\bdel\s+/", pasos[0]["como"]) and pasos[0]["como"].endswith(SIN_ORDEN), (hostil, pasos[0])
        assert all(c.isprintable() for texto in pasos[0].values() for c in texto), (hostil, pasos[0])
assert "reg delete" in guia(informe(registro=[reg("RegSetValue", RUN + r"\ñandú ésta (1) [x] {y}, z@#+=-_.", "c:\\x.exe")]))[0]["como"]  # nombres raros pero inofensivos: orden
# La raíz de la ruta de un fichero: una variable de Noriben o una unidad; otra cosa (o un %...% cualquiera) no se pone en una orden
for ruta in (r"%Public%\a.exe", r"C:\Users\x\a.exe", r"%ProgramFiles(x86)%\a\b.exe", r"%programfiles%\a.exe"):
    assert 'del /f "' + ruta + '"' in guia(informe(ficheros=[fic("CreateFile", ruta)]))[0]["como"], ruta
for ruta in (r"%COMSPEC%\a.exe", r"%Public%%Public%\a.exe", r"%Public% (x86)\a.exe", r"\\servidor\recurso\a.exe", r"relativo\a.exe", r"%Public%\%Public%\a.exe", "C:\\a\\..\\b.exe\\"):
    assert not any("Comando" in p["como"] for p in guia(informe(ficheros=[fic("CreateFile", ruta)]))), ruta  # ni una orden que pueda apuntar a otro sitio
# Un rename con la ruta partida o con varios separadores no inventa una orden hacia otro fichero
assert guia(informe(ficheros=[fic("RenameFile", r"%Public%\a => %Public%\b => %Public%\c.exe")]))[0]["como"].endswith(SIN_ORDEN)
# _seguro, directo
for texto in ("abc", "a b", "ñ", "{GUID-1}", "a\\b", "HKCU\\Software\\x (y)", "a" * (dinamico.TOPE_CADENA - 1)):
    assert limpieza._seguro(texto), texto
for texto in ("", "\\", "a\\", 'a"', "a&b", "a%b", "a|b", "a<b", "a>b", "a^b", "a\nb", "a\x00b", "a/b", "a'b", "a$b", "a`b", "a!b", "a;b", "a" * dinamico.TOPE_CADENA):
    assert not limpieza._seguro(texto), repr(texto)
assert limpieza._seguro(r"%AppData%\x", ruta=True) and not limpieza._seguro(r"x\y", ruta=True) and not limpieza._seguro(r"%AppData%\a%b", ruta=True)

# 5. Determinista y sin tocar el informe; solo tipos que viajan a la ventana
grande = informe(procesos=[{"pid": "1", "padre": "a", "orden": "INYECCIÓN: x"}], ficheros=[fic("CreateFile", r"%Public%\a.exe")], registro=[reg("RegSetValue", RUN + r"\A", "x")],
                 red=[{"protocolo": "DNS", "direccion": "intento", "proceso": "a", "servidor": "h.example (A)"}])
copia = copy.deepcopy(grande)
assert guia(grande) == guia(grande) and grande == copia
assert json.loads(json.dumps(guia(grande))) == guia(grande)
assert all(set(p) == {"tecnica", "que", "como"} and all(isinstance(v, str) for v in p.values()) for p in guia(grande))
assert [p["tecnica"] for p in guia(grande)] == ["T1547.001 Registry Run Keys / Startup Folder", "", "T1055 Process Injection", "", ""]  # persistencias, ficheros, inyección, red, aviso
assert guia({}) == guia(informe()) == [{"tecnica": "", "que": "Lo que esta guía no cubre", "como": AVISO_FINAL}]

# 6. Informes REALES de remany-datos (si están): la guía de lo que hizo de verdad
real = dinamico.CARPETA / "20261021-193827"  # argos-prueba.cmd: escribe %Public%\argos-prueba.txt y HKCU\Software\ArgosPrueba\Valor
if real.exists() and dinamico.informe(real):
    pasos = guia(dinamico.informe(real))
    assert [p["que"] for p in pasos] == ["Otros ficheros creados (ni ejecutables ni scripts): 1", "Lo que esta guía no cubre"], pasos
real = dinamico.CARPETA / "20261023-153614"  # argos-red-inyeccion.cmd: una inyección y cuatro intentos de red
if real.exists() and dinamico.informe(real):
    pasos = guia(dinamico.informe(real))
    assert [p["tecnica"] for p in pasos] == ["T1055 Process Injection", "", ""], pasos
    assert pasos[0]["que"].startswith("INYECCIÓN: hilo remoto en PING.EXE") and pasos[1]["que"] == "La muestra intentó conectar con: argos-prueba.example, 203.0.113.5", pasos

print("OK")
