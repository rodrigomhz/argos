"""Empaqueta remAny para usarlo en otro equipo sin instalar nada (hito 8).

Hace una carpeta con el Python embebible oficial de python.org (el mismo 3.12.10, con su huella, que «remany actualiza» ya baja para el invitado), remAny
y sus librerías instaladas dentro y dos lanzadores, y su zip. Se ejecuta con el Python del venv de desarrollo:

    python empaquetar.py            hace la carpeta y el zip
    python empaquetar.py --probar   prueba la carpeta ya hecha en un Espacio aislado nuevo (un Windows limpio)
    python empaquetar.py --solo-codigo   sin red: en la carpeta ya hecha, solo el código nuevo de remAny (si las librerías no han cambiado) y el zip

Lo deja en %USERPROFILE%\\remany-datos\\empaquetado\\, fuera de Nextcloud: pesa cientos de MB. Las librerías salen de PyPI con las versiones exactas del venv
(pip freeze como restricciones): se empaqueta lo que se ha probado. Por qué no PyInstaller: un .exe nuevo y sin firma es justo lo que Defender y SmartScreen
miran con lupa (en el hito 4, Defender borró el .exe de capa hecho con PyInstaller), y python.exe y pythonw.exe van firmados por la Python Software Foundation.
"""
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from remany import DATOS, __version__, actualiza, dinamico

SALIDA = DATOS / "empaquetado"
PRUEBA_MAXIMO = 900  # s; medido el 2026-11-04: fin.txt de 5 a 7 min después del inicio de sesión (el estático de cmd.exe, con capa, se lleva de 4 a 5)
# Lo que corre dentro del Espacio aislado: sin red no se puede «Actualizar», así que los datos de este equipo van en solo lectura. cmd.exe porque en el
# Espacio aislado no hay notepad.exe. La captura de la ventana la hace PowerShell desde dentro
PRUEBA = r"""@echo off
set S=C:\salida
dir /b C:\Windows\System32\msvcp140*.dll C:\Windows\System32\vcomp140.dll > %S%\00-runtime-vc.txt 2>&1
call C:\remAny\remany.cmd --version > %S%\01-version.txt 2>&1
call C:\remAny\remany.cmd identifica C:\Windows\System32\cmd.exe --sin-red > %S%\02-identifica.txt 2>&1
call C:\remAny\remany.cmd estatico C:\Windows\System32\cmd.exe --sin-red > %S%\03-estatico.txt 2>&1
call C:\remAny\remany.cmd recompone C:\Windows\System32\cmd.exe --sin-red > %S%\06-recompone-exe.txt 2>&1
C:\remAny\python\python.exe -I -c "open(r'%TEMP%\p.pdf','wb').write(b'%%PDF-1.4\n1 0 obj<</Type/Catalog/OpenAction<</S/JavaScript/JS(app.alert(1))>>>>endobj\ntrailer<</Root 1 0 R>>\n%%%%EOF\n')"
call C:\remAny\remany.cmd recompone %TEMP%\p.pdf --sin-red > %S%\07-recompone-pdf.txt 2>&1
start "" C:\remAny\remany-ventana.cmd
ping -n 41 127.0.0.1 > nul
tasklist /fi "imagename eq pythonw.exe" > %S%\04-ventana.txt 2>&1
powershell -NoProfile -Command "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $i=New-Object System.Drawing.Bitmap $b.Width,$b.Height; $g=[System.Drawing.Graphics]::FromImage($i); $g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size); $i.Save('C:\salida\05-ventana.png')" > nul 2>&1
echo fin > %S%\fin.txt
shutdown /s /t 0
"""
# Del runtime de Visual C++, lo que piden las librerías y el embebible no trae (ya lleva vcruntime140 y vcruntime140_1): LightGBM, msvcp140 y vcomp140
# (OpenMP); onnxruntime (de magika), msvcp140 y msvcp140_1. Un Windows recién instalado no los tiene, y Microsoft admite copiarlos junto al programa
# («app-local»): salen del System32 de este equipo
RUNTIME_VC = ("msvcp140.dll", "msvcp140_1.dll", "vcomp140.dll")
# pythonw: sin consola. -I: ni el PYTHONPATH ni el site del usuario de ese equipo se cuelan
LANZADORES = {
    "remany-ventana.cmd": '@start "" "%~dp0python\\pythonw.exe" -I -c "from remany.ventana import main; main()"',
    "remany.cmd": '@"%~dp0python\\python.exe" -I -m remany %*',
}
LEEME = """remAny {version}, para usar sin instalar nada

Para abrirlo
- La ventana: doble clic en remany-ventana.cmd. Si Windows avisa de que no puede comprobar quién lo publica, pulsa «Ejecutar»: es un lanzador de texto
  (ábrelo con el Bloc de notas y lo verás) que abre el Python de la carpeta python, firmado por la Python Software Foundation.
- En una terminal: remany.cmd --help, con las mismas órdenes que «remany».

La primera vez
- Pulsa «Actualizar» en la ventana (o remany.cmd actualiza): baja las reglas, las listas, las herramientas y el modelo a %USERPROFILE%\\remany-datos.
  Sin eso, el informe dice qué no se pudo comprobar.
- Las claves de abuse.ch y VirusTotal van en las variables de entorno REMANY_ABUSECH_KEY y REMANY_VT_KEY; sin ellas, esos servicios no se consultan y el
  informe lo dice.

Qué necesita
- Windows 10 u 11 de 64 bits con WebView2, que Windows 11 ya trae.
- Para el análisis dinámico: VMware Workstation y remany.cmd vm crear, o Windows 11 Pro, Enterprise o Education con el Espacio aislado activado.

Qué lleva dentro
- python: el Python embebible {python} de python.org con remAny y sus librerías (cada una con su licencia en su carpeta .dist-info) y tres ficheros del
  runtime de Visual C++ (msvcp140, msvcp140_1 y vcomp140), que Microsoft permite copiar junto al programa.
"""


def construir():
    if sys.version_info[:2] != tuple(int(x) for x in actualiza.PYTHON_VERSION.split(".")[:2]):
        sys.exit(f"Ejecútalo con Python {actualiza.PYTHON_VERSION}, el del embebible: las librerías compiladas son de esa versión")
    carpeta = SALIDA / "remAny"
    if carpeta.exists():
        shutil.rmtree(carpeta)  # la de una vez anterior: se rehace entera
    python = carpeta / "python"
    sitio = python / "Lib" / "site-packages"
    with tempfile.TemporaryDirectory() as temporal:
        temporal = Path(temporal)
        print(f"Python embebible {actualiza.PYTHON_VERSION}...", flush=True)
        actualiza.descargar(actualiza.URL_PYTHON, temporal / "python.zip", actualiza.TAMANO_PYTHON, actualiza.SHA256_PYTHON)
        actualiza.descomprimir(temporal / "python.zip", python)
        congelado = subprocess.run([sys.executable, "-m", "pip", "freeze", "--exclude-editable"], capture_output=True, text=True, check=True).stdout
        # Lo instalado por URL (thrember, si el venv lleva el extra «evaluacion») se salta: pip no admite URL en las restricciones, y al paquete no va
        (temporal / "restricciones.txt").write_text("".join(f"{linea}\n" for linea in congelado.splitlines() if "==" in linea and " @ " not in linea))
        print("remAny y sus librerías...", flush=True)
        subprocess.run([sys.executable, "-m", "pip", "install", "--target", str(sitio), "--constraint", str(temporal / "restricciones.txt"), "--no-compile",
                        "--no-warn-script-location", "--disable-pip-version-check", str(Path(__file__).parent)], check=True)
    _acabar(carpeta)


def _nombre(distribucion):
    return re.sub(r"[-_.]+", "-", distribucion.metadata["Name"]).lower()


def solo_codigo():
    """Sin red (2026-11-26): en la carpeta ya hecha cambia solo el código de remAny, si sus librerías siguen en la versión del venv (lo probado), y rehace el zip."""
    carpeta = SALIDA / "remAny"
    sitio = carpeta / "python" / "Lib" / "site-packages"
    if not (sitio / "remany").is_dir():
        sys.exit(f"No hay paquete hecho en {carpeta}: python empaquetar.py")
    venv = {_nombre(d): d.version for d in importlib.metadata.distributions()} | {"remany": __version__}
    distintas = [f"{n} {d.version} (en el venv: {venv.get(n, 'no está')})" for d in importlib.metadata.distributions(path=[str(sitio)])
                 if venv.get(n := _nombre(d)) != d.version and n not in ("pip", "setuptools", "wheel", "remany")]  # pip...: pip freeze no los da; remany: es lo que se cambia
    if distintas:
        sys.exit("Las librerías han cambiado desde el último paquete: rehazlo entero (python empaquetar.py). " + "; ".join(distintas))
    for info in sitio.glob("remany-*.dist-info"):  # la versión de remAny va con su código (2026-11-29, la 1.0.0): su .dist-info pasa a la nueva
        metadatos = info / "METADATA"
        metadatos.write_text(re.sub(r"(?m)^Version: .*$", f"Version: {__version__}", metadatos.read_text(encoding="utf-8")), encoding="utf-8")
        if info.name != f"remany-{__version__}.dist-info":
            info.rename(sitio / f"remany-{__version__}.dist-info")
    shutil.rmtree(sitio / "remany")
    # ponytail: copia la carpeta remany entera, no la lista de package-data de pyproject.toml (hoy son los mismos ficheros); un fichero suelto que no deba ir, iría
    shutil.copytree(Path(__file__).parent / "remany", sitio / "remany", ignore=shutil.ignore_patterns("__pycache__"))
    _acabar(carpeta)


def _acabar(carpeta):
    """Lo que va tras instalar: fuera lo que lleva rutas de este equipo, compilado, el ._pth, el runtime de Visual C++, los lanzadores, el LEEME y el zip."""
    python = carpeta / "python"
    sitio = python / "Lib" / "site-packages"
    for ordenes in ("bin", "Scripts"):  # los .exe de órdenes que crea pip llevan la ruta del Python de ESTE equipo: allí no valen
        shutil.rmtree(sitio / ordenes, ignore_errors=True)
    # Nada con rutas de este equipo: direct_url.json apunta a la carpeta del código, y los .pyc guardan la ruta donde se compilaron (se compilan aquí,
    # para que el otro equipo no tenga que hacerlo al arrancar, pero con la ruta relativa al paquete)
    for origen in sitio.glob("*.dist-info/direct_url.json"):
        if '"file:' in origen.read_text():
            origen.unlink()
    # -W: los SyntaxWarning de código ajeno (los tests de vivisect) son ruido; pip tampoco los enseña
    subprocess.run([sys.executable, "-W", "ignore::SyntaxWarning", "-m", "compileall", "-q", "-j", "0", "-s", str(carpeta), "-p", "remAny", str(sitio)], check=True)
    pth = next(python.glob("python3*._pth"))
    texto = pth.read_text()
    if "#import site" in texto:
        pth.write_text(texto.replace("#import site", "Lib\\site-packages\nimport site"))  # que vea site-packages y lea sus .pth
    elif "Lib\\site-packages\nimport site" not in texto:  # con --solo-codigo ya viene cambiado
        sys.exit(f"{pth.name} no es como se esperaba: {texto!r}")
    for dll in RUNTIME_VC:
        shutil.copy2(Path(os.environ["SystemRoot"]) / "System32" / dll, python / dll)
    for nombre, orden in LANZADORES.items():
        (carpeta / nombre).write_bytes(orden.encode("ascii") + b"\r\n")
    (carpeta / "LEEME.txt").write_bytes(LEEME.format(version=__version__, python=actualiza.PYTHON_VERSION).replace("\n", "\r\n").encode("utf-8"))
    archivo = Path(shutil.make_archive(str(SALIDA / f"remAny-{__version__}"), "zip", SALIDA, "remAny"))
    tamano = sum(f.stat().st_size for f in carpeta.rglob("*") if f.is_file())
    print(f"Hecho: {carpeta} ({actualiza.mb(tamano)}) y {archivo} ({actualiza.mb(archivo.stat().st_size)})")


def wsb(*args, espera=180):
    """(código, salida) de «wsb <args>». A un fichero y no a una tubería: «wsb connect» deja la ventana del Espacio aislado con las tuberías abiertas."""
    with tempfile.TemporaryFile() as salida:
        codigo = subprocess.run(["wsb", *args], stdin=subprocess.DEVNULL, stdout=salida, stderr=subprocess.STDOUT, timeout=espera).returncode
        salida.seek(0)
        return codigo, salida.read().decode("utf-8", errors="replace")


def leer(fichero):
    """remAny escribe en UTF-8; dir y tasklist, en la página de códigos de la consola."""
    try:
        return fichero.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return fichero.read_text(encoding="oem")


def probar():
    """Prueba la carpeta ya hecha en un Espacio aislado nuevo: un Windows limpio, sin Python, sin el runtime de Visual C++ y sin red, con la carpeta y los
    datos de este equipo (reglas, modelos, herramientas y listas) en solo lectura. No para el Espacio aislado: la prueba lo apaga desde dentro al acabar."""
    carpeta = SALIDA / "remAny"
    if not carpeta.is_dir():
        sys.exit(f"No hay paquete en {carpeta}: hazlo antes con «python empaquetar.py»")
    if not shutil.which("wsb"):
        sys.exit("Hace falta el Espacio aislado de Windows (la orden wsb, de Windows 11 24H2 o posterior)")
    prueba = SALIDA / f"prueba-{datetime.now():%Y%m%d-%H%M%S}"
    entrada, salida = prueba / "entrada", prueba / "salida"
    entrada.mkdir(parents=True)
    salida.mkdir()
    (entrada / "prueba.cmd").write_bytes(PRUEBA.replace("\n", "\r\n").encode("ascii"))
    raiz = ET.Element("Configuration")  # como dinamico.configuracion(): sin red, portapapeles, impresoras, audio, vídeo ni GPU
    for nombre, valor in (("VGpu", "Disable"), ("Networking", "Disable"), ("AudioInput", "Disable"), ("VideoInput", "Disable"), ("ProtectedClient", "Enable"),
                          ("PrinterRedirection", "Disable"), ("ClipboardRedirection", "Disable"), ("MemoryInMB", "4096")):
        ET.SubElement(raiz, nombre).text = valor
    carpetas = ET.SubElement(raiz, "MappedFolders")
    datos = r"C:\Users\WDAGUtilityAccount\remany-datos"  # el %USERPROFILE% del Espacio aislado
    for anfitrion, invitado, solo_lectura in ((carpeta, r"C:\remAny", True), (entrada, r"C:\prueba", True), (salida, r"C:\salida", False),
                                              *((DATOS / parte, rf"{datos}\{parte}", True) for parte in ("reglas", "modelos", "herramientas", "listas"))):
        mapeada = ET.SubElement(carpetas, "MappedFolder")
        ET.SubElement(mapeada, "HostFolder").text = str(anfitrion)
        ET.SubElement(mapeada, "SandboxFolder").text = invitado
        ET.SubElement(mapeada, "ReadOnly").text = "true" if solo_lectura else "false"
    ET.SubElement(ET.SubElement(raiz, "LogonCommand"), "Command").text = r"cmd.exe /c C:\prueba\prueba.cmd"
    codigo, texto = wsb("start", "--raw", "-c", ET.tostring(raiz, encoding="unicode"))
    if codigo != 0:
        sys.exit(f"wsb start falló: {texto.strip()}")
    id_ = json.loads(texto)["Id"]
    wsb("connect", "--id", id_, "--raw", espera=60)  # sin conexión no hay inicio de sesión, y sin él no corre prueba.cmd
    print(f"Espacio aislado {id_} en marcha; la prueba tarda de 5 a 7 min...", flush=True)
    inicio = time.monotonic()
    while not (salida / "fin.txt").exists():
        if time.monotonic() - inicio > PRUEBA_MAXIMO:
            wsb("stop", "--id", id_)
            dinamico._cerrar_ventana(id_)
            sys.exit(f"La prueba no acabó en {PRUEBA_MAXIMO} s y se ha parado el Espacio aislado; lo que dejó está en {salida}")
        time.sleep(5)
    for fichero in sorted(salida.glob("0*.txt")):
        print(f"=== {fichero.name}\n{leer(fichero).strip()}")
    for _ in range(24):  # prueba.cmd lo apaga al acabar: se espera hasta 2 min a que desaparezca
        if id_ not in wsb("list", "--raw")[1]:
            break
        time.sleep(5)
    else:  # medido el 2026-11-04: si el equipo se suspende, la sesión queda desconectada, la captura sale en blanco y el apagado de dentro no llega
        wsb("stop", "--id", id_)
    # Su ventana (la de «wsb connect») no se cierra sola: se queda con «El entorno remoto se está cerrando» hasta que alguien pulse «Cerrar»
    dinamico._cerrar_ventana(id_)
    cerrado = "sí" if id_ not in wsb("list", "--raw")[1] else f"NO: páralo con «wsb stop --id {id_}»"
    print(f"Espacio aislado cerrado: {cerrado}. Todo en {salida}; la ventana, en 05-ventana.png")


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--probar"], ["--solo-codigo"]):
        sys.exit(__doc__)
    {"--probar": probar, "--solo-codigo": solo_codigo}.get(sys.argv[1] if sys.argv[1:] else None, construir)()
