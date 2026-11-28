# Se lanza con: python tests/test_dinamico.py (no abre ningún Espacio aislado ni usa la red, y no toca tu remany-datos: wsb, las descargas y Noriben son falsos)
import atexit
import contextlib
import functools
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path
from subprocess import CalledProcessError
from xml.etree import ElementTree as ET

import pyzipper

from remany import __main__ as principal
from remany import actualiza, dinamico, estatico, herramientas
from remany.actualiza import Pendiente

principal.migrar_datos = lambda: None  # la migración de la carpeta de datos es otro asunto (test_migracion): este test no mueve la tuya
tmp = Path(tempfile.mkdtemp(prefix="remany-test-dinamico-"))
atexit.register(shutil.rmtree, tmp, ignore_errors=True)  # se borra aunque el test falle
ID = "30f2e31d-88b0-43f9-8ad4-296d95574c79"

# 1. La configuración del Espacio aislado: sin red ni nada que lo conecte con el anfitrión, y las carpetas en solo lectura menos resultados
herr, ent, res = tmp / "herr", tmp / "ent", tmp / "res"
raiz = ET.fromstring(dinamico.configuracion(herr, ent, res))
assert raiz.findtext("Networking") == "Disable"
for etiqueta in ("VGpu", "AudioInput", "VideoInput", "PrinterRedirection", "ClipboardRedirection"):
    assert raiz.findtext(etiqueta) == "Disable", etiqueta
assert raiz.findtext("ProtectedClient") == "Enable"
carpetas = {c.findtext("HostFolder"): (c.findtext("SandboxFolder"), c.findtext("ReadOnly")) for c in raiz.iter("MappedFolder")}
assert carpetas == {
    str(herr): (r"C:\remany\herramientas", "true"), str(ent): (r"C:\remany\entrada", "true"), str(res): (r"C:\remany\resultados", "false"),
}, carpetas
assert [c.findtext("ReadOnly") for c in raiz.iter("MappedFolder")].count("false") == 1  # solo resultados se puede escribir
assert raiz.findtext("LogonCommand/Command") == dinamico.COMANDO_INVITADO and "analiza.py" in dinamico.COMANDO_INVITADO

# 2. Rutas con caracteres raros: el XML sigue siendo válido, la ruta sale idéntica y ninguna cierra una etiqueta ni añade otra carpeta
raras = [
    Path(r"C:\Users\Raúl & Ñoño\<datos>\remany"),
    Path(r"C:\x]]>&amp;&lt;\'comillas\"dobles\""),
    Path(r"C:\</HostFolder></MappedFolder><MappedFolder><HostFolder>C:\Users\usuario"),  # intento de añadir una carpeta propia
    Path(r"C:\</ReadOnly><ReadOnly>false"),
]
for rara in raras:
    raiz = ET.fromstring(dinamico.configuracion(rara, rara, tmp / "res"))
    assert len(list(raiz.iter("MappedFolder"))) == 3, rara
    assert [c.findtext("HostFolder") for c in raiz.iter("MappedFolder")] == [str(rara), str(rara), str(tmp / "res")], rara
    assert [c.findtext("ReadOnly") for c in raiz.iter("MappedFolder")] == ["true", "true", "false"], rara

# 3. La carpeta de resultados es nueva y vacía en cada análisis, aunque haya dos en el mismo segundo y aunque ya exista una con ficheros
dinamico.CARPETA = tmp / "dinamico"


class Fijo:
    @staticmethod
    def now():
        return datetime(2026, 10, 21, 19, 0, 0)


datetime_real = dinamico.datetime
dinamico.datetime = Fijo
(dinamico.CARPETA / "20261021-190000").mkdir(parents=True)
(dinamico.CARPETA / "20261021-190000" / "de_otro_analisis.txt").write_text("no debe mezclarse")
primera, segunda = dinamico.nueva_carpeta_resultados(), dinamico.nueva_carpeta_resultados()
assert primera.name == "20261021-190000-1" and segunda.name == "20261021-190000-2", (primera, segunda)
assert primera.is_dir() and not list(primera.iterdir()) and not list(segunda.iterdir())
assert (dinamico.CARPETA / "20261021-190000" / "de_otro_analisis.txt").is_file()  # la de antes, intacta
dinamico.datetime = datetime_real
real = dinamico.nueva_carpeta_resultados()
assert re.fullmatch(r"\d{8}-\d{6}(-\d+)?", real.name) and real.parent == dinamico.CARPETA and not list(real.iterdir())

# 4. Sin Windows Sandbox (Home, característica apagada): un mensaje claro que dice cómo activarlo, sin traza; no crea ninguna carpeta
zip_cualquiera = tmp / "muestra.zip"
zip_cualquiera.write_bytes(b"PK")
ruta_wsb_real = dinamico.ruta_wsb
dinamico.ruta_wsb = lambda: None
dinamico.CARPETA = tmp / "no-debe-existir"
try:
    dinamico.analizar(zip_cualquiera, "x")
    raise AssertionError("sin wsb debía fallar")
except dinamico.ErrorDinamico as error:
    for trozo in ("Espacio aislado de Windows", "Containers-DisposableClientVM", "administrador", "Home", "reiniciar"):
        assert trozo in str(error), trozo
assert not dinamico.CARPETA.exists()
argv_real = sys.argv
sys.argv = ["remany", "dinamico", str(zip_cualquiera), "--clave", "x"]
salida = io.StringIO()
try:
    with contextlib.redirect_stdout(salida):
        principal.main()
    raise AssertionError("debía salir con error")
except SystemExit as salida_error:
    assert isinstance(salida_error.code, str) and salida_error.code.startswith("error: no está disponible el Espacio aislado de Windows"), salida_error.code
assert "Traceback" not in salida.getvalue()
dinamico.ruta_wsb = lambda: "wsb-falso"

# 4b. Con wsb pero sin las herramientas descargadas: dice que ejecutes «remany actualiza»; con otro Espacio aislado en marcha: no lo toca
herramientas.INVITADO = tmp / "invitado"
try:
    dinamico.analizar(zip_cualquiera, "x")
    raise AssertionError("sin herramientas debía fallar")
except dinamico.ErrorDinamico as error:
    assert "remany actualiza" in str(error)
for parte in herramientas.PARTES_INVITADO:
    (herramientas.INVITADO / parte).mkdir(parents=True)
    (herramientas.INVITADO / parte / "version.txt").write_text("1")
assert herramientas.datos_invitado() == herramientas.INVITADO
dinamico.CARPETA = tmp / "dinamico2"


class WsbFalso:
    """Hace de wsb.exe y del invitado: start/connect/list/stop; al conectar, escribe en resultados lo que escribiría el script de dentro."""

    def __init__(self, fin="ok", apaga_solo=True, vivo_antes=False, fallo_start=False, escribir=None, apaga_tras=None, suelto=None):
        self.llamadas, self.vivo, self.apaga_solo, self.fin = [], vivo_antes, apaga_solo, fin
        self.fallo_start, self.escribir, self.apaga_tras = fallo_start, escribir, apaga_tras  # apaga_tras: se apaga solo tras tantos «list» (tarda en cerrarse)
        self.suelto = suelto  # (nombre, contenido) de un fichero suelto que debe llegar tal cual, sin clave; si no, el zip cifrado de siempre
        self.entrada = self.resultados = None
        self.esperas = {}  # el tiempo máximo con que se llamó a cada orden de wsb

    def __call__(self, *args, espera=60):
        self.llamadas.append(args[0])
        self.esperas[args[0]] = espera
        if args[0] == "list":
            if self.vivo and self.apaga_tras is not None:
                self.apaga_tras -= 1
                self.vivo = self.apaga_tras > 0
            return 0, json.dumps({"WindowsSandboxEnvironments": [{"Id": ID}] if self.vivo else []}), ""
        if args[0] == "start":
            if self.fallo_start:
                return 1, "", "Una característica no está activada"
            self.xml, self.vivo = args[args.index("-c") + 1], True
            carpetas = {c.findtext("SandboxFolder"): Path(c.findtext("HostFolder")) for c in ET.fromstring(self.xml).iter("MappedFolder")}
            self.entrada, self.resultados = carpetas[r"C:\remany\entrada"], carpetas[r"C:\remany\resultados"]
            return 0, json.dumps({"Id": ID}), ""
        if args[0] == "connect":
            if not self.vivo:  # la instancia ya no existe (la pararon antes)
                return 1, "", "no existe esa instancia"
            self.invitado()
            return 0, "", ""
        if args[0] == "stop":
            self.vivo = False
            return 0, "", ""
        raise AssertionError(args)

    def invitado(self):
        # Lo que ve el invitado en su carpeta de entrada: la muestra SIN abrir (el zip cifrado, o el fichero suelto con su nombre), el script y la configuración
        nombre, contenido, clave = ("muestra.zip", zip_cifrado_original, "prueba") if self.suelto is None else (*self.suelto, None)
        assert (self.entrada / nombre).read_bytes() == contenido
        assert (self.entrada / "analiza.py").read_bytes() == dinamico.SCRIPT_INVITADO.read_bytes()
        config = json.loads((self.entrada / "config.json").read_text(encoding="utf-8"))
        assert config["clave"] == clave and config["tiempo"] == 30 and config["desechable"] is True and config["muestra"] == nombre
        assert sorted(f.name for f in self.entrada.iterdir()) == sorted(["analiza.py", "config.json", nombre])  # la muestra no se ha descomprimido en el anfitrión
        assert not list(self.resultados.iterdir())  # resultados llega vacía
        if self.escribir:
            self.escribir(self.resultados)
        elif self.fin is not None:
            (self.resultados / "Noriben_t.json").write_text(json.dumps({"processes": [1, 2], "files": [1], "registry": [], "network": []}))
            (self.resultados / "Noriben_t.txt").write_text("informe")
            (self.resultados / "fin.json").write_text(json.dumps({"estado": self.fin, "motivo": "" if self.fin == "ok" else "se rompió"}))
        if self.apaga_solo:
            self.vivo = False


wsb_real = dinamico._wsb  # la de verdad, para probarla más abajo
zip_cifrado_original = b"PK\x03\x04 esto hace de zip cifrado, y el anfitrion no lo abre"
zip_cualquiera.write_bytes(zip_cifrado_original)
pausa_real, gracia_real = dinamico.PAUSA, dinamico.GRACIA
dinamico.PAUSA, dinamico.GRACIA = 0.01, 0.3
cerrar_ventana_real = dinamico._cerrar_ventana
cerradas = []  # los Id cuya ventana se cerró (la de verdad se prueba en 5e)
dinamico._cerrar_ventana = cerradas.append

wsb = dinamico._wsb = WsbFalso(vivo_antes=True)
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("con otro Espacio aislado en marcha debía negarse")
except dinamico.ErrorDinamico as error:
    assert ID in str(error) and "solo permite uno" in str(error)
assert "stop" not in wsb.llamadas and "start" not in wsb.llamadas  # el que había no es nuestro: ni se toca ni se intenta otro
assert not dinamico.CARPETA.exists() and not cerradas  # ni su ventana

# 5. El lanzador entero con el wsb falso. Ok: el invitado se apaga solo y remAny no tiene que pararlo; la entrada temporal se borra
wsb = dinamico._wsb = WsbFalso()
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30)
assert resultado["estado"] == "ok" and resultado["motivo"] == "" and resultado["resultados"].parent == dinamico.CARPETA
assert wsb.llamadas[:3] == ["list", "start", "connect"] and "stop" not in wsb.llamadas, wsb.llamadas
assert not wsb.entrada.exists()  # la copia del zip cifrado y la clave no se quedan en el disco
assert cerradas == [ID]  # y se cierra la ventana de ESTA instancia, que si no se queda con un cuadro de error esperando un clic
cerradas.clear()
r = dinamico.informe(resultado["resultados"])  # el JSON falso trae enteros y no eventos: ninguno es de la muestra, pero cuentan en los totales
assert r["informe"] == "Noriben_t.txt" and r["totales"] == {"procesos": 2, "ficheros": 1, "registro": 0, "red": 0}, r
assert r["procesos"] == r["ficheros"] == r["registro"] == r["red"] == r["hosts"] == [] and r["de_la_muestra"] == {"procesos": 0, "ficheros": 0, "registro": 0, "red": 0}
# Si el invitado no se apaga solo, pasada la gracia lo para remAny, y no se queda ninguna instancia
wsb = dinamico._wsb = WsbFalso(apaga_solo=False)
assert dinamico.analizar(zip_cualquiera, "prueba", 30)["estado"] == "ok" and wsb.llamadas.count("stop") == 1 and not wsb.vivo
# Si tarda unos segundos en apagarse solo, remAny espera (la gracia) y no lo para a las bravas
wsb = dinamico._wsb = WsbFalso(apaga_solo=False, apaga_tras=6)
assert dinamico.analizar(zip_cualquiera, "prueba", 30)["estado"] == "ok" and "stop" not in wsb.llamadas and not wsb.vivo, wsb.llamadas
# Error del invitado (contraseña mala...): llega el motivo
wsb = dinamico._wsb = WsbFalso(fin="error")
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30)
assert (resultado["estado"], resultado["motivo"]) == ("error", "se rompió") and not wsb.vivo
# Sin fin.json y el Espacio aislado sigue vivo: tiempo máximo y lo para
wsb = dinamico._wsb = WsbFalso(fin=None, apaga_solo=False)
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30, maximo=0.2)
assert resultado["estado"] == "tiempo agotado" and wsb.llamadas.count("stop") == 1 and not wsb.vivo, wsb.llamadas
assert cerradas[-1] == ID
# Sin fin.json y el Espacio aislado se cerró (la muestra lo tumbó): «sin respuesta», sin esperar al máximo
wsb = dinamico._wsb = WsbFalso(fin=None, apaga_solo=True)
assert dinamico.analizar(zip_cualquiera, "prueba", 30, maximo=60)["estado"] == "sin respuesta"
# Ctrl-C a mitad: la instancia se para igualmente


def interrumpido(resultados):
    raise KeyboardInterrupt


wsb = dinamico._wsb = WsbFalso(apaga_solo=False, escribir=interrumpido)
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("el Ctrl-C debía propagarse")
except KeyboardInterrupt:
    assert wsb.llamadas.count("stop") == 1 and not wsb.vivo
# wsb start falla (característica apagada...): mensaje, y no queda nada en marcha
wsb = dinamico._wsb = WsbFalso(fallo_start=True)
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("debía fallar")
except dinamico.ErrorDinamico as error:
    assert "no se pudo arrancar el Espacio aislado" in str(error) and "no está activada" in str(error)
    assert "stop" not in wsb.llamadas and not wsb.vivo

# 5a. Un fichero suelto (un .exe: lo normal en la ventana) entra tal cual, con su nombre y con clave None en config.json; el zip cifrado, como siempre
contenido_exe = b"MZ esto hace de ejecutable, y el anfitrion no lo toca"
exe_suelto = tmp / "mi muestra 'rara' \u00f1.exe"
exe_suelto.write_bytes(contenido_exe)
wsb = dinamico._wsb = WsbFalso(suelto=(exe_suelto.name, contenido_exe))  # las aserciones de «invitado» comprueban la entrada, el nombre y "clave": None
resultado = dinamico.analizar(exe_suelto, None, 30)
assert resultado["estado"] == "ok" and not wsb.entrada.exists() and wsb.llamadas[:3] == ["list", "start", "connect"], wsb.llamadas
# Con el nombre de uno de los ficheros de remAny no se prepara nada (la muestra pisaría el script o la configuración, o ellos a ella): error claro, sin carpeta ni wsb
carpetas_antes = sorted(dinamico.CARPETA.iterdir())
for nombre_reservado in ("analiza.py", "Config.JSON"):
    reservado = tmp / nombre_reservado
    reservado.write_bytes(b"x")
    wsb = dinamico._wsb = WsbFalso()
    try:
        dinamico.analizar(reservado, None, 30)
        raise AssertionError(f"{nombre_reservado} debía rechazarse")
    except dinamico.ErrorDinamico as error:
        assert nombre_reservado in str(error) and "cámbiale el nombre" in str(error), error
    assert wsb.llamadas == [] and sorted(dinamico.CARPETA.iterdir()) == carpetas_antes
    reservado.unlink()
# aviso(fase): «arrancando» antes de «wsb start», «ejecutando» tras «wsb connect» y «apagando» antes de esperar el apagado, en ese orden
wsb = dinamico._wsb = WsbFalso(apaga_solo=False)
dinamico.analizar(zip_cualquiera, "prueba", 30, aviso=lambda fase: wsb.llamadas.append("aviso:" + fase))
assert [x for x in wsb.llamadas if x != "list"] == ["aviso:arrancando", "start", "connect", "aviso:ejecutando", "aviso:apagando", "stop"], wsb.llamadas


# Si el aviso falla, la instancia se para igualmente (nunca queda abandonada)
def aviso_roto(fase):
    if fase == "apagando":
        raise RuntimeError("aviso roto")


wsb = dinamico._wsb = WsbFalso(apaga_solo=False)
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30, aviso=aviso_roto)
    raise AssertionError("la excepción del aviso debía propagarse")
except RuntimeError:
    assert wsb.llamadas.count("stop") == 1 and not wsb.vivo and dinamico._instancia is None
# Con wsb start fallando solo hay «arrancando» (no hay máquina que ejecutar ni apagar), y no queda Id apuntado
fases = []
wsb = dinamico._wsb = WsbFalso(fallo_start=True)
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30, aviso=fases.append)
    raise AssertionError("debía fallar")
except dinamico.ErrorDinamico:
    assert fases == ["arrancando"] and dinamico._instancia is None


def en_hilo(*args):
    """analizar en otro hilo: (hilo, lista donde queda el resultado o la excepción)."""
    salida = []

    def correr():
        try:
            salida.append(dinamico.analizar(*args))
        except BaseException as error:
            salida.append(error)

    hilo = threading.Thread(target=correr)
    hilo.start()
    return hilo, salida


# 5a-bis. cortar() (se llama al cerrar la ventana a mitad de un análisis): sin nada en marcha solo cierra la puerta, y no se toca wsb
wsb = dinamico._wsb = WsbFalso()
dinamico.cortar()
assert wsb.llamadas == [] and dinamico._cortado is True
carpetas_antes = sorted(dinamico.CARPETA.iterdir())
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("tras cortar() no debía arrancar nada")
except dinamico.ErrorDinamico as error:
    assert "cerrando" in str(error)
assert wsb.llamadas == [] and sorted(dinamico.CARPETA.iterdir()) == carpetas_antes  # ni wsb ni una carpeta de resultados
dinamico._cortado = False  # solo para que el resto de las pruebas puedan arrancar

# ...con un Espacio aislado en marcha (el invitado sigue ejecutando la muestra): cortar() lo para con «wsb stop», cierra su ventana y vuelve cuando ya no existe
dentro, seguir = threading.Event(), threading.Event()


def quedarse(resultados):
    dentro.set()
    assert seguir.wait(10), "el test no soltó al invitado"


wsb = dinamico._wsb = WsbFalso(apaga_solo=False, escribir=quedarse)
cerradas.clear()
hilo, salida_hilo = en_hilo(zip_cualquiera, "prueba", 30)
assert dentro.wait(10) and dinamico._instancia == ID
dinamico.cortar()
assert wsb.llamadas.count("stop") == 1 and not wsb.vivo and cerradas == [ID], (wsb.llamadas, cerradas)  # cuando cortar() vuelve, la máquina ya no existe
seguir.set()
hilo.join(10)
assert not hilo.is_alive() and salida_hilo[0]["estado"] == "sin respuesta" and dinamico._instancia is None, salida_hilo  # el análisis acaba solo, sin esperar al tiempo máximo
assert wsb.llamadas.count("stop") == 1 and wsb.llamadas.count("start") == 1  # ni una segunda parada ni otra instancia
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("tras cortar() no debía arrancar nada")
except dinamico.ErrorDinamico as error:
    assert "cerrando" in str(error) and wsb.llamadas.count("start") == 1
dinamico._cortado = False

# ...y si no hay manera de pararlo, ErrorDinamico con cómo hacerlo a mano (en la ventana, pywebview lo escribe en el registro): nunca en silencio


class WsbQueNoPara(WsbFalso):
    def __call__(self, *args, espera=60):
        return (0, "", "") if args[0] == "stop" else super().__call__(*args, espera=espera)


wsb = dinamico._wsb = WsbQueNoPara(vivo_antes=True)
dinamico._instancia = ID  # como si analizar() la hubiera arrancado
try:
    dinamico.cortar()
    raise AssertionError("una instancia que no se para debía dar error")
except dinamico.ErrorDinamico as error:
    assert f"wsb stop --id {ID}" in str(error) and "páralo a mano" in str(error), error
dinamico._instancia, dinamico._cortado = None, False

# ...y si cortar() llega a mitad de «wsb start» espera a que termine (el cerrojo) y para la instancia que acaba de nacer, que no se queda sin dueño
en_start, soltar_start, conectar = threading.Event(), threading.Event(), threading.Event()


class WsbLento(WsbFalso):
    def __call__(self, *args, espera=60):
        if args[0] == "start":
            en_start.set()
            assert soltar_start.wait(10), "el test no soltó wsb start"
        if args[0] == "connect":
            assert conectar.wait(10), "el test no soltó wsb connect"  # que cortar() pare la instancia ANTES de conectar: así el resultado no depende de quién llega primero
        return super().__call__(*args, espera=espera)


wsb = dinamico._wsb = WsbLento(apaga_solo=False)
cerradas.clear()
hilo, salida_hilo = en_hilo(zip_cualquiera, "prueba", 30)
assert en_start.wait(10)
cortador = threading.Thread(target=dinamico.cortar)
cortador.start()
cortador.join(0.5)
assert cortador.is_alive() and "stop" not in wsb.llamadas  # esperando al cerrojo: aún no hay Id que parar
soltar_start.set()
cortador.join(10)
assert not cortador.is_alive() and not wsb.vivo and wsb.llamadas.count("stop") == 1 and cerradas == [ID], (wsb.llamadas, cerradas)
conectar.set()
hilo.join(10)
assert not hilo.is_alive() and isinstance(salida_hilo[0], dinamico.ErrorDinamico) and "no se pudo conectar" in str(salida_hilo[0]), salida_hilo
assert dinamico._instancia is None and wsb.llamadas.count("stop") == 1
dinamico._cortado = False
cerradas.clear()

# 5a-ter. «wsb start» tiene su propio tiempo máximo (ARRANQUE, mayor que los 60 s de las demás órdenes: el primero tras un rato parado pasó de 60 s) y, si no da un Id
# legible, remAny no se queda con una máquina sin dueño: busca las instancias nuevas, las para, borra la carpeta de resultados y dice qué pasó
wsb = dinamico._wsb = WsbFalso()
dinamico.analizar(zip_cualquiera, "prueba", 30)
assert wsb.esperas["start"] == dinamico.ARRANQUE == 180 and wsb.esperas["connect"] == 60 and dinamico.MARGEN == 600, wsb.esperas


class WsbArranqueRaro(WsbFalso):
    """«wsb start» que no da su Id: no responde a tiempo (salida=None: ErrorDinamico, como _wsb) o termina con código 0 y esa salida. La máquina se crea igualmente
    y sale en «list» tras `tarda` consultas (None: nunca sale). lista_rota: «wsb list» falla una vez lanzado el start."""

    def __init__(self, salida=None, tarda=0, lista_rota=False, **kw):
        super().__init__(**kw)
        self.salida, self.tarda, self.lista_rota, self.lanzado = salida, tarda, lista_rota, False

    def __call__(self, *args, espera=60):
        if args[0] == "start":
            self.llamadas.append("start")
            self.esperas["start"], self.lanzado = espera, True
            if self.salida is None:
                raise dinamico.ErrorDinamico(f"«wsb start» no respondió en {espera} s")
            return 0, self.salida, ""
        if args[0] == "list" and self.lanzado:
            if self.lista_rota:
                self.llamadas.append("list")
                return 1, "", "wsb se rompió"
            if self.tarda == 0:  # la máquina termina de crearse (una vez: si luego la paran, no revive)
                self.vivo, self.tarda = True, None
            elif self.tarda is not None:
                self.tarda -= 1
        return super().__call__(*args, espera=espera)


ESPERA_NUEVAS_REAL = dinamico.ESPERA_NUEVAS
dinamico.ESPERA_NUEVAS = 0.5
carpetas_antes = sorted(dinamico.CARPETA.iterdir())
for tarda in (0, 5):  # ya está en la lista, o aparece unas consultas después de que el start diera por perdido
    cerradas.clear()
    wsb = dinamico._wsb = WsbArranqueRaro(tarda=tarda)
    try:
        dinamico.analizar(zip_cualquiera, "prueba", 30)
        raise AssertionError("un wsb start sin respuesta debía fallar")
    except dinamico.ErrorDinamico as error:
        assert "no se pudo arrancar el Espacio aislado" in str(error) and f"no respondió en {dinamico.ARRANQUE} s" in str(error), error
        assert f"se paró la instancia {ID}" in str(error), error
    assert wsb.llamadas.count("stop") == 1 and not wsb.vivo and "connect" not in wsb.llamadas and cerradas == [ID], (tarda, wsb.llamadas, cerradas)
    assert dinamico._instancia is None and sorted(dinamico.CARPETA.iterdir()) == carpetas_antes  # sin instancia apuntada y sin carpeta de resultados vacía
# Con código 0 pero una salida sin Id legible (no es JSON, no es un objeto, sin «Id» o con un Id que no es un texto): lo mismo, y la salida sale escapada en el error
for rara in ("esto no es json", "", "null", "[]", "{}", '{"Id": 5}', '{"Id": ""}', "raro\nEstado: ok\x1b[31m"):
    cerradas.clear()
    wsb = dinamico._wsb = WsbArranqueRaro(salida=rara, tarda=1)
    try:
        dinamico.analizar(zip_cualquiera, "prueba", 30)
        raise AssertionError(f"{rara!r} no es un Id")
    except dinamico.ErrorDinamico as error:
        assert "no dio el Id" in str(error) and f"se paró la instancia {ID}" in str(error) and "\n" not in str(error) and "\x1b" not in str(error), (rara, error)
    assert wsb.llamadas.count("stop") == 1 and not wsb.vivo and cerradas == [ID] and sorted(dinamico.CARPETA.iterdir()) == carpetas_antes, (rara, wsb.llamadas)
# Si la máquina no llega a aparecer, tras ESPERA_NUEVAS se rinde sin parar nada (no hay a quién), con el mismo error y sin carpeta
wsb = dinamico._wsb = WsbArranqueRaro(tarda=None)
inicio = time.monotonic()
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("debía fallar")
except dinamico.ErrorDinamico as error:
    assert "no respondió" in str(error) and "se paró" not in str(error), error
assert 0.4 <= time.monotonic() - inicio < 5 and "stop" not in wsb.llamadas and sorted(dinamico.CARPETA.iterdir()) == carpetas_antes
# Si ni «wsb list» responde, el error cuenta las dos cosas (por qué falló el start y que no se pudo mirar), en vez de esconder la primera
wsb = dinamico._wsb = WsbArranqueRaro(lista_rota=True)
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("debía fallar")
except dinamico.ErrorDinamico as error:
    assert "no respondió" in str(error) and "wsb list falló: wsb se rompió" in str(error), error
assert sorted(dinamico.CARPETA.iterdir()) == carpetas_antes and dinamico._instancia is None
# ...y cortar() a mitad de un start que acaba fallando: espera al cerrojo, no encuentra ninguna instancia apuntada (la del start ya la paró _arrancar) y cierra la puerta
en_start, soltar_start = threading.Event(), threading.Event()


class WsbArranqueLento(WsbArranqueRaro):
    def __call__(self, *args, espera=60):
        if args[0] == "start":
            en_start.set()
            assert soltar_start.wait(10), "el test no soltó wsb start"
        return super().__call__(*args, espera=espera)


cerradas.clear()
wsb = dinamico._wsb = WsbArranqueLento(tarda=1)
hilo, salida_hilo = en_hilo(zip_cualquiera, "prueba", 30)
assert en_start.wait(10)
cortador = threading.Thread(target=dinamico.cortar)
cortador.start()
cortador.join(0.5)
assert cortador.is_alive() and "stop" not in wsb.llamadas  # cortar() espera al cerrojo mientras dura el start
soltar_start.set()
cortador.join(10)
hilo.join(10)
assert not cortador.is_alive() and not hilo.is_alive() and isinstance(salida_hilo[0], dinamico.ErrorDinamico), salida_hilo
assert wsb.llamadas.count("stop") == 1 and not wsb.vivo and dinamico._instancia is None and dinamico._cortado is True and cerradas == [ID], (wsb.llamadas, cerradas)
dinamico._cortado = False
dinamico.ESPERA_NUEVAS = ESPERA_NUEVAS_REAL
cerradas.clear()

# 5a-quinquies. cancelar() (el botón «Cancelar» de la ventana): como cortar(), para el Espacio aislado que haya y hace que analizar() acabe como «cancelado» sin arrancar otro, pero es
# reversible: reanudar() deja que el siguiente análisis arranque con normalidad. La carpeta de resultados se queda como está: no se borra nada
assert dinamico._cancelado is False and dinamico._cortado is False
# sin nada en marcha solo cierra la puerta (no toca wsb); el análisis siguiente no arranca nada y termina como cancelado, con su carpeta de resultados ahí...
wsb = dinamico._wsb = WsbFalso()
dinamico.cancelar()
assert wsb.llamadas == [] and dinamico._cancelado is True and dinamico._cortado is False
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30)
assert resultado["estado"] == "cancelado" and resultado["motivo"] == dinamico.CANCELADO, resultado
assert "start" not in wsb.llamadas and "connect" not in wsb.llamadas and resultado["resultados"].is_dir(), wsb.llamadas
# ...hasta reanudar(), que lo deja como estaba: el siguiente análisis arranca con normalidad
dinamico.reanudar()
assert dinamico._cancelado is False
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30)
assert resultado["estado"] == "ok" and wsb.llamadas.count("start") == 1 and not wsb.vivo, wsb.llamadas
# cancelar() justo antes de «wsb start» (el aviso «arrancando» va antes): no arranca nada
wsb = dinamico._wsb = WsbFalso()
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30, aviso=lambda fase: dinamico.cancelar() if fase == "arrancando" else None)
assert resultado["estado"] == "cancelado" and "start" not in wsb.llamadas and "stop" not in wsb.llamadas, (resultado, wsb.llamadas)
dinamico.reanudar()

# ...con un Espacio aislado en marcha (el invitado sigue ejecutando la muestra y ya dejó algo): cancelar() lo para con «wsb stop», cierra su ventana y vuelve cuando ya no existe
dentro_c, seguir_c = threading.Event(), threading.Event()


def quedarse_c(resultados):
    (resultados / "Noriben_parcial.txt").write_text("a medias")
    dentro_c.set()
    assert seguir_c.wait(10), "el test no soltó al invitado"


wsb = dinamico._wsb = WsbFalso(apaga_solo=False, escribir=quedarse_c)
cerradas.clear()
hilo, salida_hilo = en_hilo(zip_cualquiera, "prueba", 30)
assert dentro_c.wait(10) and dinamico._instancia == ID
dinamico.cancelar()
assert wsb.llamadas.count("stop") == 1 and not wsb.vivo and cerradas == [ID], (wsb.llamadas, cerradas)  # cuando cancelar() vuelve, la máquina ya no existe
dinamico.cancelar()  # dos cancelaciones valen lo mismo que una: no hay nada más que parar
assert wsb.llamadas.count("stop") == 1
seguir_c.set()
hilo.join(10)
assert not hilo.is_alive() and salida_hilo[0]["estado"] == "cancelado" and dinamico._instancia is None, salida_hilo  # acaba solo, sin esperar al tiempo máximo
carpeta_cancelada = salida_hilo[0]["resultados"]
assert (carpeta_cancelada / "Noriben_parcial.txt").read_text() == "a medias"  # lo grabado hasta entonces se queda: no se borra nada
assert wsb.llamadas.count("stop") == 1 and wsb.llamadas.count("start") == 1  # ni una segunda parada ni otra instancia
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30)
assert resultado["estado"] == "cancelado" and wsb.llamadas.count("start") == 1  # sigue cancelado hasta reanudar()
dinamico.reanudar()
wsb = dinamico._wsb = WsbFalso()
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30)  # y después de reanudar, el siguiente arranca normal, en una carpeta nueva y sin tocar la cancelada
assert resultado["estado"] == "ok" and wsb.llamadas.count("start") == 1 and not wsb.vivo and resultado["resultados"] != carpeta_cancelada, wsb.llamadas
assert (carpeta_cancelada / "Noriben_parcial.txt").is_file()

# ...y si cancelar() llega a mitad de «wsb start» espera a que termine (el cerrojo) y para la instancia que acaba de nacer: analizar() acaba cancelado, no con un error de conexión
en_start, soltar_start, conectar = threading.Event(), threading.Event(), threading.Event()
wsb = dinamico._wsb = WsbLento(apaga_solo=False)
cerradas.clear()
hilo, salida_hilo = en_hilo(zip_cualquiera, "prueba", 30)
assert en_start.wait(10)
cancelador = threading.Thread(target=dinamico.cancelar)
cancelador.start()
cancelador.join(0.5)
assert cancelador.is_alive() and "stop" not in wsb.llamadas  # esperando al cerrojo: aún no hay Id que parar
soltar_start.set()
cancelador.join(10)
assert not cancelador.is_alive() and not wsb.vivo and wsb.llamadas.count("stop") == 1 and cerradas == [ID], (wsb.llamadas, cerradas)
conectar.set()  # «wsb connect» sobre una máquina ya parada falla, y eso no es un error: se canceló
hilo.join(10)
assert not hilo.is_alive() and salida_hilo[0]["estado"] == "cancelado", salida_hilo
assert dinamico._instancia is None and wsb.llamadas.count("stop") == 1
dinamico.reanudar()

# ...si el invitado acabó bien (fin.json «ok») y cancelar() llega mientras se apaga, lo que se cancela se da por cancelado
wsb = dinamico._wsb = WsbFalso(apaga_solo=False)
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30, aviso=lambda fase: dinamico.cancelar() if fase == "apagando" else None)
assert resultado["estado"] == "cancelado" and not wsb.vivo and wsb.llamadas.count("stop") == 1, (resultado, wsb.llamadas)
dinamico.reanudar()

# ...y si no hay manera de pararlo, ErrorDinamico con cómo hacerlo a mano: nunca en silencio (y el cancelado se deshace con reanudar())
wsb = dinamico._wsb = WsbQueNoPara(vivo_antes=True)
dinamico._instancia = ID  # como si analizar() la hubiera arrancado
try:
    dinamico.cancelar()
    raise AssertionError("una instancia que no se para debía dar error")
except dinamico.ErrorDinamico as error:
    assert f"wsb stop --id {ID}" in str(error) and "páralo a mano" in str(error), error
dinamico._instancia = None
dinamico.reanudar()

# cancelar() no es cortar(): no cierra la puerta del cierre de la ventana, y reanudar() no deshace cortar() (que es irreversible a propósito)
wsb = dinamico._wsb = WsbFalso()
dinamico.cancelar()
assert dinamico._cancelado is True and dinamico._cortado is False
dinamico.reanudar()
dinamico.cortar()
dinamico.reanudar()
try:
    dinamico.analizar(zip_cualquiera, "prueba", 30)
    raise AssertionError("reanudar() no debía deshacer cortar()")
except dinamico.ErrorDinamico as error:
    assert "cerrando" in str(error), error
assert dinamico._cortado is True and dinamico._cancelado is False and wsb.llamadas == []
dinamico._cortado = False
cerradas.clear()


# 5a-quater. fin.json que llega tarde: la carpeta compartida puede tardar en mostrarse en el anfitrión (medido: el invitado terminó bien, con fin.json «ok», a 3 s del límite
# y remAny lo dio por «tiempo agotado»). Si tras la espera ya está, valen su estado y su motivo, con la nota de que llegó tarde
def fin_tardio(estado, motivo):
    """Un aviso que, al llegar «apagando» (la espera ya acabó), deja en resultados el fin.json que el invitado escribió pero que remAny aún no veía."""
    def aviso(fase):
        if fase == "apagando":
            (wsb.resultados / "fin.json").write_text(motivo if estado is None else json.dumps({"estado": estado, "motivo": motivo}), encoding="utf-8")
    return aviso


wsb = dinamico._wsb = WsbFalso(fin=None, apaga_solo=False)  # vivo y sin fin.json: tiempo agotado
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30, maximo=0.2, aviso=fin_tardio("ok", ""))
assert resultado["estado"] == "ok" and wsb.llamadas.count("stop") == 1, resultado
assert resultado["motivo"] == "fin.json llegó tarde, cuando remAny ya había dado el análisis por «tiempo agotado» (el invitado no terminó en 0.2 s)", resultado["motivo"]
wsb = dinamico._wsb = WsbFalso(fin=None, apaga_solo=False)
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30, maximo=0.2, aviso=fin_tardio("error", "se rompió"))
assert resultado["estado"] == "error" and resultado["motivo"].startswith("se rompió. fin.json llegó tarde") and "tiempo agotado" in resultado["motivo"], resultado
wsb = dinamico._wsb = WsbFalso(fin=None, apaga_solo=True)  # el Espacio aislado se cerró sin fin.json a la vista: «sin respuesta»...
resultado = dinamico.analizar(zip_cualquiera, "prueba", 30, maximo=60, aviso=fin_tardio("ok", ""))
assert resultado["estado"] == "ok" and "«sin respuesta»" in resultado["motivo"] and "se cerró sin dejar fin.json" in resultado["motivo"], resultado
# ...y con un fin.json que sigue sin ser legible, o que no llega, el estado de antes se queda tal cual y sin nota
for aviso_malo in (fin_tardio(None, "{no es json"), None):
    wsb = dinamico._wsb = WsbFalso(fin=None, apaga_solo=False)
    resultado = dinamico.analizar(zip_cualquiera, "prueba", 30, maximo=0.2, aviso=aviso_malo)
    assert resultado["estado"] == "tiempo agotado" and "tarde" not in resultado["motivo"], resultado
# Un estado que ya era bueno no se relee: el motivo queda como lo dijo el invitado
wsb = dinamico._wsb = WsbFalso(fin="error")
assert dinamico.analizar(zip_cualquiera, "prueba", 30)["motivo"] == "se rompió"
cerradas.clear()

# 5b. Lo que llega de resultados es dato no fiable. fin.json con estado inventado, con un motivo enorme y con basura; un informe que es una carpeta
dinamico.PAUSA = 0.01


def con_fin(contenido):
    def escribir(resultados):
        (resultados / "fin.json").write_text(contenido, encoding="utf-8")
    return escribir


wsb = dinamico._wsb = WsbFalso(escribir=con_fin(json.dumps({"estado": "pwned", "motivo": "x"})))
assert dinamico.analizar(zip_cualquiera, "prueba", 30)["estado"] == "error"  # un estado que no es ok ni error no pasa por bueno
wsb = dinamico._wsb = WsbFalso(escribir=con_fin(json.dumps({"estado": "ok", "motivo": "m" * 5000})))
assert len(dinamico.analizar(zip_cualquiera, "prueba", 30)["motivo"]) == dinamico.TOPE_MOTIVO
wsb = dinamico._wsb = WsbFalso(escribir=con_fin("{no es json"), apaga_solo=True)
assert dinamico.analizar(zip_cualquiera, "prueba", 30)["estado"] == "sin respuesta"
tope_real = dinamico.TOPE_LECTURA
dinamico.TOPE_LECTURA = 5
wsb = dinamico._wsb = WsbFalso(escribir=con_fin(json.dumps({"estado": "ok", "motivo": ""})), apaga_solo=True)
assert dinamico.analizar(zip_cualquiera, "prueba", 30)["estado"] == "sin respuesta"  # demasiado grande para leerlo
dinamico.TOPE_LECTURA = tope_real
carpeta_mala = tmp / "res-mala"
carpeta_mala.mkdir()
(carpeta_mala / "Noriben_x.json").mkdir()  # una carpeta con nombre de informe
assert dinamico.informe(carpeta_mala) is None
(carpeta_mala / "Noriben_x.json").rmdir()
(carpeta_mala / "Noriben_x.json").write_text(json.dumps({"processes": "no es una lista", "files": [], "registry": [], "network": []}))
assert dinamico.informe(carpeta_mala) is None
(carpeta_mala / "Noriben_x.json").write_text("esto no es json")
assert dinamico.informe(carpeta_mala) is None
objetivo = tmp / "secreto-del-anfitrion.json"  # un enlace simbólico a un fichero del anfitrión: no se sigue (si Windows deja crearlo sin privilegios)
objetivo.write_text(json.dumps({"processes": [1], "files": [1], "registry": [1], "network": [1]}))
(carpeta_mala / "Noriben_x.json").unlink()
try:
    os.symlink(objetivo, carpeta_mala / "Noriben_x.json")
    assert dinamico.informe(carpeta_mala) is None
except OSError:
    # Sin privilegio para crear un enlace simbólico de verdad: se simula con lstat, que es lo que mira _leer
    (carpeta_mala / "Noriben_x.json").write_text(objetivo.read_text())
    r = dinamico.informe(carpeta_mala)  # así, un fichero normal sí se lee
    assert r["informe"] is None and r["totales"] == {"procesos": 1, "ficheros": 1, "registro": 1, "red": 1}, r
    lstat_real = Path.lstat
    Path.lstat = lambda self: (lambda r: os.stat_result((stat.S_IFLNK | 0o777, *tuple(r)[1:])) if self.name == "Noriben_x.json" else r)(lstat_real(self))
    assert dinamico.informe(carpeta_mala) is None
    Path.lstat = lstat_real
dinamico.PAUSA, dinamico.GRACIA = pausa_real, gracia_real

# 5c. mostrar_dinamico escapa lo que viene del invitado: un motivo con saltos de línea y secuencias de escape no puede fingir líneas del informe
salida = io.StringIO()
with contextlib.redirect_stdout(salida):
    principal.mostrar_dinamico({"resultados": carpeta_mala, "estado": "error", "motivo": "falso\nEstado: ok\x1b[31m"})
impreso = salida.getvalue()
assert "\x1b" not in impreso and impreso.count("Estado:") == 2 and "falso\\nEstado: ok\\x1b[31m" in impreso, impreso  # 2: la línea real y el eco escapado dentro de ella
assert "no fiables" in impreso

# 5c-bis. informe(): de todo lo que vio Noriben, solo sale lo del árbol de procesos de la muestra (su raíz lleva C:\remany-trabajo\muestra\ en la orden)
TOPE_C, TOPE_E = dinamico.TOPE_CADENA, dinamico.TOPE_ENTRADAS
ORDEN_RAIZ = '%WinDir%\\system32\\cmd.exe  /K "C:\\remany-trabajo\\muestra\\remany-prueba.cmd"'


def evento_proceso(padre, pid, orden, hijo):
    return {"timestamp": "19:39:09,5", "process": padre, "pid": pid, "cmdline": orden, "child_pid": hijo}


def evento(operacion, proceso, pid, **resto):
    return {"timestamp": "19:39:10,1", "operation": operacion, "process": proceso, "pid": pid, **resto}


def noriben_json(carpeta, procesos=(), ficheros=(), registro=(), red=(), hosts=()):
    """Una carpeta de resultados con un Noriben_t.json y un Noriben_t.txt con la forma del real (todos los valores son cadenas)."""
    carpeta.mkdir()
    datos = {"metadata": {}, "processes": list(procesos), "modules": [], "files": list(ficheros), "registry": list(registro), "network": list(red), "unique_hosts": list(hosts)}
    (carpeta / "Noriben_t.json").write_text(json.dumps(datos), encoding="utf-8")
    (carpeta / "Noriben_t.txt").write_text("informe")
    return carpeta


def pantalla(carpeta):
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida):
        principal.mostrar_dinamico({"resultados": carpeta, "estado": "ok", "motivo": ""})
    return salida.getvalue()


procesos = [
    evento_proceso("msedgewebview2.exe", "3720", '"msedgewebview2.exe" --type=renderer', "5700"),  # ruido de Windows
    evento_proceso("python.exe", "4000", r"C:\remany-trabajo\lanza-muestra.cmd", "6056"),  # el lanzador de remAny: no es la muestra
    evento_proceso("cmd.exe", "6056", ORDEN_RAIZ, "5460"),  # la raíz: el lanzador arranca la muestra
    evento_proceso("cmd.exe", "5460", 'reg  add "HKCU\\Software\\RemanyPrueba" /v Valor /t REG_SZ /d remany /f ', "6960"),  # su hijo
    evento_proceso("reg.exe", "6960", "conhost.exe 0xffffffff", "7000"),  # su nieto
    evento_proceso("svchost.exe", "1152", "wmiadap.exe /R /T", "7760"),  # más ruido
]
ficheros = [
    evento("CreateFile", "cmd.exe", "5460", path="%Public%\\remany-prueba.txt", hash_type="SHA256", hash="ab"),
    evento("CreateFile", "msedgewebview2.exe", "3720", path="C:\\Windows\\ruido.tmp", hash_type="", hash=""),
    evento("RenameFile", "conhost.exe", "7000", **{"from": "C:\\a.tmp", "to": "C:\\b.exe"}),  # un RenameFile trae from y to, no path
    evento("DeleteFile", "svchost.exe", "1152", path="C:\\ruido2"),
    evento("CreateFolder", "reg.exe", "6960", path="C:\\carpeta"),
]
registro = [
    evento("RegCreateKey", "reg.exe", "6960", path="HKCU\\Software\\RemanyPrueba"),  # sin data
    evento("RegSetValue", "reg.exe", "6960", path="HKCU\\Software\\RemanyPrueba\\Valor", data="remany"),
    evento("RegSetValue", "msedgewebview2.exe", "3720", path="HKLM\\ruido", data="1"),
    evento("RegDeleteKey", "svchost.exe", "1152", path="HKLM\\ruido2"),
]
red = [
    {"timestamp": "t", "protocol": "TCP", "direction": "Send", "process": "conhost.exe", "pid": "7000", "server": "203.0.113.5:80"},
    {"timestamp": "t", "protocol": "UDP", "direction": "Receive", "process": "svchost.exe", "pid": "1152", "server": "10.0.0.1:53"},
]
carpeta_ok = noriben_json(tmp / "inf-ok", procesos, ficheros, registro, red, hosts=["203.0.113.5", "10.0.0.1"])
r = dinamico.informe(carpeta_ok)
assert r["informe"] == "Noriben_t.txt" and r["recortado"] is False and r["hosts"] == ["203.0.113.5", "10.0.0.1"], r
assert [(p["pid"], p["padre"]) for p in r["procesos"]] == [("5460", "cmd.exe"), ("6960", "cmd.exe"), ("7000", "reg.exe")], r["procesos"]
assert r["procesos"][0]["orden"] == ORDEN_RAIZ and "RemanyPrueba" in r["procesos"][1]["orden"]  # la raíz (con el lanzador de padre) y sus descendientes
assert [(f["operacion"], f["proceso"], f["ruta"]) for f in r["ficheros"]] == [
    ("CreateFile", "cmd.exe", "%Public%\\remany-prueba.txt"), ("RenameFile", "conhost.exe", "C:\\a.tmp => C:\\b.exe"), ("CreateFolder", "reg.exe", "C:\\carpeta"),
], r["ficheros"]
assert r["registro"] == [
    {"operacion": "RegCreateKey", "proceso": "reg.exe", "ruta": "HKCU\\Software\\RemanyPrueba", "dato": ""},
    {"operacion": "RegSetValue", "proceso": "reg.exe", "ruta": "HKCU\\Software\\RemanyPrueba\\Valor", "dato": "remany"},
], r["registro"]
assert r["red"] == [{"protocolo": "TCP", "direccion": "Send", "proceso": "conhost.exe", "servidor": "203.0.113.5:80"}], r["red"]
assert r["totales"] == {"procesos": 6, "ficheros": 5, "registro": 4, "red": 2}  # todos los eventos del JSON, no solo los de la muestra
assert r["de_la_muestra"] == {"procesos": 3, "ficheros": 3, "registro": 2, "red": 1}
assert r["hosts_muestra"] == ["203.0.113.5"] and r["hosts"] == ["203.0.113.5", "10.0.0.1"]  # hosts_muestra: solo los de la muestra (aquí, el servidor de red de Noriben, sin puerto)
assert json.loads(json.dumps(r)) == r  # solo dicts, listas, str, int y bool: se puede mandar tal cual a la ventana
# Lo mismo en la terminal: cabeceras con «N de la muestra (de M en total)», las líneas de la muestra y nada del ruido
impreso = pantalla(carpeta_ok)
for cabecera in ("Procesos:    3 de la muestra (de 6 en total)", "Ficheros:    3 de la muestra (de 5 en total)", "Registro:    2 de la muestra (de 4 en total)",
                 "Red:         1 de la muestra (de 2 en total)", "Noriben_t.txt"):
    assert cabecera in impreso, (cabecera, impreso)
assert f"  5460  {ORDEN_RAIZ}  (padre: cmd.exe)\n" in impreso and "  RegSetValue  reg.exe  HKCU\\Software\\RemanyPrueba\\Valor  =  remany\n" in impreso, impreso
assert "  RegCreateKey  reg.exe  HKCU\\Software\\RemanyPrueba\n" in impreso and "  TCP Send  conhost.exe  203.0.113.5:80\n" in impreso, impreso
assert "Guía:        qué dejaría la muestra en un equipo real" in impreso and "Lo que esta guía no cubre" in impreso, impreso  # la guía de limpieza, solo texto
assert not any(ruido in impreso for ruido in ("msedgewebview2", "svchost", "ruido", "lanza-muestra", "10.0.0.1")), impreso
assert "no fiables" in impreso
# 5c-ter. FakeNet-NG: de su registro solo salen las consultas y peticiones de la muestra; las URL completas van a los indicadores.
fakenet_carpeta = noriben_json(tmp / "inf-fakenet", [
    evento_proceso("cmd.exe", "6056", ORDEN_RAIZ, "7144"),
    evento_proceso("cmd.exe", "6056", ORDEN_RAIZ, "5856"),
])
(fakenet_carpeta / "fakenet.log").write_text(
    "11/03/26 05:16:49 PM [        DNS Server] Received A request for domain 'remany-prueba.example' from nslookup.exe (7144)\n"
    "11/03/26 05:16:49 PM [          Diverter] curl.exe (5856) requested TCP 127.0.0.1:54212\n"
    "11/03/26 05:16:50 PM [    HTTPListener80] Received a GET request.\n"
    "11/03/26 05:16:50 PM [    HTTPListener80] GET /ruta/prueba?x=1 HTTP/1.1\n"
    "11/03/26 05:16:50 PM [    HTTPListener80] Host: remany-prueba.example\n"
    "11/03/26 05:16:50 PM [    HTTPListener80] User-Agent: remany-prueba/1.0\n"
    "11/03/26 05:16:50 PM [        DNS Server] Received A request for domain 'ruido.example' from svchost.exe (1788)\n",
    encoding="utf-8",
)
r = dinamico.informe(fakenet_carpeta)
assert [d["dominio"] for d in r["fakenet"]["dns"]] == ["remany-prueba.example"], r["fakenet"]
assert r["fakenet"]["http"] == [{"hora": "11/03/26 05:16:50 PM", "pid": "5856", "proceso": "curl.exe", "metodo": "GET", "host": "remany-prueba.example",
                                 "ruta": "/ruta/prueba?x=1", "agente": "remany-prueba/1.0", "esquema": "http", "url": "http://remany-prueba.example/ruta/prueba?x=1"}], r["fakenet"]
assert "remany-prueba.example" in r["hosts_muestra"] and r["urls_muestra"] == ["http://remany-prueba.example/ruta/prueba?x=1"], (r["hosts_muestra"], r["urls_muestra"])
assert "FakeNet:" in pantalla(fakenet_carpeta) and "HTTP GET http://remany-prueba.example/ruta/prueba?x=1" in pantalla(fakenet_carpeta)
# El registro real no siempre trae la línea «Received a ... request»: una segunda petición del mismo proceso no puede pisar a la primera
with (fakenet_carpeta / "fakenet.log").open("a", encoding="utf-8") as registro:
    registro.write("11/03/26 05:16:51 PM [          Diverter] curl.exe (5856) requested TCP 127.0.0.1:54213\n"
                   "11/03/26 05:16:51 PM [    HTTPListener80] POST /gate.php HTTP/1.1\n"
                   "11/03/26 05:16:51 PM [    HTTPListener80] Host: remany-prueba.example\n")
r = dinamico.informe(fakenet_carpeta)
assert [p["metodo"] for p in r["fakenet"]["http"]] == ["GET", "POST"] and r["fakenet"]["http"][1]["ruta"] == "/gate.php", r["fakenet"]
# Registro REAL (VM, 2026-11-03, con remany-arp-prueba.cmd): un proceso de nombre con espacios («program name unknown») pide el 443 y los oyentes del 80 y del 443
# escriben mezclados. Antes, la activación de Windows (SLSSoapClient) salía como petición de curl; ahora cada petición va con quien pidió el puerto de su oyente
real_carpeta = noriben_json(tmp / "inf-fakenet-real", [evento_proceso("cmd.exe", "6056", ORDEN_RAIZ, "2776"), evento_proceso("cmd.exe", "6056", ORDEN_RAIZ, "2140")])
(real_carpeta / "fakenet.log").write_text("\n".join(f"11/03/26 11:42:5{s} PM [{c}] {t}" for s, c, t in (
    ("4", "          Diverter", "curl.exe (2776) requested TCP 198.51.100.7:80"),
    ("4", "    HTTPListener80", "  POST /gate.php HTTP/1.1"), ("4", "    HTTPListener80", "  Host: 198.51.100.7"), ("4", "    HTTPListener80", "  User-Agent: curl/8.8.0"),
    ("4", "    HTTPListener80", "b'  dato=hola'"), ("4", "    HTTPListener80", "Storing HTTP POST headers and data to http_20261103_234254.txt."),
    ("4", "          Diverter", "curl.exe (2140) requested TCP 127.0.0.1:63521"), ("4", "          Diverter", "curl.exe (2140) requested TCP 192.0.2.123:80"),
    ("4", "    HTTPListener80", "  GET /ruta/prueba?x=1 HTTP/1.1"), ("4", "    HTTPListener80", "  Host: remany-prueba.example"),
    ("4", "    HTTPListener80", "  User-Agent: remany-prueba/1.0"),
    ("5", "          Diverter", "program name unknown (3792) requested TCP 192.0.2.123:443"),
    ("6", "   HTTPListener443", "  POST /SLActivateProduct/SLActivateProduct.asmx?configextension=Retail HTTP/1.1"),
    ("6", "   HTTPListener443", "  User-Agent: SLSSoapClient"), ("6", "   HTTPListener443", "  Host: activation-v2.sls.microsoft.com"),
    ("8", "          Diverter", "svchost.exe (1592) requested TCP 192.0.2.123:80"),
    ("8", "    HTTPListener80", "  GET /connecttest.txt HTTP/1.1"),
    ("8", "   HTTPListener443", "  GET /config/v1/EdgeUpdate/1.3.185.27 HTTP/1.1"),  # el 443 de antes sigue escribiendo, mezclado con el 80
    ("8", "    HTTPListener80", "  Host: www.msftconnecttest.com"), ("8", "   HTTPListener443", "  User-Agent: Microsoft Edge Update/1.3.185.27;winhttp"),
)) + "\n", encoding="utf-8")
r = dinamico.informe(real_carpeta)
assert [(p["pid"], p["metodo"], p["url"], p["agente"]) for p in r["fakenet"]["http"]] == [
    ("2776", "POST", "http://198.51.100.7/gate.php", "curl/8.8.0"), ("2140", "GET", "http://remany-prueba.example/ruta/prueba?x=1", "remany-prueba/1.0")], r["fakenet"]
assert not any("microsoft" in url or "msftconnecttest" in url for url in r["urls_muestra"]), r["urls_muestra"]
# Si otro proceso pide otro puerto entre medias, la petición del 80 sigue siendo de quien pidió el 80 (con «el último Diverter» se perdía)
(real_carpeta / "fakenet.log").write_text(
    "11/03/26 11:43:00 PM [          Diverter] curl.exe (2140) requested TCP 192.0.2.123:80\n"
    "11/03/26 11:43:00 PM [          Diverter] otro.exe (9999) requested TCP 192.0.2.123:443\n"
    "11/03/26 11:43:00 PM [    HTTPListener80]   GET /tarde HTTP/1.1\n"
    "11/03/26 11:43:00 PM [    HTTPListener80]   Host: tarde.example\n", encoding="utf-8")
assert [(p["pid"], p["url"]) for p in dinamico.informe(real_carpeta)["fakenet"]["http"]] == [("2140", "http://tarde.example/tarde")]


# Las mayúsculas de la ruta de la muestra no cuentan; la carpeta sí tiene que ser entera (ni «muestra» a secas, ni «muestra-otra», ni el lanzador son la muestra)
r = dinamico.informe(noriben_json(tmp / "inf-may", [evento_proceso("cmd.exe", "1", r'"c:\REMANY-TRABAJO\Muestra\X.EXE" /s', "2")],
                                  [evento("CreateFile", "x.exe", "2", path="C:\\a", hash_type="", hash="")]))
assert [p["pid"] for p in r["procesos"]] == ["2"] and [f["ruta"] for f in r["ficheros"]] == ["C:\\a"], r
# Los resultados grabados cuando la app se llamaba Argos llevan la carpeta con el nombre de entonces: la muestra se sigue encontrando
r = dinamico.informe(noriben_json(tmp / "inf-antes", [evento_proceso("cmd.exe", "1", r'"C:\argos-trabajo\muestra\x.exe" /s', "2")],
                                  [evento("CreateFile", "x.exe", "2", path="C:\\a", hash_type="", hash="")]))
assert [p["pid"] for p in r["procesos"]] == ["2"] and [f["ruta"] for f in r["ficheros"]] == ["C:\\a"], r
r = dinamico.informe(noriben_json(tmp / "inf-no", [evento_proceso("a", "1", r"C:\remany-trabajo\muestra", "2"), evento_proceso("a", "1", r"C:\remany-trabajo\muestra-otra\x.exe", "3"),
                                                   evento_proceso("a", "1", r"C:\remany-trabajo\lanza-muestra.cmd", "4")], [evento("CreateFile", "x", "1", path="p")]))
assert r["procesos"] == [] and r["ficheros"] == [] and r["totales"]["procesos"] == 3, r
# Sin eventos de la muestra (la carpeta 192806 de la prueba real, de antes del lanzador) o sin Noriben_*.txt: listas vacías, no un error
r = dinamico.informe(noriben_json(tmp / "inf-vacio"))
assert r["procesos"] == r["ficheros"] == r["registro"] == r["red"] == [] and r["totales"] == {"procesos": 0, "ficheros": 0, "registro": 0, "red": 0}
(tmp / "inf-vacio" / "Noriben_t.txt").unlink()
assert dinamico.informe(tmp / "inf-vacio")["informe"] is None and "sin informe legible" in pantalla(tmp / "no-existe")

# Dato hostil: lo que no es un dict, un pid o un campo que no es un str, listas y cadenas enormes: se descarta o se recorta, sin excepción
enorme = "A" * 100_000
procesos = [
    "una cadena", None, 7, [1, 2], {}, {"pid": 6056, "child_pid": "5460", "cmdline": ORDEN_RAIZ, "process": "cmd.exe"},  # pid como número
    {"pid": "6056", "child_pid": 5460, "cmdline": ORDEN_RAIZ, "process": "cmd.exe"}, {"pid": "6056", "child_pid": "5460", "cmdline": ["no", "str"], "process": "cmd.exe"},
    evento_proceso("cmd.exe", "6056", "C:\\remany-trabajo\\muestra\\x.exe " + enorme, "5460"),  # la raíz de verdad, con una orden enorme
    evento_proceso(enorme, "5460", "y", "6960"),  # y un nombre de proceso enorme
]
ficheros = [
    [], "texto", evento("CreateFile", "cmd.exe", 5460, path="pid número"), evento("CreateFile", "cmd.exe", "5460", path=["no str"]), evento("CreateFile", "cmd.exe", "5460"),
    evento("RenameFile", "cmd.exe", "5460", **{"from": 1, "to": "b"}), evento("CreateFile", "cmd.exe", "5460", path="bien"),
] + [evento("CreateFile", "cmd.exe", "5460", path=f"C:\\f{i}") for i in range(300)]
registro = [evento("RegSetValue", "reg.exe", "6960", path="HKCU\\x", data=5), evento("RegSetValue", "reg.exe", "6960", path="HKCU\\y", data=enorme)]
carpeta_hostil = noriben_json(tmp / "inf-hostil", procesos, ficheros, registro, hosts=["ok", 5, None, {"a": 1}, enorme] + ["x"] * 300)
r = dinamico.informe(carpeta_hostil)
assert r["recortado"] is True and [p["pid"] for p in r["procesos"]] == ["5460", "6960"], r["procesos"]
assert len(r["procesos"][0]["orden"]) == TOPE_C and r["procesos"][0]["orden"].startswith("C:\\remany-trabajo\\muestra\\x.exe AAA") and len(r["procesos"][1]["padre"]) == TOPE_C
assert len(r["ficheros"]) == TOPE_E and r["ficheros"][0]["ruta"] == "bien" and r["de_la_muestra"]["ficheros"] == 301 and r["totales"]["ficheros"] == len(ficheros)
assert [(e["ruta"], len(e["dato"])) for e in r["registro"]] == [("HKCU\\y", TOPE_C)] and r["totales"]["registro"] == 2 and r["totales"]["procesos"] == len(procesos)
assert len(r["hosts"]) == TOPE_E and r["hosts"][:2] == ["ok", "A" * TOPE_C], len(r["hosts"])
assert all(len(valor) <= TOPE_C for seccion in ("procesos", "ficheros", "registro", "red") for e in r[seccion] for valor in e.values())
assert json.loads(json.dumps(r)) == r
impreso = pantalla(carpeta_hostil)
assert "Ficheros:    301 de la muestra (de 307 en total)" in impreso and "  … y 281 más (todo en Noriben_t.txt)" in impreso, impreso
assert impreso.count("  CreateFile  cmd.exe  ") == 20  # solo 20 líneas por sección
# Un informe que no es lo que Noriben escribe: ni una lista donde debe, ni un diccionario, ni JSON; el anidamiento extremo no tira remAny
for contenido in ('{"processes": {}, "files": [], "registry": [], "network": []}', '[1, 2]', '"texto"', '{"processes": [], "files": [], "registry": []}', "[" * 200_000 + "]" * 200_000):
    (tmp / "inf-vacio" / "Noriben_t.json").write_text(contenido)
    assert dinamico.informe(tmp / "inf-vacio") is None, contenido[:40]
(tmp / "inf-vacio" / "Noriben_t.json").write_text(json.dumps({"processes": [], "files": [], "registry": [], "network": [], "unique_hosts": "abc"}))
assert dinamico.informe(tmp / "inf-vacio")["hosts"] == []  # unique_hosts que no es una lista; y si falta, tampoco es un error
# Una cadena de 30.000 procesos escrita al revés (el hijo antes que el padre) se recorre en un instante y entera
inicio = time.monotonic()
cadena = [evento_proceso("a", str(i), "x", str(i + 1)) for i in range(1, 30_001)][::-1] + [evento_proceso("lanza", "0", "C:\\remany-trabajo\\muestra\\m.exe", "1")]
r = dinamico.informe(noriben_json(tmp / "inf-cadena", cadena))
assert r["de_la_muestra"]["procesos"] == 30_001 and len(r["procesos"]) == TOPE_E and time.monotonic() - inicio < 10, r["de_la_muestra"]

# mostrar_dinamico escapa lo que viene del informe: una orden, un proceso, una ruta o un dato con saltos de línea y secuencias de escape no pueden fingir líneas
orden = "C:\\remany-trabajo\\muestra\\x.exe\nFicheros:    0 de la muestra (de 0 en total)\x1b[31mROJO"
carpeta_esc = noriben_json(
    tmp / "inf-esc", [evento_proceso("cmd.exe", "1", orden, "2")],
    [evento("CreateFile", "p\nroceso", "2", path="C:\\a\x1b[2J", hash_type="", hash="")],
    [evento("RegSetValue", "reg\x07.exe", "2", path="HKCU\\x\r\nRegistro:    falso", data="d\x1b]0;titulo\x07")],
)
impreso = pantalla(carpeta_esc)
assert "\x1b" not in impreso and "\x07" not in impreso and "\r" not in impreso, ascii(impreso)
assert "x.exe\\nFicheros:    0 de la muestra (de 0 en total)\\x1b[31mROJO" in impreso and "p\\nroceso" in impreso and "C:\\a\\x1b[2J" in impreso, impreso
assert [linea for linea in impreso.splitlines() if linea.startswith("Ficheros:")] == ["Ficheros:    1 de la muestra (de 1 en total)"]  # la cabecera falsa solo sale escapada
assert [linea for linea in impreso.splitlines() if linea.startswith("Registro:")] == ["Registro:    1 de la muestra (de 1 en total)"]

# 5f. etw.json: con la red apagada, lo que la muestra intentó conectar y las inyecciones solo las ve ETW. informe() las une a lo de Noriben y sigue a la muestra por ellas
def etw_json(carpeta, **listas):
    """Escribe en la carpeta un etw.json con esas listas (las que falten, vacías)."""
    datos = {"procesos": [], "dns": [], "red": [], "accesos": [], "hilos_remotos": [], "recortado": False, **listas}
    (carpeta / "etw.json").write_text(json.dumps(datos), encoding="utf-8")
    return carpeta


def con_hora(evento_noriben, hora):
    return {**evento_noriben, "timestamp": hora}


# La raíz (cmd.exe 5460) lanza python.exe (6960), que consulta un nombre, conecta a una IP sin ruta, crea un hilo remoto en explorer.exe (2200, que ya estaba) a las 19:40:00,
# lo hace también en su hijo ping.exe (7100), y explorer, ya inyectado, inyecta a su vez en el 4400. Todo lo demás (1152, 9000...) es el ruido de Windows
# Las horas de Noriben y las de ETW son de la misma máquina: el CreateProcess de Noriben llega unos ms DESPUÉS del arranque del mismo proceso en ETW (medido: de 2 a 82 ms),
# y la instancia de cada pid se decide con esas horas (por eso las de aquí coinciden con las de etw_procesos)
procesos = [
    evento_proceso("python.exe", "4000", r"C:\remany-trabajo\lanza-muestra.cmd", "6056"),  # el lanzador: no es la muestra
    con_hora(evento_proceso("cmd.exe", "6056", ORDEN_RAIZ, "5460"), "19:39:40,0300000"),
    con_hora(evento_proceso("cmd.exe", "5460", "python.exe -I x.py", "6960"), "19:39:45,0300000"),
    evento_proceso("svchost.exe", "1152", "wmiadap.exe /R /T", "7760"),
]
ficheros = [
    con_hora(evento("CreateFile", "python.exe", "6960", path="C:\\suelto.exe", hash_type="", hash=""), "19:39:46,0000000"),
    con_hora(evento("CreateFile", "explorer.exe", "2200", path="C:\\antes.tmp", hash_type="", hash=""), "19:39:30,0000000"),  # explorer ANTES de la inyección: no es la muestra
    con_hora(evento("CreateFile", "explorer.exe", "2200", path="C:\\despues.tmp", hash_type="", hash=""), "19:40:30,5000000"),  # y después, sí
    con_hora(evento("CreateFile", "explorer.exe", "2200", path="C:\\sin-hora.tmp", hash_type="", hash=""), "ayer"),  # sin hora que se entienda no se puede atribuir
    evento("DeleteFile", "svchost.exe", "1152", path="C:\\ruido"),
]
registro = [evento("RegSetValue", "winlogon.exe", "3300", path="HKLM\\ruido", data="1")]  # solo sirve para saber cómo se llama el 3300
red = [{"timestamp": "t", "protocol": "TCP", "direction": "Send", "process": "ping.exe", "pid": "7100", "server": "127.0.0.1:9"}]
HILO = "0x7FFD21C20E50"
etw_procesos = [
    {"pid": "5460", "padre": "6056", "imagen": "cmd.exe", "hora": "19:39:40,0000000"},
    {"pid": "6960", "padre": "5460", "imagen": "python.exe", "hora": "19:39:45,0000000"},
    {"pid": "7100", "padre": "6960", "imagen": "ping.exe", "hora": "19:39:50,0000000"},  # un hijo que Noriben no vio
    {"pid": "9000", "padre": "1152", "imagen": "ruido.exe", "hora": "19:39:50,0000000"},
]
etw_dns = [
    {"pid": "6960", "nombre": "remany.example", "tipo": "1", "estado": "9701", "hora": "19:39:55,0000000"},  # el pid es el de ClientPID
    {"pid": "1152", "nombre": "ruido.example", "tipo": "1", "estado": "9701", "hora": "19:39:56,0000000"},
    {"pid": "2200", "nombre": "antes.example", "tipo": "28", "estado": "9701", "hora": "19:39:59,9999999"},
    {"pid": "2200", "nombre": "despues.example", "tipo": "28", "estado": "9701", "hora": "19:40:20,0000000"},
]
etw_red = [
    {"pid": "6960", "protocolo": "TCP", "direccion": "203.0.113.5:443", "estado": "0xC000023C", "hora": "19:39:57,0000000"},
    {"pid": "6960", "protocolo": "UDP", "direccion": "203.0.113.5:53", "estado": "0xC000023C", "hora": "19:39:58,0000000"},
    {"pid": "1152", "protocolo": "TCP", "direccion": "10.0.0.9:80", "estado": "0x0", "hora": "19:39:58,0000000"},
    {"pid": "2200", "protocolo": "TCP", "direccion": "198.51.100.7:8080", "estado": "0xC0000236", "hora": "19:39:59,0000000"},  # explorer antes
    {"pid": "2200", "protocolo": "TCP", "direccion": "198.51.100.8:8080", "estado": "0xC0000236", "hora": "19:40:10,0000000"},  # explorer después
    {"pid": "6960", "protocolo": "TCP", "direccion": "[2001:db8::1]:443", "estado": "0x80070005", "hora": "19:40:11,0000000"},  # IPv6; un estado que no se traduce sale tal cual
]
etw_accesos = [
    {"pid": "6960", "destino": "3300", "permisos": "1066", "hora": "19:39:58,5000000"},  # 0x42a, sin hilo remoto después: indicio
    {"pid": "6960", "destino": "2200", "permisos": "1066", "hora": "19:39:59,9000000"},  # a explorer, al que sí le crea un hilo: es una inyección, no un indicio
    {"pid": "6960", "destino": "7100", "permisos": "42", "hora": "19:39:51,0000000"},  # a su propio hijo, que está en el árbol: nada
    {"pid": "1152", "destino": "3300", "permisos": "1066", "hora": "19:39:58,0000000"},  # lo hace el ruido
    {"pid": "6960", "destino": "3300", "permisos": "1024", "hora": "19:39:58,7000000"},  # solo consultar: no sirve para inyectar
]
etw_hilos = [
    {"pid": "6960", "destino": "2200", "hilo": "3960", "inicio": HILO, "hora": "19:40:00,0000000"},
    {"pid": "6960", "destino": "7100", "hilo": "3961", "inicio": HILO, "hora": "19:40:05,0000000"},  # contra su propio hijo (lo típico: crear el proceso e inyectarle)
    {"pid": "2200", "destino": "4400", "hilo": "3962", "inicio": "0x1", "hora": "19:41:00,0000000"},  # explorer, ya inyectado, inyecta en otro: entra también
    {"pid": "2200", "destino": "4401", "hilo": "3963", "inicio": "0x2", "hora": "19:39:00,0000000"},  # explorer ANTES de ser inyectado: no es la muestra
    {"pid": "1152", "destino": "9100", "hilo": "1", "inicio": "0x3", "hora": "19:40:00,0000000"},  # lo hace el ruido
    {"pid": "6960", "destino": "6960", "hilo": "2", "inicio": "0x4", "hora": "19:40:01,0000000"},  # en sí mismo: no es remoto
]
carpeta_etw = noriben_json(tmp / "inf-etw", procesos, ficheros, registro, red, hosts=["10.0.0.1"])
etw_json(carpeta_etw, procesos=etw_procesos, dns=etw_dns, red=etw_red, accesos=etw_accesos, hilos_remotos=etw_hilos)
sin_etw = dinamico.informe(noriben_json(tmp / "inf-sin-etw", procesos, ficheros, registro, red, hosts=["10.0.0.1"]))
assert sin_etw["etw"].startswith("sin etw.json"), sin_etw["etw"]  # sin etw.json todo sale como antes, y lo dice
r = dinamico.informe(carpeta_etw)
assert r["etw"].startswith("grabado en todo el sistema: 4 procesos, 4 consultas DNS, 6 intentos de conexión, 6 hilos remotos y 5 aperturas"), r["etw"]
# procesos: primero las inyecciones (por hora) y los indicios, luego lo de Noriben. Del 4400 no se sabe qué es; una pareja creador-destino sale una sola vez
assert r["procesos"][:4] == [
    {"pid": "2200", "padre": "python.exe", "orden": f"INYECCIÓN: hilo remoto en explorer.exe (pid 2200) desde python.exe (pid 6960), inicio {HILO}"},
    {"pid": "7100", "padre": "python.exe", "orden": f"INYECCIÓN: hilo remoto en ping.exe (pid 7100) desde python.exe (pid 6960), inicio {HILO}"},
    {"pid": "4400", "padre": "explorer.exe", "orden": "INYECCIÓN: hilo remoto en desconocido (pid 4400) desde explorer.exe (pid 2200), inicio 0x1"},
    {"pid": "3300", "padre": "python.exe", "orden": "INDICIO: abrió winlogon.exe (pid 3300) con permiso de crear hilos, operar en la memoria, escribir en la memoria (0x42a)"},
], r["procesos"]
assert [p["pid"] for p in r["procesos"][4:]] == ["5460", "6960"] and len(r["procesos"]) == 6  # lo de Noriben: la raíz y su hijo; ni el lanzador ni el ruido
# ficheros: lo de explorer solo desde que se le inyectó (19:40:00); el que no tiene hora entendible, fuera
assert [f["ruta"] for f in r["ficheros"]] == ["C:\\suelto.exe", "C:\\despues.tmp"], r["ficheros"]
assert r["registro"] == []  # el 3300 no es de la muestra: solo se le abrió
# red: primero, por hora, los intentos de ETW del árbol (ni el ruido ni explorer antes de la inyección), con el estado en palabras; luego lo de Noriben
assert r["red"][-1] == {"protocolo": "TCP", "direccion": "Send", "proceso": "ping.exe", "servidor": "127.0.0.1:9"}
assert r["red"][:-1] == [
    {"protocolo": "DNS", "direccion": "intento", "proceso": "python.exe", "servidor": "remany.example (A) (sin registros en la caché)"},
    {"protocolo": "TCP", "direccion": "intento", "proceso": "python.exe", "servidor": "203.0.113.5:443 (red inalcanzable)"},
    {"protocolo": "UDP", "direccion": "intento", "proceso": "python.exe", "servidor": "203.0.113.5:53 (red inalcanzable)"},
    {"protocolo": "TCP", "direccion": "intento", "proceso": "explorer.exe", "servidor": "198.51.100.8:8080 (conexión rechazada)"},
    {"protocolo": "TCP", "direccion": "intento", "proceso": "python.exe", "servidor": "[2001:db8::1]:443 (0x80070005)"},
    {"protocolo": "DNS", "direccion": "intento", "proceso": "explorer.exe", "servidor": "despues.example (AAAA) (sin registros en la caché)"},
], r["red"]
assert r["hosts"] == ["10.0.0.1", "203.0.113.5", "198.51.100.8", "2001:db8::1", "remany.example", "despues.example"], r["hosts"]
# hosts_muestra: sin el 10.0.0.1 de Noriben (de todo el sistema), por hora los intentos de ETW de la muestra (sin repetir la IP del TCP y el UDP) y detrás los servidores de
# Noriben, menos el 127.0.0.1 del ping: el bucle local no es un host que contactar (ruido_del_montaje); sigue en la lista de red
assert r["hosts_muestra"] == ["remany.example", "203.0.113.5", "198.51.100.8", "2001:db8::1", "despues.example"], r["hosts_muestra"]
assert r["red"][-1]["servidor"] == "127.0.0.1:9"
# ruido_del_montaje(): el bucle local y la red falsa de la VM (su IP, la puerta de enlace y la IP de las respuestas falsas de FakeNet-NG), también como PTR
for ruido in ("127.0.0.1", "127.5.5.5", "::1", "localhost", "LocalHost.", "192.168.249.123", "192.168.249.254", "192.0.2.123", "123.249.168.192.in-addr.arpa", "1.0.0.127.in-addr.arpa."):
    assert dinamico.ruido_del_montaje(ruido), ruido
for real_ in ("192.0.2.124", "192.168.249.1", "10.0.0.1", "remany.example", "8.8.8.8.in-addr.arpa", "evil.com", "", None, 5):
    assert not dinamico.ruido_del_montaje(real_), real_
from remany import vm as modulo_vm  # noqa: E402 (aquí, para no cargar la VM en todo el test)
assert (dinamico.IP_RED_FALSA, dinamico.PUERTA_RED_FALSA) == (modulo_vm.IP_INVITADO, modulo_vm.PUERTA)
assert sin_etw["hosts_muestra"] == []  # sin etw.json, solo lo de Noriben: el ping 7100 solo cuelga de la muestra según ETW
# totales: todo lo que vio cada fuente; de la muestra: lo que se le atribuye. Procesos = Noriben + hilos remotos + accesos; red = Noriben + conexiones + consultas DNS
assert r["totales"] == {"procesos": 4 + 6 + 5, "ficheros": 5, "registro": 1, "red": 1 + 6 + 4}, r["totales"]
assert r["de_la_muestra"] == {"procesos": 2 + 4, "ficheros": 2, "registro": 0, "red": 1 + 6}, r["de_la_muestra"]
assert r["recortado"] is False and json.loads(json.dumps(r)) == r
impreso = pantalla(carpeta_etw)
for trozo in ("ETW:         grabado en todo el sistema: 4 procesos", "Procesos:    6 de la muestra (de 15 en total)", "Red:         7 de la muestra (de 11 en total)",
              f"  2200  INYECCIÓN: hilo remoto en explorer.exe (pid 2200) desde python.exe (pid 6960), inicio {HILO}  (padre: python.exe)\n",
              "  DNS intento  python.exe  remany.example (A) (sin registros en la caché)\n", "  TCP intento  python.exe  203.0.113.5:443 (red inalcanzable)\n",
              "  UDP intento  python.exe  203.0.113.5:53 (red inalcanzable)\n", "  3300  INDICIO: abrió winlogon.exe (pid 3300) con permiso de crear hilos"):
    assert trozo in impreso, (trozo, impreso)
assert not any(ruido in impreso for ruido in ("ruido", "10.0.0.9", "antes.tmp", "4401", "9100", "sin-hora", "1152")), impreso

# Lo que escribió el invitado es dato no fiable: etw.json que dice {"error"}, ilegible, enorme o hostil no tumba nada y deja el informe como si no existiera
carpeta_h = noriben_json(tmp / "inf-etw-hostil", procesos, ficheros, registro, red, hosts=["10.0.0.1"])


def sin_clave_etw(informe_):
    return {clave: valor for clave, valor in informe_.items() if clave != "etw"}


for contenido, estado in (
    (json.dumps({"error": "logman terminó con código 5: Acceso denegado"}), "no se pudo grabar: logman terminó con código 5: Acceso denegado"),
    (json.dumps({"error": ["no", "str"]}), "no se pudo grabar: etw.json con un error que no se esperaba"),
    (json.dumps({"error": "E" * 100_000}), "no se pudo grabar: " + "E" * TOPE_C),
    (json.dumps({"error": "falla", **{"dns": [{"pid": "6960", "nombre": "x", "tipo": "1", "estado": "", "hora": "19:39:55,0"}]}}), "no se pudo grabar: falla"),  # con error no se usa nada más
    ("esto no es json", "etw.json ilegible"), ("[1, 2]", "etw.json ilegible"), ('"texto"', "etw.json ilegible"), ("[" * 200_000 + "]" * 200_000, "etw.json ilegible"),
):
    (carpeta_h / "etw.json").write_text(contenido, encoding="utf-8")
    hostil = dinamico.informe(carpeta_h)
    assert hostil["etw"] == estado, (hostil["etw"], estado)
    assert sin_clave_etw(hostil) == sin_clave_etw(sin_etw) and "INYECCIÓN" not in str(hostil), contenido[:40]
(carpeta_h / "etw.json").unlink()
(carpeta_h / "etw.json").mkdir()  # una carpeta con ese nombre
assert dinamico.informe(carpeta_h)["etw"] == "etw.json ilegible"
(carpeta_h / "etw.json").rmdir()
tope_real = dinamico.TOPE_LECTURA
dinamico.TOPE_LECTURA = (carpeta_h / "Noriben_t.json").stat().st_size  # lo justo para leer el de Noriben
etw_json(carpeta_h, procesos=[{"pid": "1", "padre": "2", "imagen": "x" * dinamico.TOPE_LECTURA, "hora": "19:39:50,0"}])
assert dinamico.informe(carpeta_h)["etw"] == "etw.json ilegible"  # demasiado grande para leerlo
dinamico.TOPE_LECTURA = tope_real
# Listas que no son listas, entradas que no son diccionarios, campos que no son texto, horas que no lo son, permisos que no son números: se descartan una a una
basura = {"pid": ["6960"], "destino": {"a": 1}, "hilo": 3, "inicio": None, "hora": "19:40:00,0000000"}
etw_json(carpeta_h, procesos="no es una lista", dns=5, red={"a": 1}, accesos=None, hilos_remotos=[1, "x", None, [], {}, basura,
         {"pid": 6960, "destino": "2200", "hilo": "1", "inicio": "0x1", "hora": "19:40:00,0000000"},  # el pid es un número
         {"pid": "6960", "destino": "2200", "hilo": "1", "inicio": "0x1", "hora": "ayer"},  # la hora no se entiende
         {"pid": "6960", "destino": "2200", "hilo": "1", "inicio": "0x1", "hora": 5},
         {"pid": "6960", "destino": "2200", "hilo": "1", "inicio": "0x1"}])  # sin hora
hostil = dinamico.informe(carpeta_h)
assert sin_clave_etw(hostil) == sin_clave_etw(sin_etw) and hostil["etw"].startswith("grabado en todo el sistema: 0 procesos, 0 consultas DNS, 0 intentos de conexión, 0 hilos"), hostil["etw"]
etw_json(carpeta_h, accesos=[{"pid": "6960", "destino": "3300", "permisos": "abc", "hora": "19:40:00,0"}, {"pid": "6960", "destino": "3300", "permisos": 42, "hora": "19:40:00,0"},
                             {"pid": "6960", "destino": "3300", "permisos": "1_0x", "hora": "19:40:00,0"}])
assert sin_clave_etw(dinamico.informe(carpeta_h)) == sin_clave_etw(sin_etw)
# Textos largos y listas largos: se recortan (y se dice); solo se leen TOPE_ETW entradas de cada lista y el informe no pasa de TOPE_ENTRADAS
largo = "A" * 1000
inicio = time.monotonic()
etw_json(carpeta_h, procesos=[{"pid": str(7000 + i), "padre": "6960", "imagen": largo, "hora": "19:39:50,0"} for i in range(5000)],
         dns=[{"pid": "6960", "nombre": largo, "tipo": largo, "estado": largo, "hora": "19:39:55,0"}] * 5000,
         red=[{"pid": "6960", "protocolo": largo, "direccion": largo, "estado": largo, "hora": "19:39:55,0"}] * 3,
         hilos_remotos=[{"pid": "6960", "destino": str(8000 + i), "hilo": "1", "inicio": largo, "hora": f"19:40:{i % 60:02d},{i:07d}"} for i in range(5000)])
hostil = dinamico.informe(carpeta_h)
assert time.monotonic() - inicio < 10 and hostil["recortado"] is True
assert len(hostil["procesos"]) == TOPE_E == len(hostil["red"]) and hostil["de_la_muestra"]["procesos"] == 2 + 2000 and hostil["de_la_muestra"]["red"] == 1 + 2000 + 3, hostil["de_la_muestra"]  # el 1: el ping 7100 de Noriben, que ahora sí cuelga de 6960
assert hostil["totales"]["procesos"] == 4 + 2000 and hostil["totales"]["red"] == 1 + 3 + 2000  # de las listas de etw.json solo se leen 2000 entradas
assert all(len(valor) <= TOPE_C for seccion in ("procesos", "ficheros", "registro", "red") for e in hostil[seccion] for valor in e.values()) and json.loads(json.dumps(hostil)) == hostil
assert len(hostil["etw"]) < 400  # el estado es una frase corta, no se vuelca lo que trae
# 5000 consultas y conexiones al mismo host de 1000 caracteres: uno, recortado (el 127.0.0.1 del ping no: es el bucle local, ruido_del_montaje)
assert hostil["hosts_muestra"] == ["A" * TOPE_C], [len(h) for h in hostil["hosts_muestra"]]
(carpeta_h / "etw.json").unlink()

# 5g. Pid reciclados. Medido: el 3900 era python.exe (la muestra) y al terminar Windows se lo dio a un WmiPrvSE.exe; dentro del Espacio aislado los pid se reciclan enseguida (el
# 8 se vio reutilizado). Un pid solo no dice de qué proceso se habla: hace falta la hora. El nombre de un pid a una hora es el del último arranque (ETW) de ese pid a esa hora o
# antes; y lo que hace un proceso es de la muestra solo si la instancia de ese pid viva entonces es la del árbol
def arranque(pid, padre, imagen, hora):
    return {"pid": pid, "padre": padre, "imagen": imagen, "hora": hora}


procesos = [
    con_hora(evento_proceso("cmd.exe", "3768", ORDEN_RAIZ, "2416"), "15:40:41,2614727"),  # la raíz (Noriben apunta el CreateProcess unos ms después del arranque de ETW)
    con_hora(evento_proceso("cmd.exe", "2416", "python.exe -I x.py", "3900"), "15:40:47,2298878"),
    con_hora(evento_proceso("python.exe", "3900", "ping -n 30 127.0.0.1", "6272"), "15:41:13,5091770"),
    con_hora(evento_proceso("WmiPrvSE.exe", "3900", "wmiprvse hijo", "7001"), "15:41:48,5000000"),  # lo crea el OTRO 3900: no es de la muestra
]
ficheros = [
    con_hora(evento("CreateFile", "python.exe", "3900", path="C:\\suelto.exe", hash_type="", hash=""), "15:41:00,0000000"),
    con_hora(evento("CreateFile", "WmiPrvSE.exe", "3900", path="C:\\wmi.log", hash_type="", hash=""), "15:41:50,0000000"),
    con_hora(evento("CreateFile", "tracert.exe", "8", path="C:\\segundo.tmp", hash_type="", hash=""), "15:41:22,0000000"),  # el 8 de la muestra, por segunda vez
    con_hora(evento("CreateFile", "svchost.exe", "8", path="C:\\ajeno.tmp", hash_type="", hash=""), "15:41:35,0000000"),  # el 8 ajeno
]
registro = [
    con_hora(evento("RegSetValue", "a.exe", "5000", path="HKCU\\antes", data="1"), "15:40:00,0000000"),  # Noriben vio al 5000 como a.exe, y luego como b.exe
    con_hora(evento("RegSetValue", "b.exe", "5000", path="HKCU\\despues", data="2"), "15:41:00,0000000"),
]
etw_procesos = [
    arranque("2416", "3768", "cmd.exe", "15:40:41,2311513"),
    arranque("3900", "2416", "python.exe", "15:40:47,1481268"),
    arranque("8", "2416", "ping.exe", "15:40:50,0000000"),  # un hijo de la muestra...
    arranque("6272", "3900", "PING.EXE", "15:41:13,4993442"),
    arranque("8", "2416", "tracert.exe", "15:41:20,0000000"),  # ...el mismo pid otra vez, también de la muestra...
    arranque("8", "996", "svchost.exe", "15:41:30,0000000"),  # ...y por fin de alguien ajeno
    arranque("3900", "996", "WmiPrvSE.exe", "15:41:46,3630130"),  # el 3900 ya no es python
    arranque("7001", "3900", "foo.exe", "15:41:48,4000000"),  # hijo del WmiPrvSE
]
etw_red = [
    {"pid": "8", "protocolo": "TCP", "direccion": "192.0.2.1:80", "estado": "0xC0000236", "hora": "15:40:51,0000000"},
    {"pid": "3900", "protocolo": "TCP", "direccion": "203.0.113.5:443", "estado": "0xC000023C", "hora": "15:41:13,4466879"},
    {"pid": "3900", "protocolo": "UDP", "direccion": "203.0.113.5:53", "estado": "0xC000023C", "hora": "15:41:13,4526871"},
    {"pid": "8", "protocolo": "TCP", "direccion": "192.0.2.2:80", "estado": "0xC0000236", "hora": "15:41:21,0000000"},
    {"pid": "8", "protocolo": "TCP", "direccion": "192.0.2.3:80", "estado": "0x0", "hora": "15:41:31,0000000"},  # el 8 ajeno
    {"pid": "7001", "protocolo": "TCP", "direccion": "198.51.100.10:80", "estado": "0x0", "hora": "15:41:49,0000000"},  # el hijo del WmiPrvSE
    {"pid": "3900", "protocolo": "TCP", "direccion": "198.51.100.9:443", "estado": "0x0", "hora": "15:41:50,0000000"},  # el WmiPrvSE
]
etw_dns = [
    {"pid": "3900", "nombre": "muestra.example", "tipo": "1", "estado": "9701", "hora": "15:41:14,0000000"},
    {"pid": "3900", "nombre": "wmi.example", "tipo": "1", "estado": "9701", "hora": "15:41:51,0000000"},
]
etw_hilos = [
    {"pid": "2416", "destino": "5000", "hilo": "1", "inicio": "0x1", "hora": "15:40:45,0000000"},  # un proceso que ya estaba: ETW no vio su arranque, Noriben sí lo que hacía
    {"pid": "3900", "destino": "5000", "hilo": "2", "inicio": "0x2", "hora": "15:41:05,0000000"},
    {"pid": "3900", "destino": "6272", "hilo": "6312", "inicio": "0x7FFA2F790E50", "hora": "15:41:15,0263960"},
    {"pid": "3900", "destino": "7777", "hilo": "3", "inicio": "0x3", "hora": "15:41:55,0000000"},  # el WmiPrvSE: no es una inyección de la muestra
]
carpeta_pid = noriben_json(tmp / "inf-pid", procesos, ficheros, registro)
etw_json(carpeta_pid, procesos=etw_procesos, dns=etw_dns, red=etw_red, hilos_remotos=etw_hilos)
r = dinamico.informe(carpeta_pid)
# Las inyecciones, con el nombre del pid A ESA HORA: quien inyectó el 3900 a las 15:41:15 era python.exe (ahora ese pid es un WmiPrvSE); los dos hilos al 5000 llevan el nombre que Noriben
# le vio en cada momento, y el 6272 el de su arranque. La que sale del WmiPrvSE (15:41:55) no está
assert r["procesos"][:3] == [
    {"pid": "5000", "padre": "cmd.exe", "orden": "INYECCIÓN: hilo remoto en a.exe (pid 5000) desde cmd.exe (pid 2416), inicio 0x1"},
    {"pid": "5000", "padre": "python.exe", "orden": "INYECCIÓN: hilo remoto en b.exe (pid 5000) desde python.exe (pid 3900), inicio 0x2"},
    {"pid": "6272", "padre": "python.exe", "orden": "INYECCIÓN: hilo remoto en PING.EXE (pid 6272) desde python.exe (pid 3900), inicio 0x7FFA2F790E50"},
], r["procesos"]
assert [p["pid"] for p in r["procesos"][3:]] == ["2416", "3900", "6272"] and len(r["procesos"]) == 6, r["procesos"]  # lo de Noriben: sin el hijo (7001) que creó el WmiPrvSE
assert [f["ruta"] for f in r["ficheros"]] == ["C:\\suelto.exe", "C:\\segundo.tmp"], r["ficheros"]  # ni el wmi.log del otro 3900 ni el ajeno.tmp del otro 8
assert [(e["ruta"]) for e in r["registro"]] == ["HKCU\\despues"], r["registro"]  # el 5000 cuenta desde que se le inyectó (15:40:45), no antes
# Cada intento sale con el nombre de ESE momento (el 8 fue ping.exe y luego tracert.exe; el 3900, python.exe) y los de otras instancias del mismo pid no salen
assert [(i["protocolo"], i["proceso"], i["servidor"]) for i in r["red"]] == [
    ("TCP", "ping.exe", "192.0.2.1:80 (conexión rechazada)"), ("TCP", "python.exe", "203.0.113.5:443 (red inalcanzable)"), ("UDP", "python.exe", "203.0.113.5:53 (red inalcanzable)"),
    ("DNS", "python.exe", "muestra.example (A) (sin registros en la caché)"), ("TCP", "tracert.exe", "192.0.2.2:80 (conexión rechazada)"),
], r["red"]
assert r["hosts_muestra"] == ["192.0.2.1", "203.0.113.5", "muestra.example", "192.0.2.2"], r["hosts_muestra"]
assert r["de_la_muestra"] == {"procesos": 3 + 3, "ficheros": 2, "registro": 1, "red": 5}, r["de_la_muestra"]
impreso = pantalla(carpeta_pid)
assert "  6272  INYECCIÓN: hilo remoto en PING.EXE (pid 6272) desde python.exe (pid 3900), inicio 0x7FFA2F790E50  (padre: python.exe)\n" in impreso, impreso
assert not any(ajeno in impreso for ajeno in ("WmiPrvSE", "wmi.", "198.51.100", "192.0.2.3", "ajeno", "foo.exe", "7001", "7777")), impreso

# Un pid sin arranque en ETW que Noriben solo nombra después: ese nombre; y sin nadie que lo nombre, «desconocido» (el 4400 del test de arriba)
carpeta_n = noriben_json(tmp / "inf-pid-nombre", [con_hora(evento_proceso("cmd.exe", "3768", ORDEN_RAIZ, "2416"), "15:40:41,2614727")],
                         registro=[con_hora(evento("RegSetValue", "tarde.exe", "5000", path="HKCU\\x", data="1"), "15:50:00,0000000")])
etw_json(carpeta_n, procesos=[arranque("2416", "3768", "cmd.exe", "15:40:41,2311513")], hilos_remotos=[
    {"pid": "2416", "destino": "5000", "hilo": "1", "inicio": "0x1", "hora": "15:40:50,0000000"}, {"pid": "2416", "destino": "5001", "hilo": "2", "inicio": "0x2", "hora": "15:40:51,0000000"}])
assert [p["orden"] for p in dinamico.informe(carpeta_n)["procesos"][:2]] == [
    "INYECCIÓN: hilo remoto en tarde.exe (pid 5000) desde cmd.exe (pid 2416), inicio 0x1", "INYECCIÓN: hilo remoto en desconocido (pid 5001) desde cmd.exe (pid 2416), inicio 0x2"]

# hosts_muestra lleva el mismo tope que hosts: TOPE_ENTRADAS, cada uno recortado a TOPE_CADENA, sin repetidos y en orden; y dice que recortó
carpeta_t = noriben_json(tmp / "inf-hosts-tope", [con_hora(evento_proceso("cmd.exe", "3768", ORDEN_RAIZ, "2416"), "15:40:41,2614727")])
etw_json(carpeta_t, procesos=[arranque("2416", "3768", "cmd.exe", "15:40:41,2311513")],
         dns=[{"pid": "2416", "nombre": f"host{i % 250}.example", "tipo": "1", "estado": "", "hora": f"15:41:00,{i:07d}"} for i in range(250 + 1)])  # 250 distintos y uno repetido
r = dinamico.informe(carpeta_t)
assert r["hosts_muestra"] == [f"host{i}.example" for i in range(TOPE_E)] and r["recortado"] is True and json.loads(json.dumps(r)) == r, len(r["hosts_muestra"])
etw_json(carpeta_t, procesos=[arranque("2416", "3768", "cmd.exe", "15:40:41,2311513")], dns=[{"pid": "2416", "nombre": "h" * 600, "tipo": "1", "estado": "", "hora": "15:41:00,0"}])
r = dinamico.informe(carpeta_t)
assert r["hosts_muestra"] == ["h" * TOPE_C]

# Un informe hostil no puede volver el seguimiento por hora cuadrático: 2000 arranques del mismo pid (alternando hijo de la muestra y ajeno), 20.000 eventos de ese pid y 20.000
# CreateProcess de Noriben con él como hijo. Y el resultado es el que sale a mano: un evento es de la muestra si el último arranque de ese pid a esa hora fue hijo de la muestra
BASE = (15 * 3600 + 41 * 60) * 100  # centésimas de segundo


def hora_cs(cs):
    return f"{cs // 360000:02d}:{cs // 6000 % 60:02d}:{cs // 100 % 60:02d},{cs % 100:02d}00000"


N_ARRANQUES = dinamico.TOPE_ETW - 1  # más la raíz, justo lo que se lee de la lista
arranques_pid = [arranque("3900", "2416" if i % 2 == 0 else "996", f"x{i}.exe", hora_cs(BASE + 10 * i)) for i in range(N_ARRANQUES)]
horas_pid = [(BASE - 500 + (i * 7919) % 21000, f"C:\\f{i}") for i in range(20000)]  # (centésimas, ruta): desde 5 s antes del primer arranque hasta pasado el último
eventos_pid = [con_hora(evento("CreateFile", "x.exe", "3900", path=ruta, hash_type="", hash=""), hora_cs(cs)) for cs, ruta in horas_pid]
creaciones = [con_hora(evento_proceso(f"p{i}", f"{i + 100000}", "x", "3900"), hora_cs(BASE + (i * 104729) % 20000)) for i in range(20000)]
carpeta_c = noriben_json(tmp / "inf-pid-masa", [con_hora(evento_proceso("cmd.exe", "3768", ORDEN_RAIZ, "2416"), "15:40:41,2614727"), *creaciones], eventos_pid)
etw_json(carpeta_c, procesos=[arranque("2416", "3768", "cmd.exe", "15:40:41,2311513"), *arranques_pid])
inicio = time.monotonic()
r = dinamico.informe(carpeta_c)
assert time.monotonic() - inicio < 10, time.monotonic() - inicio
esperados = [ruta for cs, ruta in horas_pid if cs >= BASE and min((cs - BASE) // 10, N_ARRANQUES - 1) % 2 == 0]  # el arranque vivo a esa hora es el (cs - BASE) // 10: de la muestra si es par
assert r["de_la_muestra"]["ficheros"] == len(esperados) and 9000 < len(esperados) < 11000 and [f["ruta"] for f in r["ficheros"]] == esperados[:TOPE_E], (r["de_la_muestra"]["ficheros"], len(esperados))

# 2026-11-27: Procmon apunta a veces el CreateProcess de la muestra unos ms ANTES que su arranque en ETW (3 de los 7 ejecutables del banco de juegos que se escapaban):
# la raíz es ese arranque, el más cercano, y lo que hizo la muestra cuenta. Antes caía en la instancia anterior del pid y salía «sin indicios» con 0 ficheros
carpeta_a = noriben_json(tmp / "inf-antes-que-etw", [con_hora(evento_proceso("cmd.exe", "3768", ORDEN_RAIZ, "2416"), "15:40:41,2270000")],
                         [con_hora(evento("CreateFile", "x.exe", "2416", path="C:\\soltado.exe", hash_type="", hash=""), "15:40:43,0000000")])
etw_json(carpeta_a, procesos=[arranque("2416", "3768", "x.exe", "15:40:41,2311513")])
assert dinamico.informe(carpeta_a)["de_la_muestra"]["ficheros"] == 1, dinamico.informe(carpeta_a)["de_la_muestra"]
margen, dinamico.MARGEN_ARRANQUE = dinamico.MARGEN_ARRANQUE, 0  # sin margen, como antes: la prueba de que el caso es el que fallaba
assert dinamico.informe(carpeta_a)["de_la_muestra"]["ficheros"] == 0
dinamico.MARGEN_ARRANQUE = margen

# 5h. Un proceso que se cierra con un fallo lanza el informe de errores de Windows («WerFault.exe -u -p <su pid>»): ese WerFault no es la muestra y el fallo se cuenta
# (medido el 2026-11-13: 3 AsyncRAT y una QuasarRAT de 20; con la red falsa, watson.events.data.microsoft.com salía como host de la muestra). Otro WerFault.exe (con un
# pid que no es el de su padre, o de otra carpeta) sí es de la muestra: es el destino típico de un vaciado de proceso
procesos = [
    con_hora(evento_proceso("cmd.exe", "3768", ORDEN_RAIZ, "2416"), "15:40:41,2614727"),
    con_hora(evento_proceso("cmd.exe", "2416", r"%WinDir%\SysWOW64\WerFault.exe -u -p 2416 -s 1156", "5696"), "15:41:06,2000000"),  # el de Windows, por el fallo de la raíz
    con_hora(evento_proceso("cmd.exe", "2416", r"%WinDir%\SysWOW64\WerFault.exe -u -p 9999 -s 1156", "5700"), "15:41:07,2000000"),  # el pid no es el de su padre
    con_hora(evento_proceso("cmd.exe", "2416", r"%AppData%\WerFault.exe -u -p 2416 -s 1156", "5704"), "15:41:08,2000000"),  # no es el de Windows
    con_hora(evento_proceso("svchost.exe", "996", r"%WinDir%\SysWOW64\WerFault.exe -pss -s 484 -p 2416 -ip 2416", "6772"), "15:41:04,2000000"),  # el del servicio: ya era ajeno
]
ficheros = [
    con_hora(evento("CreateFile", "WerFault.exe", "5696", path=r"%AllUsersProfile%\Microsoft\Windows\WER\Temp\a.tmp", hash_type="", hash=""), "15:41:07,0000000"),
    con_hora(evento("CreateFile", "WerFault.exe", "5700", path=r"%AppData%\vaciado.exe", hash_type="", hash=""), "15:41:08,0000000"),
]
carpeta_w = noriben_json(tmp / "inf-fallo", procesos, ficheros)
etw_json(carpeta_w, procesos=[arranque("2416", "3768", "cmd.exe", "15:40:41,2311513"), arranque("6772", "996", "WerFault.exe", "15:41:04,1900000"),
                              arranque("5696", "2416", "WerFault.exe", "15:41:06,1900000"), arranque("5700", "2416", "WerFault.exe", "15:41:07,1900000"),
                              arranque("5704", "2416", "WerFault.exe", "15:41:08,1900000")],
         dns=[{"pid": pid, "nombre": nombre, "tipo": "1", "estado": "0", "hora": hora} for pid, nombre, hora in (
             ("5696", "watson.events.data.microsoft.com", "15:41:07,5000000"), ("5700", "c2.example", "15:41:08,5000000"), ("5704", "otro.example", "15:41:09,5000000"))])
r = dinamico.informe(carpeta_w)
assert r["fallos"] == 1 and r["hosts_muestra"] == ["c2.example", "otro.example"], (r["fallos"], r["hosts_muestra"])
assert [f["ruta"] for f in r["ficheros"]] == [r"%AppData%\vaciado.exe"], r["ficheros"]
assert sum("WerFault.exe" in p["orden"] for p in r["procesos"]) == 3, r["procesos"]  # las tres órdenes que lanzó la raíz siguen en la lista: la del fallo es su prueba
(carpeta_w / "etw.json").unlink()  # sin ETW (no se pudo grabar), lo mismo con lo de Noriben
r = dinamico.informe(carpeta_w)
assert r["fallos"] == 1 and [f["ruta"] for f in r["ficheros"]] == [r"%AppData%\vaciado.exe"], (r["fallos"], r["ficheros"])
assert dinamico.informe(carpeta_c)["fallos"] == 0

# 5d. La orden de terminal: el tiempo se valida (Noriben con 0 esperaría para siempre) y se imprime dónde quedaron los resultados y el resumen
res_ok = tmp / "res-ok"
res_ok.mkdir()
(res_ok / "Noriben_t.json").write_text(json.dumps({"processes": [1, 2], "files": [1, 2, 3], "registry": [1], "network": []}))  # sin eventos de verdad: solo los totales
(res_ok / "Noriben_t.txt").write_text("informe")
llamadas = []
analizar_real = dinamico.analizar
dinamico.analizar = lambda fichero, clave, tiempo: llamadas.append((fichero, clave, tiempo)) or {"resultados": res_ok, "estado": "ok", "motivo": ""}
sys.argv = ["remany", "dinamico", str(zip_cualquiera), "--clave", "prueba", "--tiempo", "30"]
salida = io.StringIO()
with contextlib.redirect_stdout(salida):
    principal.main()
assert llamadas == [(str(zip_cualquiera), "prueba", 30)]
assert str(res_ok) in salida.getvalue() and "Procesos:    0 de la muestra (de 2 en total)" in salida.getvalue(), salida.getvalue()
assert "Ficheros:    0 de la muestra (de 3 en total)" in salida.getvalue() and "Registro:    0 de la muestra (de 1 en total)" in salida.getvalue()
for malo in ("0", "5", "-1", "99999", "mucho"):
    sys.argv = ["remany", "dinamico", str(zip_cualquiera), "--clave", "prueba", "--tiempo", malo]
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            principal.main()
            raise AssertionError(f"--tiempo {malo} debía rechazarse")
        except SystemExit as salida_error:
            assert salida_error.code == 2
llamadas.clear()
sys.argv = ["remany", "dinamico", str(zip_cualquiera)]  # sin --clave: el fichero entra suelto (clave None) y con el tiempo por defecto
with contextlib.redirect_stdout(io.StringIO()):
    principal.main()
assert llamadas == [(str(zip_cualquiera), None, dinamico.TIEMPO)], llamadas
dinamico.analizar = lambda *a, **k: {"resultados": res_ok, "estado": "tiempo agotado", "motivo": "x"}  # un fallo del análisis sale con código 1
sys.argv = ["remany", "dinamico", str(zip_cualquiera), "--clave", "prueba"]
with contextlib.redirect_stdout(io.StringIO()):
    try:
        principal.main()
        raise AssertionError("un análisis fallido debía salir con código 1")
    except SystemExit as salida_error:
        assert salida_error.code == 1
dinamico.analizar = analizar_real
sys.argv = argv_real
dinamico.ruta_wsb = ruta_wsb_real

# 5e-bis. _cerrar_ventana de verdad: mata la ventana (WindowsSandboxRemoteSession.exe --id <id>) de ESA instancia y no la de otra. Las «ventanas» son copias
# de cmd.exe con ese nombre que esperan 30 s con --id en su línea de órdenes
ventana_exe = tmp / "WindowsSandboxRemoteSession.exe"
shutil.copyfile(r"C:\Windows\System32\cmd.exe", ventana_exe)
otro_id = "11111111-2222-3333-4444-555555555555"


def abrir_ventana(id_):
    return subprocess.Popen([str(ventana_exe), "/c", f"ping -n 30 127.0.0.1 > nul & rem --id {id_}"], creationflags=subprocess.CREATE_NO_WINDOW)


nuestra, ajena = abrir_ventana(ID), abrir_ventana(otro_id)
try:
    time.sleep(1)  # que arranquen
    cerrar_ventana_real(ID)
    time.sleep(1)
    assert nuestra.poll() is not None, "no cerró la ventana de su instancia"
    assert ajena.poll() is None, "cerró la ventana de OTRA instancia"
    cerrar_ventana_real("no es un id; * ?")  # un valor que no es un GUID no llega a PowerShell (y por tanto no cierra todo con un comodín)
    assert ajena.poll() is None
finally:
    for proceso in (nuestra, ajena):
        if proceso.poll() is None:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proceso.pid)], capture_output=True)
dinamico._cerrar_ventana = cerradas.append

# 5e. _wsb de verdad (con un «wsb» falso que es un .cmd): `wsb connect` deja viva la ventana del Espacio aislado, que hereda la salida. Si _wsb leyera por
# tuberías no volvería hasta que la ventana se cierre (pasó en la prueba real: ~1 min, y el tiempo máximo ni se enteraba); con ficheros, vuelve al momento
falso = tmp / "wsb-falso.cmd"
falso.write_text(f'@echo off\r\nstart /b "" "{sys.executable}" -c "import time; time.sleep(8)"\r\necho {{"Id": "x"}}\r\necho un error 1>&2\r\nexit /b 3\r\n')
dinamico.ruta_wsb = lambda: str(falso)
inicio = time.monotonic()
codigo, salida_wsb, errores_wsb = wsb_real("connect", "--id", "x")
assert time.monotonic() - inicio < 5, "_wsb esperó a la ventana que dejó viva el comando"
assert codigo == 3 and '{"Id": "x"}' in salida_wsb and "un error" in errores_wsb, (codigo, salida_wsb, errores_wsb)
# Un wsb que no responde: ErrorDinamico con un mensaje, no una traza de subprocess; y uno que ni existe
colgado = tmp / "wsb-colgado.cmd"
colgado.write_text("@echo off\r\nping -n 20 127.0.0.1 > nul\r\n")
dinamico.ruta_wsb = lambda: str(colgado)
inicio = time.monotonic()
try:
    wsb_real("list", espera=1)
    raise AssertionError("debía fallar por tiempo")
except dinamico.ErrorDinamico as error:
    assert "«wsb list» no respondió en 1 s" in str(error), error
assert time.monotonic() - inicio < 5
dinamico.ruta_wsb = lambda: str(tmp / "no-existe.exe")
try:
    wsb_real("list")
    raise AssertionError("un wsb que no existe debía fallar")
except dinamico.ErrorDinamico as error:
    assert "no se pudo lanzar wsb" in str(error)
dinamico.ruta_wsb = lambda: "wsb-falso"

# 6. El script del invitado, ejecutado AQUÍ con un Noriben falso (misma línea de órdenes, mismas salidas): deja fin.json
espec = importlib.util.spec_from_file_location("analiza_invitado", dinamico.SCRIPT_INVITADO)
analiza = importlib.util.module_from_spec(espec)
espec.loader.exec_module(analiza)

CODIGO_NORIBEN = r'''
import argparse, json, sys
from pathlib import Path
p = argparse.ArgumentParser()
for a in ("--cmd", "--timeout", "--output"):
    p.add_argument(a)
p.add_argument("--headless", action="store_true")
p.add_argument("--json", action="store_true")
a = p.parse_args()
salida = Path(a.output)
muestra = Path(a.cmd)
(salida / "Noriben_t.txt").write_bytes(f"cmd={a.cmd} existe={muestra.is_file()} timeout={a.timeout}\n<<{muestra.read_bytes().decode('utf-8')}>>".encode("utf-8"))  # bytes: sin que \r\n se convierta
(salida / "Noriben_t.csv").write_text("a,b")
(salida / "Noriben_t.json").write_text(json.dumps({"processes": [1], "files": [1, 2], "registry": [1], "network": []}))
(salida / "Noriben_t.pml").write_bytes(b"PML binario: no es un registro de texto")
(salida / "suelta.exe").write_bytes(b"MZ lo que dejo caer la muestra")
print("Noriben falso")
sys.exit(%d)
'''


def herramientas_falsas(base, codigo_salida=0, con_noriben=True):
    base.mkdir()
    if con_noriben:
        (base / "noriben" / "Noriben-abc").mkdir(parents=True)
        (base / "noriben" / "Noriben-abc" / "Noriben.py").write_text(CODIGO_NORIBEN % codigo_salida)
    (base / "procmon").mkdir()
    (base / "procmon" / "Procmon.exe").write_bytes(b"MZ")
    return base


# Un trozo REAL de la salida de tracerpt (XML) de una prueba en el Espacio aislado (Windows 11 26100, 2026-10-22): python.exe (pid 3856) hace una consulta DNS que no
# se resuelve, conecta por TCP y envía por UDP a una IP sin ruta (203.0.113.5), abre y crea un hilo remoto en ping.exe (pid 8, hijo suyo). Va entero, pero solo con los 25
# eventos que importan, sin Level/Task/Opcode/Keywords/Correlation/Channel/Computer ni RenderingInfo, y con los campos de EventData que lee el invitado. La hora local
# es la buena; el desfase «+01:59» que escribe tracerpt es falso
XML_ETW = r'''<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Guid="{9e814aad-3204-11d2-9a82-006008a86939}" />
<EventID>0</EventID>
<Version>2</Version>
<TimeCreated SystemTime="2026-10-23T00:10:26.849913700+01:59" />
<Execution ProcessID="3236" ThreadID="3876" ProcessorID="0" KernelTime="0" UserTime="0" />
</System>
<EventData>
<Data Name="SessionNameString">argosmin</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1007</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:34.667978200+01:59" />
<Execution ProcessID="1920" ThreadID="2940" ProcessorID="1" KernelTime="15" UserTime="15" />
</System>
<EventData>
<Data Name="EnterExit">       1</Data>
<Data Name="Endpoint">0xFFFFD30A8D281DE0</Data>
<Data Name="BufferLength">      38</Data>
<Data Name="Status">0x0</Data>
<Data Name="Address">[::ffff:127.0.0.1]:53</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" />
<EventID>1</EventID>
<Version>4</Version>
<TimeCreated SystemTime="2026-10-23T00:10:35.858111000+01:59" />
<Execution ProcessID="1428" ThreadID="3416" ProcessorID="0" KernelTime="765" UserTime="2340" />
</System>
<EventData>
<Data Name="ProcessID">    3856</Data>
<Data Name="ParentProcessID">    1428</Data>
<Data Name="ImageName">\Device\HarddiskVolume2\argos\herramientas\python\python.exe</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" />
<EventID>3</EventID>
<Version>1</Version>
<TimeCreated SystemTime="2026-10-23T00:10:35.859369400+01:59" />
<Execution ProcessID="1428" ThreadID="3416" ProcessorID="0" KernelTime="765" UserTime="2340" />
</System>
<EventData>
<Data Name="ProcessID">    3856</Data>
<Data Name="ThreadID">    3740</Data>
<Data Name="Win32StartAddr">0x7FF660EE12A0</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" />
<EventID>3</EventID>
<Version>1</Version>
<TimeCreated SystemTime="2026-10-23T00:10:35.883267500+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="0" UserTime="0" />
</System>
<EventData>
<Data Name="ProcessID">    3856</Data>
<Data Name="ThreadID">    1584</Data>
<Data Name="Win32StartAddr">0x7FFD234A4990</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-DNS-Client" Guid="{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}" />
<EventID>3016</EventID>
<Version>2</Version>
<TimeCreated SystemTime="2026-10-23T00:10:36.474196600+01:59" />
<Execution ProcessID="1920" ThreadID="1628" ProcessorID="6" KernelTime="0" UserTime="0" />
</System>
<EventData>
<Data Name="QueryName">argos-prueba2.example</Data>
<Data Name="QueryType">       1</Data>
<Data Name="ClientPID">    3856</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-DNS-Client" Guid="{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}" />
<EventID>3018</EventID>
<Version>2</Version>
<TimeCreated SystemTime="2026-10-23T00:10:36.474200200+01:59" />
<Execution ProcessID="1920" ThreadID="1628" ProcessorID="6" KernelTime="0" UserTime="0" />
</System>
<EventData>
<Data Name="QueryName">argos-prueba2.example</Data>
<Data Name="QueryType">       1</Data>
<Data Name="Status">    9701</Data>
<Data Name="ClientPID">    3856</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-DNS-Client" Guid="{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}" />
<EventID>3016</EventID>
<Version>2</Version>
<TimeCreated SystemTime="2026-10-23T00:10:36.474202600+01:59" />
<Execution ProcessID="1920" ThreadID="1628" ProcessorID="6" KernelTime="0" UserTime="0" />
</System>
<EventData>
<Data Name="QueryName">argos-prueba2.example</Data>
<Data Name="QueryType">      28</Data>
<Data Name="ClientPID">    3856</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-DNS-Client" Guid="{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}" />
<EventID>3018</EventID>
<Version>2</Version>
<TimeCreated SystemTime="2026-10-23T00:10:36.474203600+01:59" />
<Execution ProcessID="1920" ThreadID="1628" ProcessorID="6" KernelTime="0" UserTime="0" />
</System>
<EventData>
<Data Name="QueryName">argos-prueba2.example</Data>
<Data Name="QueryType">      28</Data>
<Data Name="Status">    9701</Data>
<Data Name="ClientPID">    3856</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1018</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:37.475910900+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       0</Data>
<Data Name="Endpoint">0xFFFFD30A8D14BB50</Data>
<Data Name="BufferLength">       0</Data>
<Data Name="Status">0x0</Data>
<Data Name="Address">203.0.113.5:443</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1017</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:37.475952500+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       1</Data>
<Data Name="Endpoint">0xFFFFD30A8D14BB50</Data>
<Data Name="Status">0xC000023C</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1007</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:37.476745300+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       0</Data>
<Data Name="Endpoint">0xFFFFD30A8C4E0DE0</Data>
<Data Name="BufferLength">       5</Data>
<Data Name="Status">0x0</Data>
<Data Name="Address">203.0.113.5:53</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1007</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:37.476754400+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       1</Data>
<Data Name="Endpoint">0xFFFFD30A8C4E0DE0</Data>
<Data Name="BufferLength">       5</Data>
<Data Name="Status">0xC000023C</Data>
<Data Name="Address">203.0.113.5:53</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1007</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:37.476761800+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       0</Data>
<Data Name="Endpoint">0xFFFFD30A8C4E0DE0</Data>
<Data Name="BufferLength">       5</Data>
<Data Name="Status">0x0</Data>
<Data Name="Address">203.0.113.5:53</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1007</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:37.476763700+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       1</Data>
<Data Name="Endpoint">0xFFFFD30A8C4E0DE0</Data>
<Data Name="BufferLength">       0</Data>
<Data Name="Status">0xC000023C</Data>
<Data Name="Address">203.0.113.5:53</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1018</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:37.477224800+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       0</Data>
<Data Name="Endpoint">0xFFFFD30A8789A910</Data>
<Data Name="BufferLength">       0</Data>
<Data Name="Status">0x0</Data>
<Data Name="Address">127.0.0.1:9</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Winsock-AFD" Guid="{e53c6823-7bb8-44bb-90dc-3f86090d48a6}" />
<EventID>1017</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:39.513310200+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="105" UserTime="105" />
</System>
<EventData>
<Data Name="EnterExit">       1</Data>
<Data Name="Endpoint">0xFFFFD30A8789A910</Data>
<Data Name="Status">0xC0000236</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" />
<EventID>1</EventID>
<Version>4</Version>
<TimeCreated SystemTime="2026-10-23T00:10:40.540720600+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="120" UserTime="105" />
</System>
<EventData>
<Data Name="ProcessID">       8</Data>
<Data Name="ParentProcessID">    3856</Data>
<Data Name="ImageName">\Device\HarddiskVolume2\Windows\System32\PING.EXE</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Audit-API-Calls" Guid="{e02a841c-75a3-4fa7-afc8-ae09cf9b7f23}" />
<EventID>5</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:40.541055200+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="120" UserTime="105" />
</System>
<EventData>
<Data Name="TargetProcessId">    3856</Data>
<Data Name="DesiredAccess">    1024</Data>
<Data Name="ReturnCode">       0</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" />
<EventID>3</EventID>
<Version>1</Version>
<TimeCreated SystemTime="2026-10-23T00:10:40.542181700+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="120" UserTime="105" />
</System>
<EventData>
<Data Name="ProcessID">       8</Data>
<Data Name="ThreadID">    2216</Data>
<Data Name="Win32StartAddr">0x7FF694851300</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Audit-API-Calls" Guid="{e02a841c-75a3-4fa7-afc8-ae09cf9b7f23}" />
<EventID>5</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:40.542193400+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="120" UserTime="105" />
</System>
<EventData>
<Data Name="TargetProcessId">       8</Data>
<Data Name="DesiredAccess">       0</Data>
<Data Name="ReturnCode">       0</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Audit-API-Calls" Guid="{e02a841c-75a3-4fa7-afc8-ae09cf9b7f23}" />
<EventID>5</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:40.548358200+01:59" />
<Execution ProcessID="2696" ThreadID="3800" ProcessorID="2" KernelTime="45" UserTime="15" />
</System>
<EventData>
<Data Name="TargetProcessId">       8</Data>
<Data Name="DesiredAccess">       2</Data>
<Data Name="ReturnCode">       0</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" />
<EventID>3</EventID>
<Version>1</Version>
<TimeCreated SystemTime="2026-10-23T00:10:40.559068100+01:59" />
<Execution ProcessID="4" ThreadID="104" ProcessorID="4" KernelTime="120" UserTime="0" />
</System>
<EventData>
<Data Name="ProcessID">       8</Data>
<Data Name="ThreadID">    1312</Data>
<Data Name="Win32StartAddr">0x7FFD234A4990</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Audit-API-Calls" Guid="{e02a841c-75a3-4fa7-afc8-ae09cf9b7f23}" />
<EventID>5</EventID>
<Version>0</Version>
<TimeCreated SystemTime="2026-10-23T00:10:42.047004300+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="120" UserTime="105" />
</System>
<EventData>
<Data Name="TargetProcessId">       8</Data>
<Data Name="DesiredAccess">    1066</Data>
<Data Name="ReturnCode">       0</Data>
</EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Kernel-Process" Guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" />
<EventID>3</EventID>
<Version>1</Version>
<TimeCreated SystemTime="2026-10-23T00:10:42.047578700+01:59" />
<Execution ProcessID="3856" ThreadID="3740" ProcessorID="2" KernelTime="120" UserTime="105" />
</System>
<EventData>
<Data Name="ProcessID">       8</Data>
<Data Name="ThreadID">    3960</Data>
<Data Name="Win32StartAddr">0x7FFD21C20E50</Data>
</EventData>
</Event>
</Events>
'''
PROVEEDORES_ESPERADOS = [
    '"Microsoft-Windows-DNS-Client" 0xFFFFFFFFFFFFFFFF 0xFF', '"Microsoft-Windows-Winsock-AFD" 0xFFFFFFFFFFFFFFFF 0xFF',
    '"Microsoft-Windows-Kernel-Audit-API-Calls" 0xFFFFFFFFFFFFFFFF 0xFF', '"Microsoft-Windows-Kernel-Process" 0x30 0xFF',
]


def etw_falso(xml=XML_ETW, fallo=None):
    """Hace de logman y de tracerpt (analiza.ejecutar_etw) SIN tocar el equipo: .llamadas dice qué se pidió y en qué orden. `fallo` es la acción que falla:
    create, start, stop o tracerpt. Como en el de verdad, el .etl nace al parar y el XML al convertir."""
    llamadas = []

    def ejecutar(orden, espera=60, cwd=None):
        assert Path(orden[0]).parent == analiza.SISTEMA32, orden  # con ruta completa: no se busca en la carpeta de trabajo
        programa = Path(orden[0]).stem.lower()
        accion = orden[1] if programa == "logman" else programa
        llamadas.append(accion)
        if accion == "stop":  # si parar falla porque la muestra ya paró la sesión, el .etl está igualmente
            ejecutar.etl.write_bytes(b"ETL binario: el invitado no lo copia")
        if fallo == accion:
            raise analiza.Fallo(f"{programa} terminó con código 5: Acceso denegado")
        if accion == "create":
            assert orden[2:5] == ["trace", "remany", "-ow"] and orden[orden.index("-nb") + 1:orden.index("-nb") + 3] == ["16", "256"], orden
            assert Path(orden[orden.index("-o") + 1]).name == "remany.etl"
            assert Path(orden[orden.index("-pf") + 1]).read_text(encoding="ascii").splitlines() == PROVEEDORES_ESPERADOS
            ejecutar.etl = Path(orden[orden.index("-o") + 1]).with_name("remany_000001.etl")
        elif accion == "tracerpt":
            assert Path(orden[1]) == ejecutar.etl and orden[orden.index("-of") + 1] == "XML" and cwd == ejecutar.etl.parent
            Path(orden[orden.index("-o") + 1]).write_text(xml, encoding="utf-8")
        return ""

    ejecutar.llamadas = llamadas
    return ejecutar

def zip_aes(ruta, miembros, clave="prueba"):
    with pyzipper.AESZipFile(ruta, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(clave.encode())
        for nombre, contenido in miembros.items():
            z.writestr(nombre, contenido)


noriben_real, etw_real = analiza.ejecutar_noriben, analiza.ejecutar_etw  # los de verdad: invitado() pone en su lugar el de mentira


def invitado(nombre, miembros, clave="prueba", desechable=False, trabajo_nombre="trabajo", suelto=None, etw=None, **kw):
    """Prepara una entrada con su zip y config y corre analiza.main; devuelve (fin.json, código, resultados, trabajo, llamadas a apagar/eula).
    suelto=(nombre, bytes): en vez del zip, ese fichero suelto (con clave None). etw: el logman/tracerpt de mentira (etw_falso()); además de lo suyo, apunta cuándo corre Noriben."""
    base = tmp / nombre
    entrada, resultados, trabajo = base / "entrada", base / "resultados", base / trabajo_nombre
    entrada.mkdir(parents=True)
    resultados.mkdir()
    herr_falsas = herramientas_falsas(base / "herramientas", **kw)
    if suelto:
        (entrada / suelto[0]).write_bytes(suelto[1])
    else:
        zip_aes(entrada / "muestra.zip", miembros)
    config = {"muestra": suelto[0] if suelto else "muestra.zip", "clave": clave, "tiempo": 10, "herramientas": str(herr_falsas), "trabajo": str(trabajo), "desechable": desechable}
    (entrada / "config.json").write_text(json.dumps(config))
    llamadas = []
    analiza.apagar, analiza.aceptar_eula = lambda: llamadas.append("apagar"), lambda: llamadas.append("eula")  # JAMÁS el de verdad: apagaría ESTE equipo
    etw = etw or etw_falso()
    analiza.ejecutar_etw = etw  # ni el de verdad: abriría una sesión de seguimiento en ESTE equipo
    analiza.ejecutar_noriben = lambda *a, **k: etw.llamadas.append("noriben") or noriben_real(*a, **k)
    codigo = analiza.main(entrada, resultados)
    fin = json.loads((resultados / "fin.json").read_text(encoding="utf-8"))
    return fin, codigo, resultados, trabajo, llamadas


fin, codigo, resultados, trabajo, llamadas = invitado("ok", {"prueba.cmd": "@echo hola"})
assert fin == {"estado": "ok", "motivo": ""} and codigo == 0 and llamadas == [], (fin, llamadas)
copiados = sorted(f.name for f in resultados.iterdir())
# Solo los registros de texto de Noriben (+ su consola, etw.json y fin.json): ni el .pml binario ni lo que soltó la muestra ni la muestra
assert copiados == ["Noriben_t.csv", "Noriben_t.json", "Noriben_t.txt", "consola.txt", "etw.json", "fin.json"], copiados
informe = (resultados / "Noriben_t.txt").read_bytes().decode("utf-8")
# Noriben recibe en --cmd el lanzador (no la muestra), con la cuenta alargada lo que tarda Procmon en grabar (10 + 20 s)
assert f"cmd={trabajo / 'lanza-muestra.cmd'} existe=True timeout=30" in informe, informe
# El lanzador espera a Procmon y luego lanza la muestra YA descomprimida, entrecomillada
assert f'"{tmp / "ok" / "herramientas" / "procmon" / "Procmon.exe"}" /WaitForIdle\r\nstart "" /wait "{trabajo / "muestra" / "prueba.cmd"}"' in informe, informe
assert (trabajo / "muestra" / "prueba.cmd").read_text() == "@echo hola" and "Noriben falso" in (resultados / "consola.txt").read_text()
assert dinamico.informe(resultados)["totales"] == {"procesos": 1, "ficheros": 2, "registro": 1, "red": 0}


# Cada fase deja su hora local en consola.txt (`[remany 15:40:08] Noriben lanzado`) para saber la próxima vez qué tarda: en orden, con lo que escribió Noriben entre «lanzado» y
# «terminado», y «fin» al final de la copia que va a resultados. Las del ETW de verdad se prueban más abajo (etw-ok)
def fases_consola(carpeta):
    lineas = (carpeta / "consola.txt").read_text(encoding="utf-8").splitlines()
    assert all(re.fullmatch(r"\[remany \d\d:\d\d:\d\d\] .+", linea) for linea in lineas if linea.startswith("[remany ")), lineas
    return [linea.split("] ", 1)[1] if linea.startswith("[remany ") else "· " + linea for linea in lineas]


assert fases_consola(resultados) == ["config leída", "muestra preparada", "ETW no iniciado", "Noriben lanzado", "· Noriben falso", "Noriben terminado", "ETW sin datos",
                                    "· ", "· [remany] ETW: no se graba ETW fuera de una máquina desechable", "fin"], fases_consola(resultados)  # (la nota de ETW de siempre, sin hora)
assert "] fin" not in (trabajo / "consola.txt").read_text(encoding="utf-8")  # la de «fin» solo va en la copia de resultados, que es lo último que se escribe
# Una máquina sin Noriben ni nada que copiar: resultados lleva solo fin.json (la hora de «fin» no crea consola.txt), y la hora de «config leída» ya está en la de trabajo
fin, codigo, resultados, trabajo, llamadas = invitado("clave-hora", {"prueba.cmd": "x"}, clave="otra")
assert [f.name for f in resultados.iterdir()] == ["fin.json"] and (trabajo / "consola.txt").read_text(encoding="utf-8").splitlines()[0].endswith("] config leída")
# ultima_linea (el motivo si Noriben falla) no confunde las horas de remAny con lo último que dijo Noriben; y escribir una hora nunca tumba el análisis
mixta = tmp / "mixta.txt"
mixta.write_text("[remany 10:00:00] Noriben lanzado\nlo último de Noriben\n[remany 10:00:09] Noriben terminado\n", encoding="utf-8")
assert analiza.ultima_linea(mixta) == "lo último de Noriben"
mixta.write_text("[remany 10:00:00] Noriben lanzado\n", encoding="utf-8")
assert analiza.ultima_linea(mixta) == ""
analiza.marca(tmp / "no-existe" / "consola.txt", "sin carpeta")  # OSError: no se lanza
assert not (tmp / "no-existe").exists()
# En una máquina desechable acepta la licencia de Procmon y se apaga, una sola vez cada cosa y al final
fin, codigo, resultados, trabajo, llamadas = invitado("desechable", {"prueba.cmd": "@echo hola"}, desechable=True)
assert fin["estado"] == "ok" and llamadas == ["eula", "apagar"], llamadas
# Contraseña mala: error claro en fin.json, y se apaga igualmente (nunca queda la máquina esperando)
fin, codigo, resultados, trabajo, llamadas = invitado("clave", {"prueba.cmd": "x"}, clave="otra", desechable=True)
assert fin == {"estado": "error", "motivo": "contraseña incorrecta"} and codigo == 1 and llamadas == ["eula", "apagar"], (fin, llamadas)
assert [f.name for f in resultados.iterdir()] == ["fin.json"]
# Noriben que falla: error con su código y su última línea; lo que escribió antes se copia
fin, codigo, resultados, trabajo, llamadas = invitado("noriben-falla", {"prueba.cmd": "x"}, codigo_salida=2)
assert fin["estado"] == "error" and "código 2" in fin["motivo"] and "Noriben falso" in fin["motivo"], fin
assert (resultados / "Noriben_t.txt").is_file()
# Sin Noriben en la carpeta de herramientas, varios ficheros en el zip y un nombre con espacios: cada uno con su motivo
fin = invitado("sin-noriben", {"prueba.cmd": "x"}, con_noriben=False)[0]
assert fin["estado"] == "error" and "faltan Noriben o Process Monitor" in fin["motivo"], fin
fin = invitado("varios", {"a.exe": "x", "b.dll": "y"})[0]
assert fin["estado"] == "error" and "un solo fichero y trae 2" in fin["motivo"], fin
# Un nombre con espacios, tildes y % va entrecomillado en el lanzador (Noriben no admite espacios en --cmd; el lanzador sí); % se duplica porque cmd lo expande
fin, codigo, resultados, trabajo, llamadas = invitado("espacios", {"mi muestra ñ 100%.exe": "x"})
assert fin["estado"] == "ok", fin
assert f'start "" /wait "{trabajo / "muestra" / "mi muestra ñ 100%%.exe"}"' in (resultados / "Noriben_t.txt").read_bytes().decode("utf-8")
assert (trabajo / "lanza-muestra.cmd").read_bytes().startswith(b"@echo off\r\nchcp 65001 > nul\r\n")
# Lo que sí necesita Noriben sin espacios es la ruta del lanzador, o sea la carpeta de trabajo
fin = invitado("con espacios", {"a.exe": "x"}, trabajo_nombre="mi trabajo")[0]
assert fin["estado"] == "error" and "carpeta de trabajo lleva espacios" in fin["motivo"], fin
# Un nombre dentro del zip que intenta salirse de la carpeta de trabajo se queda dentro
fin, codigo, resultados, trabajo, llamadas = invitado("zipslip", {"../../escapa.cmd": "x"})
assert fin["estado"] == "ok" and not (tmp / "zipslip" / "escapa.cmd").exists() and not (tmp / "escapa.cmd").exists()
assert [f.name for f in (trabajo / "muestra").iterdir()] == ["escapa.cmd"]
# Sin contraseña (clave None) la muestra es un fichero suelto: se copia tal cual a trabajo\muestra\ con su nombre, sin descomprimir nada, y Noriben la lanza igual
fin, codigo, resultados, trabajo, llamadas = invitado("suelto", None, clave=None, suelto=("mi muestra \u00f1 100%.exe", b"MZ no es un zip"))
assert fin == {"estado": "ok", "motivo": ""} and codigo == 0 and llamadas == [], fin
assert [f.name for f in (trabajo / "muestra").iterdir()] == ["mi muestra \u00f1 100%.exe"] and (trabajo / "muestra" / "mi muestra \u00f1 100%.exe").read_bytes() == b"MZ no es un zip"
assert f'start "" /wait "{trabajo / "muestra" / "mi muestra \u00f1 100%%.exe"}"' in (resultados / "Noriben_t.txt").read_bytes().decode("utf-8")
# Un zip suelto (sin contraseña, la ventana lo manda así) se copia entero y NO se abre: se ejecutaría el .zip, no lo de dentro
zip_suelto = tmp / "zip-suelto.zip"
zip_aes(zip_suelto, {"dentro.exe": "MZ"})
fin, codigo, resultados, trabajo, llamadas = invitado("zip-suelto", None, clave=None, suelto=("tal-cual.zip", zip_suelto.read_bytes()))
assert fin["estado"] == "ok" and [f.name for f in (trabajo / "muestra").iterdir()] == ["tal-cual.zip"], fin
assert (trabajo / "muestra" / "tal-cual.zip").read_bytes() == zip_suelto.read_bytes()
# clave tiene que ser un texto o null: un número o que falte es una configuración rota, con su motivo
fin = invitado("clave-numero", {"a.exe": "x"}, clave=5)[0]
assert fin["estado"] == "error" and "falta «clave» o no es de tipo str o NoneType" in fin["motivo"], fin
# Configuración rota o incompleta: fin.json con el motivo y SIN apagar (aún no se sabe si la máquina es desechable)
base = tmp / "config-rota"
(base / "entrada").mkdir(parents=True)
(base / "resultados").mkdir()
(base / "entrada" / "config.json").write_text(json.dumps({"muestra": "muestra.zip"}))
llamadas.clear()
assert analiza.main(base / "entrada", base / "resultados") == 1 and llamadas == []
assert "falta «clave»" in json.loads((base / "resultados" / "fin.json").read_text())["motivo"]

# 6b. Como lo lanzará el Espacio aislado: python analiza.py <entrada> <resultados>, en un proceso aparte; desechable=false, así que no apaga NADA
base = tmp / "cli"
(base / "entrada").mkdir(parents=True)
(base / "resultados").mkdir()
herr_cli = herramientas_falsas(base / "herramientas")
zip_aes(base / "entrada" / "muestra.zip", {"prueba.cmd": "@echo hola"})
(base / "entrada" / "config.json").write_text(json.dumps(
    {"muestra": "muestra.zip", "clave": "prueba", "tiempo": 10, "herramientas": str(herr_cli), "trabajo": str(base / "trabajo"), "desechable": False}))
r = subprocess.run([sys.executable, "-I", str(dinamico.SCRIPT_INVITADO), str(base / "entrada"), str(base / "resultados")], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
assert json.loads((base / "resultados" / "fin.json").read_text())["estado"] == "ok"
r = subprocess.run([sys.executable, "-I", str(dinamico.SCRIPT_INVITADO)], capture_output=True, text=True)
assert r.returncode != 0 and "uso:" in r.stderr
base = tmp / "cli-suelto"  # y con un fichero suelto: "clave": null en el JSON
(base / "entrada").mkdir(parents=True)
(base / "resultados").mkdir()
herr_cli = herramientas_falsas(base / "herramientas")
(base / "entrada" / "calc.exe").write_bytes(b"MZ")
(base / "entrada" / "config.json").write_text(json.dumps(
    {"muestra": "calc.exe", "clave": None, "tiempo": 10, "herramientas": str(herr_cli), "trabajo": str(base / "trabajo"), "desechable": False}))
r = subprocess.run([sys.executable, "-I", str(dinamico.SCRIPT_INVITADO), str(base / "entrada"), str(base / "resultados")], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
assert json.loads((base / "resultados" / "fin.json").read_text())["estado"] == "ok" and (base / "trabajo" / "muestra" / "calc.exe").read_bytes() == b"MZ"

# 6c. ETW dentro del Espacio aislado: del XML de tracerpt al etw.json. Con el trozo real de arriba: solo sale lo que importa, de todo el sistema, con la hora local
xml_etw = tmp / "tracerpt.xml"
xml_etw.write_text(XML_ETW, encoding="utf-8")
leido = analiza.leer_etw(xml_etw)
assert leido["procesos"] == [
    {"pid": "3856", "padre": "1428", "imagen": "python.exe", "hora": "00:10:35,8581110"},  # la imagen sin la ruta de dispositivo
    {"pid": "8", "padre": "3856", "imagen": "PING.EXE", "hora": "00:10:40,5407206"},
], leido["procesos"]
# De los hilos: ni el primero de un proceso nuevo (lo crea su padre: 1428 a 3856, 3856 a 8), ni uno propio (3856 a 3856), ni los de System (pid 4); queda el remoto
assert leido["hilos_remotos"] == [{"pid": "3856", "destino": "8", "hilo": "3960", "inicio": "0x7FFD21C20E50", "hora": "00:10:42,0475787"}], leido["hilos_remotos"]
# DNS: el pid es el de ClientPID (3856), no el de la cabecera (1920, Dnscache); la consulta y su resultado son un solo evento con su estado
assert leido["dns"] == [
    {"pid": "3856", "nombre": "argos-prueba2.example", "tipo": "1", "estado": "9701", "hora": "00:10:36,4741966"},
    {"pid": "3856", "nombre": "argos-prueba2.example", "tipo": "28", "estado": "9701", "hora": "00:10:36,4742026"},
], leido["dns"]
# Red: TCP con el estado del connect (el 1017 de su Endpoint); UDP con el del envío, y el segundo evento de salida del mismo envío (casi igual) no se repite; la entrada
# del pid 1920 (un envío al DNS local) está porque aquí no se sabe aún cuál es la muestra
assert leido["red"] == [
    {"pid": "1920", "protocolo": "UDP", "direccion": "[::ffff:127.0.0.1]:53", "estado": "0x0", "hora": "00:10:34,6679782"},
    {"pid": "3856", "protocolo": "TCP", "direccion": "203.0.113.5:443", "estado": "0xC000023C", "hora": "00:10:37,4759109"},
    {"pid": "3856", "protocolo": "UDP", "direccion": "203.0.113.5:53", "estado": "0xC000023C", "hora": "00:10:37,4767544"},
    {"pid": "3856", "protocolo": "TCP", "direccion": "127.0.0.1:9", "estado": "0xC0000236", "hora": "00:10:37,4772248"},
], leido["red"]
# Accesos: solo con permiso de crear hilos, operar en memoria o escribir en ella (2, 8, 32), y no a uno mismo; de 3856 a 8 con 0 y de 3856 a 3856 no sale nada
assert leido["accesos"] == [
    {"pid": "2696", "destino": "8", "permisos": "2", "hora": "00:10:40,5483582"},
    {"pid": "3856", "destino": "8", "permisos": "1066", "hora": "00:10:42,0470043"},
], leido["accesos"]
assert leido["recortado"] is False and sorted(leido) == ["accesos", "dns", "hilos_remotos", "procesos", "recortado", "red"]
assert json.loads(json.dumps(leido)) == leido
# Una consulta que no estaba en la caché (3018 = 9701) puede resolverse después por la red: el 3020 manda y no se queda en «sin respuesta»
xml_resuelto = XML_ETW.replace("</Events>", """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-DNS-Client" Guid="{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}" />
<EventID>3020</EventID>
<Version>2</Version>
<TimeCreated SystemTime="2026-10-23T00:10:36.474204600+01:59" />
<Execution ProcessID="1920" ThreadID="1628" ProcessorID="6" KernelTime="0" UserTime="0" />
</System>
<EventData>
<Data Name="QueryName">argos-prueba2.example</Data>
<Data Name="QueryType">       1</Data>
<Data Name="Status">       0</Data>
<Data Name="ClientPID">    3856</Data>
</EventData>
</Event>
</Events>""")
(tmp / "resuelto.xml").write_text(xml_resuelto, encoding="utf-8")
resuelto = analiza.leer_etw(tmp / "resuelto.xml")
assert [entrada["estado"] for entrada in resuelto["dns"]] == ["0", "9701"], resuelto["dns"]
assert dinamico._estado("9701") == "sin registros en la caché"
# Topes: pasadas ETW_TOPE_LISTA entradas se recorta y se dice; cada texto, a ETW_TOPE_CADENA
tope_lista, tope_cadena = analiza.ETW_TOPE_LISTA, analiza.ETW_TOPE_CADENA
analiza.ETW_TOPE_LISTA, analiza.ETW_TOPE_CADENA = 3, 10
corto = analiza.leer_etw(xml_etw)
assert corto["recortado"] is True and len(corto["red"]) == 3 and len(corto["procesos"]) == 2, corto
assert all(len(valor) <= 10 for lista in ("procesos", "dns", "red", "accesos", "hilos_remotos") for e in corto[lista] for valor in e.values()), corto
assert corto["dns"][0]["nombre"] == "argos-prue"
analiza.ETW_TOPE_LISTA, analiza.ETW_TOPE_CADENA = tope_lista, tope_cadena
# Un XML demasiado grande no se lee; uno roto da ParseError (y parar_etw lo anota); un evento con otra forma se salta sin tumbar el resto
tope_xml = analiza.ETW_TOPE_XML
analiza.ETW_TOPE_XML = 100
try:
    analiza.leer_etw(xml_etw)
    raise AssertionError("un XML enorme debía rechazarse")
except analiza.Fallo as error:
    assert "demasiado grande" in str(error)
analiza.ETW_TOPE_XML = tope_xml
roto = tmp / "roto.xml"
roto.write_text(XML_ETW[:3000], encoding="utf-8")
try:
    analiza.leer_etw(roto)
    raise AssertionError("un XML cortado debía fallar")
except ET.ParseError:
    pass
raro = XML_ETW.replace("</Events>", """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-DNS-Client" />
<EventID>3018</EventID><TimeCreated SystemTime="no es una hora" /><Execution ProcessID="1" /></System><EventData><Data Name="QueryName">x</Data></EventData></Event></Events>""")
(tmp / "raro.xml").write_text(raro, encoding="utf-8")
assert analiza.leer_etw(tmp / "raro.xml") == leido

# ...y el flujo de analiza.main con ETW de mentira (JAMÁS el de verdad: abriría una sesión de seguimiento en ESTE equipo). Máquina desechable: se inicia ANTES de Noriben,
# se para DESPUÉS y a resultados solo va etw.json (ni el .etl, ni el XML, ni el fichero de proveedores)
etw = etw_falso()
fin, codigo, resultados, trabajo, llamadas = invitado("etw-ok", {"prueba.cmd": "@echo hola"}, desechable=True, etw=etw)
assert fin == {"estado": "ok", "motivo": ""} and llamadas == ["eula", "apagar"], (fin, llamadas)
assert etw.llamadas == ["create", "start", "noriben", "stop", "tracerpt"], etw.llamadas
assert sorted(f.name for f in resultados.iterdir()) == ["Noriben_t.csv", "Noriben_t.json", "Noriben_t.txt", "consola.txt", "etw.json", "fin.json"]
assert json.loads((resultados / "etw.json").read_text(encoding="utf-8")) == leido
assert "[remany]" not in (resultados / "consola.txt").read_text() and (trabajo / "remany_000001.etl").is_file()  # el .etl y el XML se quedan en la máquina desechable
assert fases_consola(resultados) == ["config leída", "muestra preparada", "ETW iniciado", "Noriben lanzado", "· Noriben falso", "Noriben terminado", "ETW parado y convertido", "fin"], fases_consola(resultados)
# Lo que falla se anota en consola.txt y en etw.json, y el análisis sigue: crear, iniciar, parar (la muestra pudo pararla: aun así hay .etl) o convertir
for accion, esperado in (("create", ["create", "noriben"]), ("start", ["create", "start", "noriben"]), ("tracerpt", ["create", "start", "noriben", "stop", "tracerpt"])):
    etw = etw_falso(fallo=accion)
    fin, codigo, resultados, trabajo, llamadas = invitado(f"etw-falla-{accion}", {"prueba.cmd": "@echo hola"}, desechable=True, etw=etw)
    assert fin == {"estado": "ok", "motivo": ""} and etw.llamadas == esperado, (accion, fin, etw.llamadas)
    assert json.loads((resultados / "etw.json").read_text(encoding="utf-8")) == {"error": f"{'tracerpt' if accion == 'tracerpt' else 'logman'} terminó con código 5: Acceso denegado"}
    assert "[remany] ETW: " in (resultados / "consola.txt").read_text() and (resultados / "Noriben_t.txt").is_file()
    assert not any(f.suffix == ".etl" for f in resultados.iterdir()) and not (resultados / "remany.xml").exists()
etw = etw_falso(fallo="stop")
fin, codigo, resultados, trabajo, llamadas = invitado("etw-parada", {"prueba.cmd": "@echo hola"}, desechable=True, etw=etw)
guardado = json.loads((resultados / "etw.json").read_text(encoding="utf-8"))
assert fin["estado"] == "ok" and etw.llamadas[-2:] == ["stop", "tracerpt"] and guardado["red"] == leido["red"], etw.llamadas  # los eventos de antes se aprovechan...
assert "¿la paró la muestra?" in guardado["aviso"] and guardado["aviso"] in (resultados / "consola.txt").read_text()  # ...y se avisa de que faltarán
# XML que tracerpt dejó roto: {"error"} con el tipo del fallo
fin, codigo, resultados, trabajo, llamadas = invitado("etw-xml-roto", {"prueba.cmd": "@echo hola"}, desechable=True, etw=etw_falso(xml=XML_ETW[:3000]))
assert fin["estado"] == "ok" and json.loads((resultados / "etw.json").read_text(encoding="utf-8"))["error"].startswith("ParseError: "), fin
# Si Noriben falla, ETW se para igualmente y el motivo sigue siendo la última línea de Noriben, no la nota de ETW
etw = etw_falso(fallo="start")
fin, codigo, resultados, trabajo, llamadas = invitado("etw-noriben-falla", {"prueba.cmd": "x"}, desechable=True, etw=etw, codigo_salida=2)
assert fin["estado"] == "error" and "código 2" in fin["motivo"] and "Noriben falso" in fin["motivo"] and "ETW" not in fin["motivo"], fin
etw = etw_falso()
fin, codigo, resultados, trabajo, llamadas = invitado("etw-noriben-falla2", {"prueba.cmd": "x"}, desechable=True, etw=etw, codigo_salida=2)
assert fin["estado"] == "error" and etw.llamadas == ["create", "start", "noriben", "stop", "tracerpt"] and (resultados / "etw.json").is_file(), (fin, etw.llamadas)
# Sin Noriben ni Procmon: también se para
etw = etw_falso()
fin = invitado("etw-sin-noriben", {"prueba.cmd": "x"}, desechable=True, etw=etw, con_noriben=False)[0]
assert fin["estado"] == "error" and etw.llamadas == ["create", "start", "noriben", "stop", "tracerpt"], (fin, etw.llamadas)
# Una contraseña mala falla antes de Noriben: ETW ni se inicia
etw = etw_falso()
fin = invitado("etw-clave", {"prueba.cmd": "x"}, clave="otra", desechable=True, etw=etw)[0]
assert fin["motivo"] == "contraseña incorrecta" and etw.llamadas == [], etw.llamadas
# En una máquina que NO es desechable (a mano en el anfitrión) no se toca ETW: etw.json lo dice
etw = etw_falso()
fin, codigo, resultados, trabajo, llamadas = invitado("etw-no-desechable", {"prueba.cmd": "@echo hola"}, etw=etw)
assert fin["estado"] == "ok" and etw.llamadas == ["noriben"], etw.llamadas
assert json.loads((resultados / "etw.json").read_text(encoding="utf-8")) == {"error": "no se graba ETW fuera de una máquina desechable"}

# ejecutar_etw de verdad (con cmd.exe en vez de logman): la salida, el código de salida, el tiempo y un programa que no existe
cmd_exe = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe")
assert etw_real([cmd_exe, "/c", "echo hola   mundo"]) == "hola mundo"
for orden, trozo in (([cmd_exe, "/c", "echo roto & exit 3"], "terminó con código 3: roto"), ([sys.executable, "-c", "import time; time.sleep(20)"], "no terminó en 1 s"),
                     ([str(tmp / "no-existe.exe")], "no se pudo lanzar no-existe")):
    try:
        etw_real(orden, 1)
        raise AssertionError(f"{orden} debía fallar")
    except analiza.Fallo as error:
        assert trozo in str(error), (trozo, error)
# ...y el etw.json de esa prueba, de punta a punta con informe(): ver 6d
carpeta_etw_real = tmp / "inf-etw-real"
noriben_json(carpeta_etw_real, [evento_proceso("lanza", "1", "C:\\remany-trabajo\\muestra\\x.exe", "1428")], red=[])
(carpeta_etw_real / "etw.json").write_text(json.dumps(leido), encoding="utf-8")
r = dinamico.informe(carpeta_etw_real)
# python.exe (3856, nieto de la raíz por ETW) crea un hilo remoto en ping.exe (8), que ES hijo suyo: sale como inyección aunque ya estuviera en el árbol
assert r["procesos"][0] == {"pid": "8", "padre": "python.exe", "orden": "INYECCIÓN: hilo remoto en PING.EXE (pid 8) desde python.exe (pid 3856), inicio 0x7FFD21C20E50"}, r["procesos"]
assert r["de_la_muestra"]["procesos"] == 2 and r["totales"]["procesos"] == 1 + 1 + 2, (r["de_la_muestra"], r["totales"])  # + el evento de Noriben de la raíz; totales: 1 + hilos + accesos
assert [(i["protocolo"], i["proceso"], i["servidor"]) for i in r["red"]] == [
    ("DNS", "python.exe", "argos-prueba2.example (A) (sin registros en la caché)"), ("DNS", "python.exe", "argos-prueba2.example (AAAA) (sin registros en la caché)"),
    ("TCP", "python.exe", "203.0.113.5:443 (red inalcanzable)"), ("UDP", "python.exe", "203.0.113.5:53 (red inalcanzable)"), ("TCP", "python.exe", "127.0.0.1:9 (conexión rechazada)"),
], r["red"]
assert all(i["direccion"] == "intento" for i in r["red"]) and r["hosts"] == ["203.0.113.5", "127.0.0.1", "argos-prueba2.example"], r["hosts"]
assert r["de_la_muestra"]["red"] == 5 and r["totales"]["red"] == 0 + 4 + 2 and r["recortado"] is False

# 7. remany actualiza: lo nuevo del análisis dinámico, con la misma forma que lo que ya había (pendientes, huella, firma) y sin red
herramientas.INVITADO = tmp / "descargas-invitado"
assert herramientas.datos_invitado() is None
sin_copia = actualiza.pendiente_invitado("python", "Python embebible", "3.12.10", "https://ejemplo/p.zip", 5, "abc", actualiza.instalar)
assert sin_copia.nombre == "Python embebible 3.12.10" and sin_copia.motivo == "no hay copia" and sin_copia.destino == herramientas.INVITADO / "python"
assert sin_copia.huella == "abc" and sin_copia.tamano == 5 and sin_copia.version == "3.12.10"
(herramientas.INVITADO / "python").mkdir(parents=True)
(herramientas.INVITADO / "python" / "version.txt").write_text("3.12.9")
assert actualiza.pendiente_invitado("python", "Python embebible", "3.12.10", "u", 5, "abc", None).motivo == "tu copia es la 3.12.9"
(herramientas.INVITADO / "python" / "version.txt").write_text("3.12.10")
assert actualiza.pendiente_invitado("python", "Python embebible", "3.12.10", "u", 5, "abc", None) is None
# Las constantes fijadas: Python de la misma versión menor que el venv, y URLs de sus sitios oficiales con la versión/commit dentro
assert actualiza.PYTHON_VERSION.rsplit(".", 1)[0] == f"{sys.version_info.major}.{sys.version_info.minor}"
assert actualiza.URL_PYTHON == "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip" and len(actualiza.SHA256_PYTHON) == 64
assert actualiza.URL_NORIBEN.endswith(f"/Rurik/Noriben/archive/{actualiza.COMMIT_NORIBEN}.zip") and len(actualiza.COMMIT_NORIBEN) == 40
assert actualiza.URL_PROCMON.startswith("https://download.sysinternals.com/")
# Entran en comprobar() (y por tanto en el aviso y en el botón Actualizar de la ventana): con todo lo demás «al día», salen python, noriben y procmon
reales = {n: getattr(actualiza, n) for n in ("pendiente_reglas", "pendiente_lista", "pendiente_herramienta", "pendiente_capa", "pendiente_modelo", "pendiente_procmon", "pendiente_cscb")}
for nombre in reales:
    setattr(actualiza, nombre, lambda *args, **kwargs: None)
(herramientas.INVITADO / "python" / "version.txt").unlink()
assert [p.nombre for p in actualiza.comprobar(sin_circl=True)] == ["Python embebible 3.12.10", f"Noriben {actualiza.VERSION_NORIBEN}", f"FakeNet-NG {actualiza.VERSION_FAKENET}"]
assert actualiza.URL_FAKENET.startswith("https://github.com/mandiant/flare-fakenet-ng/releases/download/v") and len(actualiza.SHA256_FAKENET) == 64
for nombre, funcion in reales.items():
    setattr(actualiza, nombre, funcion)

# 7b. Process Monitor: no hay huella, se compara la fecha del zip del servidor con la anotada (solo cabeceras: HEAD)
abrir_real = actualiza.abrir
peticiones = []


class Respuesta:
    headers = {"Content-Length": "3202206", "Last-Modified": "Thu, 15 Oct 2026 23:34:05 GMT"}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


actualiza.abrir = lambda url, metodo="GET", espera=30, *a, **k: peticiones.append((url, metodo)) or Respuesta()
sin_procmon = actualiza.pendiente_procmon(5)
assert peticiones == [(actualiza.URL_PROCMON, "HEAD")]
assert sin_procmon.nombre == "Process Monitor (2026-10-15 23:34 UTC)" and sin_procmon.motivo == "no hay copia" and sin_procmon.tamano == 3202206
assert sin_procmon.destino == herramientas.INVITADO / "procmon" and sin_procmon.huella is None and sin_procmon.version == "2026-10-15 23:34 UTC"
(herramientas.INVITADO / "procmon").mkdir()
(herramientas.INVITADO / "procmon" / "version.txt").write_text("2026-03-01 10:00 UTC")
assert actualiza.pendiente_procmon(5).motivo == "tu copia es del 2026-03-01 10:00 UTC"
(herramientas.INVITADO / "procmon" / "version.txt").write_text("2026-10-15 23:34 UTC")
assert actualiza.pendiente_procmon(5) is None
actualiza.abrir = abrir_real
shutil.rmtree(herramientas.INVITADO)


def zip_en(ruta, miembros):
    with zipfile.ZipFile(ruta, "w") as z:
        for nombre, contenido in miembros.items():
            z.writestr(nombre, contenido)
    return ruta


def sha(ruta):
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


def restos():
    """Lo que queda en la carpeta de herramientas del invitado: solo las partes instaladas, ni .zip ni .parte."""
    return sorted(f.name for f in herramientas.INVITADO.iterdir())


# 7c. Python embebible: con la huella buena se instala con pyzipper y Cryptodome (y sus licencias) copiados del venv; con una mala, OSError y nada a medias
python_falso = zip_en(tmp / "python.zip", {"python.exe": "MZ", "python312._pth": "python312.zip\n.\n"})
p = actualiza.pendiente_invitado("python", "Python embebible", "3.12.10", python_falso.as_uri(), python_falso.stat().st_size, sha(python_falso),
                                 functools.partial(actualiza.instalar, preparar=actualiza.preparar_python))
p.instalador(p)
sitio = herramientas.INVITADO / "python" / "Lib" / "site-packages"
assert (herramientas.INVITADO / "python" / "version.txt").read_text() == "3.12.10" and (herramientas.INVITADO / "python" / "python.exe").is_file()
assert (sitio / "pyzipper" / "__init__.py").is_file() and (sitio / "Cryptodome" / "Cipher" / "AES.py").is_file()
assert list((sitio / "Cryptodome").rglob("*.pyd")), "faltan los .pyd de Cryptodome"
assert not list(sitio.rglob("__pycache__")) and not list(sitio.rglob("*.pyi"))
assert list(sitio.glob("pyzipper-*.dist-info/LICENSE*")) and list(sitio.glob("pycryptodomex-*.dist-info/LICENSE*")), "las licencias van con los paquetes"
assert restos() == ["python"], restos()
malo = p._replace(huella="0" * 64, version="9.9.9")
try:
    malo.instalador(malo)
    raise AssertionError("la huella mala debía rechazarse")
except OSError as error:
    assert "no coincide con la huella" in str(error)
assert (herramientas.INVITADO / "python" / "version.txt").read_text() == "3.12.10" and restos() == ["python"]  # la copia buena, intacta

# 7d. Noriben: se comprueba el SHA-256 de Noriben.py (no el del zip) tras descomprimir
noriben_zip = zip_en(tmp / "noriben.zip", {"Noriben-abc/Noriben.py": "print('noriben')", "Noriben-abc/LICENSE": "Apache"})
sha_real = actualiza.SHA256_NORIBEN_PY
actualiza.SHA256_NORIBEN_PY = hashlib.sha256(b"print('noriben')").hexdigest()
n = actualiza.pendiente_invitado("noriben", "Noriben", "2.1.0-x", noriben_zip.as_uri(), None, None, functools.partial(actualiza.instalar, preparar=actualiza.preparar_noriben))
n.instalador(n)
assert (herramientas.INVITADO / "noriben" / "Noriben-abc" / "LICENSE").is_file() and (herramientas.INVITADO / "noriben" / "version.txt").read_text() == "2.1.0-x"
cambiado = zip_en(tmp / "noriben2.zip", {"Noriben-abc/Noriben.py": "import os; os.system('algo malo')"})
try:
    nuevo = n._replace(url=cambiado.as_uri(), version="2.2")
    nuevo.instalador(nuevo)
    raise AssertionError("un Noriben.py distinto debía rechazarse")
except OSError as error:
    assert "no coincide" in str(error)
assert (herramientas.INVITADO / "noriben" / "version.txt").read_text() == "2.1.0-x" and restos() == ["noriben", "python"]
actualiza.SHA256_NORIBEN_PY = sha_real

# 7e. Process Monitor: cada .exe tiene que traer firma válida de Microsoft Corporation (verificar_firma falso); si no, no se instala y la copia vieja sigue
procmon_zip = zip_en(tmp / "procmon.zip", {"Procmon.exe": "MZ", "Procmon64.exe": "MZ", "Eula.txt": "licencia"})
verificar_real = estatico.verificar_firma
comprobados = []
firmas = {}


def firma_falsa(ruta):
    comprobados.append(ruta.name)
    return firmas.get(ruta.name) or {"estado": "válida", "tipo": "incrustada en el fichero", "firmante": "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, C=US"}


estatico.verificar_firma = firma_falsa
m = Pendiente("Process Monitor", "x", None, procmon_zip.as_uri(), herramientas.INVITADO / "procmon", "v1", functools.partial(actualiza.instalar, preparar=actualiza.preparar_procmon))
m.instalador(m)
assert comprobados == ["Procmon.exe", "Procmon64.exe"] and (herramientas.INVITADO / "procmon" / "version.txt").read_text() == "v1"
for nombre, firma in (
    ("firmado por otro", {"estado": "válida", "tipo": "", "firmante": "CN=Otra Empresa, O=Otra Empresa"}),
    ("sin firma", {"estado": "sin firma", "tipo": "", "firmante": ""}),
    ("firma rota", {"estado": "ROTA: el fichero se ha modificado después de firmarlo", "tipo": "", "firmante": "CN=Microsoft Corporation, O=Microsoft Corporation"}),
):
    firmas["Procmon64.exe"] = firma
    try:
        m2 = m._replace(version="v2")
        m2.instalador(m2)
        raise AssertionError(f"{nombre}: debía rechazarse")
    except OSError as error:
        assert "Procmon64.exe" in str(error) and "Microsoft Corporation" in str(error), error
    assert (herramientas.INVITADO / "procmon" / "version.txt").read_text() == "v1" and restos() == ["noriben", "procmon", "python"]


def firma_que_falla(ruta):
    raise CalledProcessError(1, "powershell")


estatico.verificar_firma = firma_que_falla
try:
    m.instalador(m._replace(version="v3"))
    raise AssertionError("si PowerShell falla debía rechazarse")
except OSError as error:
    assert "no se pudo comprobar la firma" in str(error)
estatico.verificar_firma = verificar_real

print("OK")
