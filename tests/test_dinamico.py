# Se lanza con: python tests/test_dinamico.py (no abre ningún Espacio aislado ni usa la red, y no toca tu argos-datos: wsb, las descargas y Noriben son falsos)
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

from argos import __main__ as principal
from argos import actualiza, dinamico, estatico, herramientas
from argos.actualiza import Pendiente

tmp = Path(tempfile.mkdtemp(prefix="argos-test-dinamico-"))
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
    str(herr): (r"C:\argos\herramientas", "true"), str(ent): (r"C:\argos\entrada", "true"), str(res): (r"C:\argos\resultados", "false"),
}, carpetas
assert [c.findtext("ReadOnly") for c in raiz.iter("MappedFolder")].count("false") == 1  # solo resultados se puede escribir
assert raiz.findtext("LogonCommand/Command") == dinamico.COMANDO_INVITADO and "analiza.py" in dinamico.COMANDO_INVITADO

# 2. Rutas con caracteres raros: el XML sigue siendo válido, la ruta sale idéntica y ninguna cierra una etiqueta ni añade otra carpeta
raras = [
    Path(r"C:\Users\Raúl & Ñoño\<datos>\argos"),
    Path(r"C:\x]]>&amp;&lt;\'comillas\"dobles\""),
    Path(r"C:\</HostFolder></MappedFolder><MappedFolder><HostFolder>C:\Users\rodri"),  # intento de añadir una carpeta propia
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
sys.argv = ["argos", "dinamico", str(zip_cualquiera), "--clave", "x"]
salida = io.StringIO()
try:
    with contextlib.redirect_stdout(salida):
        principal.main()
    raise AssertionError("debía salir con error")
except SystemExit as salida_error:
    assert isinstance(salida_error.code, str) and salida_error.code.startswith("error: no está disponible el Espacio aislado de Windows"), salida_error.code
assert "Traceback" not in salida.getvalue()
dinamico.ruta_wsb = lambda: "wsb-falso"

# 4b. Con wsb pero sin las herramientas descargadas: dice que ejecutes «argos actualiza»; con otro Espacio aislado en marcha: no lo toca
herramientas.INVITADO = tmp / "invitado"
try:
    dinamico.analizar(zip_cualquiera, "x")
    raise AssertionError("sin herramientas debía fallar")
except dinamico.ErrorDinamico as error:
    assert "argos actualiza" in str(error)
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

    def __call__(self, *args, espera=60):
        self.llamadas.append(args[0])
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
            self.entrada, self.resultados = carpetas[r"C:\argos\entrada"], carpetas[r"C:\argos\resultados"]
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

# 5. El lanzador entero con el wsb falso. Ok: el invitado se apaga solo y Argos no tiene que pararlo; la entrada temporal se borra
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
# Si el invitado no se apaga solo, pasada la gracia lo para Argos, y no se queda ninguna instancia
wsb = dinamico._wsb = WsbFalso(apaga_solo=False)
assert dinamico.analizar(zip_cualquiera, "prueba", 30)["estado"] == "ok" and wsb.llamadas.count("stop") == 1 and not wsb.vivo
# Si tarda unos segundos en apagarse solo, Argos espera (la gracia) y no lo para a las bravas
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
# Con el nombre de uno de los ficheros de Argos no se prepara nada (la muestra pisaría el script o la configuración, o ellos a ella): error claro, sin carpeta ni wsb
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

# 5c-bis. informe(): de todo lo que vio Noriben, solo sale lo del árbol de procesos de la muestra (su raíz lleva C:\argos-trabajo\muestra\ en la orden)
TOPE_C, TOPE_E = dinamico.TOPE_CADENA, dinamico.TOPE_ENTRADAS
ORDEN_RAIZ = '%WinDir%\\system32\\cmd.exe  /K "C:\\argos-trabajo\\muestra\\argos-prueba.cmd"'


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
    evento_proceso("python.exe", "4000", r"C:\argos-trabajo\lanza-muestra.cmd", "6056"),  # el lanzador de Argos: no es la muestra
    evento_proceso("cmd.exe", "6056", ORDEN_RAIZ, "5460"),  # la raíz: el lanzador arranca la muestra
    evento_proceso("cmd.exe", "5460", 'reg  add "HKCU\\Software\\ArgosPrueba" /v Valor /t REG_SZ /d argos /f ', "6960"),  # su hijo
    evento_proceso("reg.exe", "6960", "conhost.exe 0xffffffff", "7000"),  # su nieto
    evento_proceso("svchost.exe", "1152", "wmiadap.exe /R /T", "7760"),  # más ruido
]
ficheros = [
    evento("CreateFile", "cmd.exe", "5460", path="%Public%\\argos-prueba.txt", hash_type="SHA256", hash="ab"),
    evento("CreateFile", "msedgewebview2.exe", "3720", path="C:\\Windows\\ruido.tmp", hash_type="", hash=""),
    evento("RenameFile", "conhost.exe", "7000", **{"from": "C:\\a.tmp", "to": "C:\\b.exe"}),  # un RenameFile trae from y to, no path
    evento("DeleteFile", "svchost.exe", "1152", path="C:\\ruido2"),
    evento("CreateFolder", "reg.exe", "6960", path="C:\\carpeta"),
]
registro = [
    evento("RegCreateKey", "reg.exe", "6960", path="HKCU\\Software\\ArgosPrueba"),  # sin data
    evento("RegSetValue", "reg.exe", "6960", path="HKCU\\Software\\ArgosPrueba\\Valor", data="argos"),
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
assert r["procesos"][0]["orden"] == ORDEN_RAIZ and "ArgosPrueba" in r["procesos"][1]["orden"]  # la raíz (con el lanzador de padre) y sus descendientes
assert [(f["operacion"], f["proceso"], f["ruta"]) for f in r["ficheros"]] == [
    ("CreateFile", "cmd.exe", "%Public%\\argos-prueba.txt"), ("RenameFile", "conhost.exe", "C:\\a.tmp => C:\\b.exe"), ("CreateFolder", "reg.exe", "C:\\carpeta"),
], r["ficheros"]
assert r["registro"] == [
    {"operacion": "RegCreateKey", "proceso": "reg.exe", "ruta": "HKCU\\Software\\ArgosPrueba", "dato": ""},
    {"operacion": "RegSetValue", "proceso": "reg.exe", "ruta": "HKCU\\Software\\ArgosPrueba\\Valor", "dato": "argos"},
], r["registro"]
assert r["red"] == [{"protocolo": "TCP", "direccion": "Send", "proceso": "conhost.exe", "servidor": "203.0.113.5:80"}], r["red"]
assert r["totales"] == {"procesos": 6, "ficheros": 5, "registro": 4, "red": 2}  # todos los eventos del JSON, no solo los de la muestra
assert r["de_la_muestra"] == {"procesos": 3, "ficheros": 3, "registro": 2, "red": 1}
assert json.loads(json.dumps(r)) == r  # solo dicts, listas, str, int y bool: se puede mandar tal cual a la ventana
# Lo mismo en la terminal: cabeceras con «N de la muestra (de M en total)», las líneas de la muestra y nada del ruido
impreso = pantalla(carpeta_ok)
for cabecera in ("Procesos:    3 de la muestra (de 6 en total)", "Ficheros:    3 de la muestra (de 5 en total)", "Registro:    2 de la muestra (de 4 en total)",
                 "Red:         1 de la muestra (de 2 en total)", "Noriben_t.txt"):
    assert cabecera in impreso, (cabecera, impreso)
assert f"  5460  {ORDEN_RAIZ}  (padre: cmd.exe)\n" in impreso and "  RegSetValue  reg.exe  HKCU\\Software\\ArgosPrueba\\Valor  =  argos\n" in impreso, impreso
assert "  RegCreateKey  reg.exe  HKCU\\Software\\ArgosPrueba\n" in impreso and "  TCP Send  conhost.exe  203.0.113.5:80\n" in impreso, impreso
assert not any(ruido in impreso for ruido in ("msedgewebview2", "svchost", "ruido", "lanza-muestra", "10.0.0.1")), impreso
assert "no fiables" in impreso

# Las mayúsculas de la ruta de la muestra no cuentan; la carpeta sí tiene que ser entera (ni «muestra» a secas, ni «muestra-otra», ni el lanzador son la muestra)
r = dinamico.informe(noriben_json(tmp / "inf-may", [evento_proceso("cmd.exe", "1", r'"c:\ARGOS-TRABAJO\Muestra\X.EXE" /s', "2")],
                                  [evento("CreateFile", "x.exe", "2", path="C:\\a", hash_type="", hash="")]))
assert [p["pid"] for p in r["procesos"]] == ["2"] and [f["ruta"] for f in r["ficheros"]] == ["C:\\a"], r
r = dinamico.informe(noriben_json(tmp / "inf-no", [evento_proceso("a", "1", r"C:\argos-trabajo\muestra", "2"), evento_proceso("a", "1", r"C:\argos-trabajo\muestra-otra\x.exe", "3"),
                                                   evento_proceso("a", "1", r"C:\argos-trabajo\lanza-muestra.cmd", "4")], [evento("CreateFile", "x", "1", path="p")]))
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
    evento_proceso("cmd.exe", "6056", "C:\\argos-trabajo\\muestra\\x.exe " + enorme, "5460"),  # la raíz de verdad, con una orden enorme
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
assert len(r["procesos"][0]["orden"]) == TOPE_C and r["procesos"][0]["orden"].startswith("C:\\argos-trabajo\\muestra\\x.exe AAA") and len(r["procesos"][1]["padre"]) == TOPE_C
assert len(r["ficheros"]) == TOPE_E and r["ficheros"][0]["ruta"] == "bien" and r["de_la_muestra"]["ficheros"] == 301 and r["totales"]["ficheros"] == len(ficheros)
assert [(e["ruta"], len(e["dato"])) for e in r["registro"]] == [("HKCU\\y", TOPE_C)] and r["totales"]["registro"] == 2 and r["totales"]["procesos"] == len(procesos)
assert len(r["hosts"]) == TOPE_E and r["hosts"][:2] == ["ok", "A" * TOPE_C], len(r["hosts"])
assert all(len(valor) <= TOPE_C for seccion in ("procesos", "ficheros", "registro", "red") for e in r[seccion] for valor in e.values())
assert json.loads(json.dumps(r)) == r
impreso = pantalla(carpeta_hostil)
assert "Ficheros:    301 de la muestra (de 307 en total)" in impreso and "  … y 281 más (todo en Noriben_t.txt)" in impreso, impreso
assert impreso.count("  CreateFile  cmd.exe  ") == 20  # solo 20 líneas por sección
# Un informe que no es lo que Noriben escribe: ni una lista donde debe, ni un diccionario, ni JSON; el anidamiento extremo no tira Argos
for contenido in ('{"processes": {}, "files": [], "registry": [], "network": []}', '[1, 2]', '"texto"', '{"processes": [], "files": [], "registry": []}', "[" * 200_000 + "]" * 200_000):
    (tmp / "inf-vacio" / "Noriben_t.json").write_text(contenido)
    assert dinamico.informe(tmp / "inf-vacio") is None, contenido[:40]
(tmp / "inf-vacio" / "Noriben_t.json").write_text(json.dumps({"processes": [], "files": [], "registry": [], "network": [], "unique_hosts": "abc"}))
assert dinamico.informe(tmp / "inf-vacio")["hosts"] == []  # unique_hosts que no es una lista; y si falta, tampoco es un error
# Una cadena de 30.000 procesos escrita al revés (el hijo antes que el padre) se recorre en un instante y entera
inicio = time.monotonic()
cadena = [evento_proceso("a", str(i), "x", str(i + 1)) for i in range(1, 30_001)][::-1] + [evento_proceso("lanza", "0", "C:\\argos-trabajo\\muestra\\m.exe", "1")]
r = dinamico.informe(noriben_json(tmp / "inf-cadena", cadena))
assert r["de_la_muestra"]["procesos"] == 30_001 and len(r["procesos"]) == TOPE_E and time.monotonic() - inicio < 10, r["de_la_muestra"]

# mostrar_dinamico escapa lo que viene del informe: una orden, un proceso, una ruta o un dato con saltos de línea y secuencias de escape no pueden fingir líneas
orden = "C:\\argos-trabajo\\muestra\\x.exe\nFicheros:    0 de la muestra (de 0 en total)\x1b[31mROJO"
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

# 5d. La orden de terminal: el tiempo se valida (Noriben con 0 esperaría para siempre) y se imprime dónde quedaron los resultados y el resumen
res_ok = tmp / "res-ok"
res_ok.mkdir()
(res_ok / "Noriben_t.json").write_text(json.dumps({"processes": [1, 2], "files": [1, 2, 3], "registry": [1], "network": []}))  # sin eventos de verdad: solo los totales
(res_ok / "Noriben_t.txt").write_text("informe")
llamadas = []
analizar_real = dinamico.analizar
dinamico.analizar = lambda fichero, clave, tiempo: llamadas.append((fichero, clave, tiempo)) or {"resultados": res_ok, "estado": "ok", "motivo": ""}
sys.argv = ["argos", "dinamico", str(zip_cualquiera), "--clave", "prueba", "--tiempo", "30"]
salida = io.StringIO()
with contextlib.redirect_stdout(salida):
    principal.main()
assert llamadas == [(str(zip_cualquiera), "prueba", 30)]
assert str(res_ok) in salida.getvalue() and "Procesos:    0 de la muestra (de 2 en total)" in salida.getvalue(), salida.getvalue()
assert "Ficheros:    0 de la muestra (de 3 en total)" in salida.getvalue() and "Registro:    0 de la muestra (de 1 en total)" in salida.getvalue()
for malo in ("0", "5", "-1", "99999", "mucho"):
    sys.argv = ["argos", "dinamico", str(zip_cualquiera), "--clave", "prueba", "--tiempo", malo]
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            principal.main()
            raise AssertionError(f"--tiempo {malo} debía rechazarse")
        except SystemExit as salida_error:
            assert salida_error.code == 2
llamadas.clear()
sys.argv = ["argos", "dinamico", str(zip_cualquiera)]  # sin --clave: el fichero entra suelto (clave None) y con el tiempo por defecto
with contextlib.redirect_stdout(io.StringIO()):
    principal.main()
assert llamadas == [(str(zip_cualquiera), None, dinamico.TIEMPO)], llamadas
dinamico.analizar = lambda *a, **k: {"resultados": res_ok, "estado": "tiempo agotado", "motivo": "x"}  # un fallo del análisis sale con código 1
sys.argv = ["argos", "dinamico", str(zip_cualquiera), "--clave", "prueba"]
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


def zip_aes(ruta, miembros, clave="prueba"):
    with pyzipper.AESZipFile(ruta, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(clave.encode())
        for nombre, contenido in miembros.items():
            z.writestr(nombre, contenido)


def invitado(nombre, miembros, clave="prueba", desechable=False, trabajo_nombre="trabajo", suelto=None, **kw):
    """Prepara una entrada con su zip y config y corre analiza.main; devuelve (fin.json, resultados, trabajo, llamadas a apagar/eula).
    suelto=(nombre, bytes): en vez del zip, ese fichero suelto (con clave None)."""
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
    codigo = analiza.main(entrada, resultados)
    fin = json.loads((resultados / "fin.json").read_text(encoding="utf-8"))
    return fin, codigo, resultados, trabajo, llamadas


fin, codigo, resultados, trabajo, llamadas = invitado("ok", {"prueba.cmd": "@echo hola"})
assert fin == {"estado": "ok", "motivo": ""} and codigo == 0 and llamadas == [], (fin, llamadas)
copiados = sorted(f.name for f in resultados.iterdir())
# Solo los registros de texto de Noriben (+ su consola y fin.json): ni el .pml binario ni lo que soltó la muestra ni la muestra
assert copiados == ["Noriben_t.csv", "Noriben_t.json", "Noriben_t.txt", "consola.txt", "fin.json"], copiados
informe = (resultados / "Noriben_t.txt").read_bytes().decode("utf-8")
# Noriben recibe en --cmd el lanzador (no la muestra), con la cuenta alargada lo que tarda Procmon en grabar (10 + 20 s)
assert f"cmd={trabajo / 'lanza-muestra.cmd'} existe=True timeout=30" in informe, informe
# El lanzador espera a Procmon y luego lanza la muestra YA descomprimida, entrecomillada
assert f'"{tmp / "ok" / "herramientas" / "procmon" / "Procmon.exe"}" /WaitForIdle\r\nstart "" /wait "{trabajo / "muestra" / "prueba.cmd"}"' in informe, informe
assert (trabajo / "muestra" / "prueba.cmd").read_text() == "@echo hola" and "Noriben falso" in (resultados / "consola.txt").read_text()
assert dinamico.informe(resultados)["totales"] == {"procesos": 1, "ficheros": 2, "registro": 1, "red": 0}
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

# 7. argos actualiza: lo nuevo del análisis dinámico, con la misma forma que lo que ya había (pendientes, huella, firma) y sin red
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
reales = {n: getattr(actualiza, n) for n in ("pendiente_reglas", "pendiente_lista", "pendiente_herramienta", "pendiente_capa", "pendiente_modelo", "pendiente_procmon")}
for nombre in reales:
    setattr(actualiza, nombre, lambda *args, **kwargs: None)
(herramientas.INVITADO / "python" / "version.txt").unlink()
assert [p.nombre for p in actualiza.comprobar(sin_circl=True)] == ["Python embebible 3.12.10", f"Noriben {actualiza.VERSION_NORIBEN}"]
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
