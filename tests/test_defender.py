# Se lanza con: python tests/test_defender.py (usa notepad.exe y el Defender del propio Windows; no provoca ninguna detección)
import subprocess
import tempfile
from pathlib import Path

from remany import estatico, herramientas

notepad = r"C:\Windows\System32\notepad.exe"

# El nombre dentro del zip lo controla el atacante: nunca llega a la ruta del disco
assert estatico._nombre_seguro("../../escape.txt") == "muestra.txt"
assert estatico._nombre_seguro("C:\\Windows\\x.exe:stream") == "muestra"
assert estatico._nombre_seguro("a/b/factura.pdf") == "muestra.pdf"

# El ajuste se lee de verdad de Windows (0 preguntar, 1 enviar las seguras, 2 nunca, 3 enviar todas)
assert estatico.consentimiento_muestras() in (0, 1, 2, 3)

# 2026-11-23: lo leído vale CONSENTIMIENTO_VIGENCIA s (una segunda lectura no arranca otro PowerShell), y PowerShell tiene tope: si no contesta, «no disponible», y ese fallo
# también se recuerda (con Defender colgado, cada fichero de un zip no espera otra vez); pasada la vigencia, se vuelve a leer
from unittest import mock  # noqa: E402

estatico._consentimiento = (0.0, None)
with mock.patch.object(estatico.subprocess, "run", side_effect=subprocess.TimeoutExpired("powershell", estatico.ESPERA_CONSENTIMIENTO)) as run:
    assert estatico._puerta() == estatico._puerta() == {"estado": "no disponible", "detalle": ""} and run.call_count == 1, run.call_args_list
    assert run.call_args.kwargs["timeout"] == estatico.ESPERA_CONSENTIMIENTO
with mock.patch.object(estatico.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "2\n", "")) as run:
    estatico._consentimiento = (0.0, None)
    assert estatico.consentimiento_muestras() == estatico.consentimiento_muestras() == 2 and run.call_count == 1
    with mock.patch.object(estatico.time, "monotonic", return_value=estatico._consentimiento[0] + 1):
        assert estatico.consentimiento_muestras() == 2 and run.call_count == 2, "pasada la vigencia, se lee otra vez"
estatico._consentimiento = (0.0, None)

# Se anota cada orden externa que se lanza, para saber si se ha ejecutado MpCmdRun. El escaneo pasa por herramientas._lanzar (como capa y DIE: así lo cortan
# cancelar() y cortar(), y tiene tiempo máximo), que arranca el proceso con subprocess.Popen
lanzadas = []
creadas = []
lanzar = subprocess.Popen


def espia(orden, *args, **kwargs):
    lanzadas.append(Path(orden[0]).name)
    creadas.append(kwargs.get("creationflags"))
    return lanzar(orden, *args, **kwargs)


subprocess.Popen = espia

# La puerta: con 1 o 3 (Windows enviaría muestras sin preguntar) no se ejecuta MpCmdRun ni se escribe nada en el disco
crear_carpeta = tempfile.TemporaryDirectory


def no_escribir(*args, **kwargs):
    raise AssertionError("con el envío automático activado no se debe escribir nada en el disco")


tempfile.TemporaryDirectory = no_escribir
for valor in (1, 3):
    estatico.consentimiento_muestras = lambda: valor
    assert estatico.defender(notepad)["estado"] == "omitido"
    # un miembro de un zip (bytes en memoria): copia_temporal tampoco da copia, y SinCopia lleva el veredicto de Defender
    try:
        with estatico.copia_temporal(b"x", "x.txt"):
            raise AssertionError("con el envío automático activado no se debe dar ninguna copia")
    except estatico.SinCopia as sin:
        assert sin.defender["estado"] == "omitido"
assert lanzadas == []
tempfile.TemporaryDirectory = crear_carpeta

# Con 0 o 2 sí se ejecuta
for valor in (0, 2):
    estatico.consentimiento_muestras = lambda: valor
    lanzadas.clear()
    assert estatico.defender(notepad)["estado"] == "sin amenazas"
    assert lanzadas == ["MpCmdRun.exe"]
assert creadas and all(bandera == subprocess.CREATE_NO_WINDOW for bandera in creadas), creadas  # sin ventana de consola

# MpCmdRun también devuelve 2 cuando falla (aquí, un fichero que no existe): eso no es una amenaza
assert estatico.defender(r"C:\no\existe\remany.exe")["estado"] == "error"

# Un fichero que viene de un zip: su copia vive en una carpeta temporal que se borra al salir; el nombre "../../escape.txt" no escapa de ella
temporal = Path(tempfile.gettempdir())
with estatico.copia_temporal(b"texto inofensivo", "../../escape.txt") as copia:
    assert copia.name == "muestra.txt" and copia.read_bytes() == b"texto inofensivo"
    assert copia.parent.name.startswith("remany-defender-") and copia.parent.parent.samefile(temporal)
    assert estatico.defender(copia, puerta=False) == {"estado": "sin amenazas", "detalle": ""}  # como lo escanea el motor: copia_temporal ya pasó la puerta
assert not copia.parent.exists() and not list(temporal.glob("remany-defender-*"))
assert not (temporal / "escape.txt").exists() and not (temporal.parent / "escape.txt").exists()  # ni donde caería "../escape.txt" ni "../../escape.txt"

subprocess.Popen = lanzar  # se acabó el espía

# cancelar() (el botón «Cancelar») corta el escaneo como el de capa y DIE: _lanzar no arranca MpCmdRun y el resultado es un error, no una excepción; reanudar() lo deshace
estatico.consentimiento_muestras = lambda: 2
herramientas.cancelar()
cancelado = estatico.defender(notepad)
herramientas.reanudar()
assert cancelado["estado"] == "error" and "cancelado" in cancelado["detalle"], cancelado
assert estatico.defender(notepad)["estado"] == "sin amenazas"  # y el siguiente análisis escanea con normalidad

# Código 2 con una amenaza nombrada en la salida (formato real de MpCmdRun, con un nombre inventado) = detectado
lanzar_real = herramientas._lanzar
salida = "Scanning x found 1 threats.\n\n----- Threat information -----\nThreat                  : Virus:Test/Falso\nResources               : 1 total\n"
herramientas._lanzar = lambda orden, espera, env=None: (2, salida, "")
assert estatico.defender(notepad) == {"estado": "DETECTADO", "detalle": "Virus:Test/Falso"}

# El escaneo tiene tiempo máximo: con el servicio de Defender colgado, _lanzar lo mata y lanza TimeoutExpired, y el resultado es «tiempo agotado» (nadie espera para siempre)
esperas = []


def colgado(orden, espera, env=None):
    esperas.append(espera)
    raise subprocess.TimeoutExpired(orden, espera)


herramientas._lanzar = colgado
assert herramientas.ESPERA["defender"] >= 300  # generoso: un fichero grande o un servicio lento no deben dar un falso «tiempo agotado»
assert estatico.defender(notepad) == {"estado": "tiempo agotado", "detalle": f"más de {herramientas.ESPERA['defender']} s"} and esperas == [herramientas.ESPERA["defender"]]

# La consulta del nombre de la amenaza también pasa por _lanzar (con la carpeta en el entorno de PowerShell, no en la orden) y con su tiempo máximo; sin nombre ("") si se cuelga o se corta
consultas = []


def powershell_falso(orden, espera, env=None):
    consultas.append((Path(orden[0]).name, espera, env["REMANY_CARPETA"], len(env) > 1, "remany-defender-abc" not in orden[-1]))
    return 0, "  Trojan:Win32/Falso \n", ""


herramientas._lanzar = powershell_falso
assert estatico._amenaza_registrada("remany-defender-abc") == "Trojan:Win32/Falso"
assert consultas == [("powershell", herramientas.ESPERA["amenaza"], "remany-defender-abc", True, True)], consultas  # el entorno de remAny más la carpeta, y el valor de la carpeta no va dentro de la orden
herramientas._lanzar = colgado
assert estatico._amenaza_registrada("x") == ""
herramientas._lanzar = lambda orden, espera, env=None: (_ for _ in ()).throw(OSError("análisis cancelado"))
assert estatico._amenaza_registrada("x") == ""
herramientas._lanzar = lanzar_real

print("OK")
