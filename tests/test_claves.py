# Se lanza con: python tests/test_claves.py (no usa la red ni toca tus claves: las variables se ponen y se quitan aquí, la red es una función falsa y el registro va a una carpeta temporal)
import logging
import os
import shutil
import sys
import tempfile
import threading
from pathlib import Path
from unittest import mock

from remany import actualiza, clave_de_api, enlinea, nombres_de_clave, ventana

NOMBRES = ("REMANY_ABUSECH_KEY", "ARGOS_ABUSECH_KEY", "REMANY_VT_KEY", "ARGOS_VT_KEY")  # las REMANY_ y las ARGOS_ de cuando la app se llamaba Argos
HUELLA = "ab" * 32


def poner(**variables):
    """Deja en el entorno SOLO estas variables de clave: lo que haya en tu entorno (de cualquiera de los cuatro nombres) no cuenta."""
    for nombre in NOMBRES:
        os.environ.pop(nombre, None)
    os.environ.update(variables)


poner()

# 1. Los dos nombres de cada clave: el nuevo y el de antes
assert nombres_de_clave("REMANY_ABUSECH_KEY") == ("REMANY_ABUSECH_KEY", "ARGOS_ABUSECH_KEY")
assert nombres_de_clave("REMANY_VT_KEY") == ("REMANY_VT_KEY", "ARGOS_VT_KEY")
assert [v for _, _, v, _ in enlinea.SERVICIOS if v] == ["REMANY_ABUSECH_KEY", "REMANY_VT_KEY"]  # lo que enseña el aviso «sin clave» ya es REMANY_

# 2. REMANY_ gana a ARGOS_; ARGOS_ sola sigue valiendo; sin ninguna, nada; los espacios de los extremos se recortan; una REMANY_ en blanco no tapa a la ARGOS_
for variable, nuevo, viejo in (("REMANY_ABUSECH_KEY", "nueva-abuse-111", "vieja-abuse-222"), ("REMANY_VT_KEY", "nueva-vt-333", "vieja-vt-444")):
    antiguo = "ARGOS_" + variable.removeprefix("REMANY_")
    poner()
    assert clave_de_api(variable) == ""
    poner(**{antiguo: f"  {viejo}  "})
    assert clave_de_api(variable) == viejo, "una clave puesta con el nombre de antes tiene que seguir valiendo"
    poner(**{variable: f" {nuevo} ", antiguo: viejo})
    assert clave_de_api(variable) == nuevo, "con las dos puestas gana la REMANY_"
    poner(**{variable: "   ", antiguo: viejo})
    assert clave_de_api(variable) == viejo, "una REMANY_ en blanco es no tenerla"
    poner(**{variable: nuevo})
    assert clave_de_api(variable) == nuevo

# 3. Lo que sale a la red lleva la clave que toca: en cada petición, la cabecera de su servicio
peticiones = []  # (url, cabeceras)


class Respuesta:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return b'{"query_status": "hash_not_found"}'


def abrir_falso(url, metodo="GET", espera=None, cabeceras=None, datos=None):
    peticiones.append((url, cabeceras))
    return Respuesta()


def cabecera(servicio, nombre):
    """El valor de esa cabecera en la petición de ese servicio (mb-api, virustotal), o None si no se hizo o no la llevaba."""
    return next((c.get(nombre) for u, c in peticiones if servicio in u), None)


abrir_real = enlinea.abrir
enlinea.abrir = abrir_falso
try:
    poner(ARGOS_ABUSECH_KEY="vieja-abuse-222", ARGOS_VT_KEY="vieja-vt-444")
    peticiones.clear()
    enlinea.consultar(HUELLA)
    assert cabecera("mb-api", "Auth-Key") == "vieja-abuse-222" and cabecera("virustotal", "x-apikey") == "vieja-vt-444", peticiones

    poner(REMANY_ABUSECH_KEY="nueva-abuse-111", REMANY_VT_KEY="nueva-vt-333", ARGOS_ABUSECH_KEY="vieja-abuse-222", ARGOS_VT_KEY="vieja-vt-444")
    peticiones.clear()
    resultado = enlinea.consultar(HUELLA)
    assert cabecera("mb-api", "Auth-Key") == "nueva-abuse-111" and cabecera("virustotal", "x-apikey") == "nueva-vt-333", peticiones
    assert not any(c in str(resultado) for c in ("nueva-abuse-111", "nueva-vt-333", "vieja-abuse-222", "vieja-vt-444")), resultado

    poner()
    peticiones.clear()
    resultado = enlinea.consultar(HUELLA)
    assert [u for u, _ in peticiones] == [f"https://hashlookup.circl.lu/lookup/sha256/{HUELLA}"], peticiones  # sin clave no se le pregunta nada a MalwareBazaar ni a VirusTotal
    assert "setx REMANY_ABUSECH_KEY" in resultado["MalwareBazaar"]["detalle"] and "setx REMANY_VT_KEY" in resultado["VirusTotal"]["detalle"], resultado
finally:
    enlinea.abrir = abrir_real

# ...y la de abuse.ch de «remany actualiza» sale del mismo sitio
poner(ARGOS_ABUSECH_KEY=" vieja-abuse-222 ")
assert actualiza.clave_abusech() == "vieja-abuse-222"
poner(REMANY_ABUSECH_KEY="nueva-abuse-111", ARGOS_ABUSECH_KEY="vieja-abuse-222")
assert actualiza.clave_abusech() == "nueva-abuse-111"
poner()
assert actualiza.clave_abusech() == ""

# 4. Ninguna de las cuatro aparece en el registro de la ventana, ni en un mensaje ni en el texto de una excepción: salen como «***». Cuatro valores distintos (ninguno dentro de otro)
valores = {"REMANY_ABUSECH_KEY": "nueva-abuse-111", "ARGOS_ABUSECH_KEY": "vieja-abuse-222", "REMANY_VT_KEY": "nueva-vt-333", "ARGOS_VT_KEY": "vieja-vt-444"}
tmp = Path(tempfile.mkdtemp(prefix="remany-test-claves-"))
registro = ventana.registro
nivel_antes, ganchos_antes = registro.level, (sys.excepthook, threading.excepthook)
manejadores_antes = {nombre: list(logging.getLogger(nombre).handlers) for nombre in ("remany", "pywebview")}
sys.excepthook, threading.excepthook = (lambda *args: None), (lambda args: None)  # lo «anterior» que configurar_registro encadena: aquí no escribe nada
manejador = None
try:
    poner(**valores)
    with mock.patch.object(ventana, "REGISTRO", tmp / "remany-ventana.log"):
        manejador = ventana.configurar_registro()
        assert manejador is not None
        registro.error("falló con %s, %s, %s y %s", *valores.values())
        try:
            raise OSError(f"HTTP con {valores['ARGOS_ABUSECH_KEY']}")
        except OSError:
            registro.exception("traza con la clave %s", valores["REMANY_VT_KEY"])
        manejador.flush()
        texto = (tmp / "remany-ventana.log").read_text(encoding="utf-8")
    sin_ninguna = [nombre for nombre, valor in valores.items() if valor in texto]
    assert not sin_ninguna, f"el registro lleva el valor de {sin_ninguna}: {texto}"
    assert "OSError: HTTP con ***" in texto and texto.count("***") == 6, texto  # 4 en el primer mensaje, 1 en el segundo y 1 en la excepción; se nota dónde estaban
finally:
    if manejador is not None:
        manejador.close()
    for nombre, antes in manejadores_antes.items():
        logging.getLogger(nombre).handlers[:] = antes
    registro.setLevel(nivel_antes)
    sys.excepthook, threading.excepthook = ganchos_antes
    shutil.rmtree(tmp, ignore_errors=True)

print("OK")
