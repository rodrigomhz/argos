# Se lanza con: python tests/test_incrustados.py (usa el python.exe base de Windows y su python3.dll, que llevan firma incrustada, y el lanzador remany.exe,
# que no lleva; todo en memoria salvo un ejecutable inofensivo en una carpeta temporal para meterle recursos con la API de Windows; no usa la red ni tu remany-datos)
import ctypes
import os
import shutil
import sys
import tempfile
from ctypes import wintypes
from pathlib import Path

from remany import incrustados

firmado = (Path(sys.base_prefix) / "python.exe").read_bytes()
biblioteca = (Path(sys.base_prefix) / "python3.dll").read_bytes()
lanzador = Path(sys.executable).with_name("remany.exe").read_bytes()  # sin firma, con datos pegados detrás de su última sección (su zip)
solo_programa = lanzador[:incrustados._fin(lanzador, 0, len(lanzador))]  # el lanzador hasta donde dicen sus cabeceras, sin lo pegado
assert len(solo_programa) < len(lanzador), "el lanzador de remAny ya no lleva nada pegado: este test contaba con ello"


def dentro(datos):
    """[(nombre, bytes)] de lo que encuentra buscar()."""
    return [(nombre, datos[inicio:fin]) for nombre, inicio, fin in incrustados.buscar(datos)]


# 1. Lo que no es un ejecutable, o lo es y no lleva otro dentro: nada
for nombre, datos in (("texto", b"esto no es un ejecutable"), ("vacio", b""), ("python.exe", firmado), ("python3.dll", biblioteca), ("remany.exe", lanzador)):
    assert incrustados.buscar(datos) == [], nombre

# 2. Pegados detrás, uno tras otro: salen en orden, con su posición en el nombre, y el firmado sale byte a byte (su tabla de certificados dice dónde acaba)
envoltorio = lanzador + firmado + biblioteca + lanzador
a, b, c = len(lanzador), len(lanzador) + len(firmado), len(lanzador) + len(firmado) + len(biblioteca)
assert incrustados.buscar(envoltorio) == [(f"pegado-0x{a:08x}.exe", a, b), (f"pegado-0x{b:08x}.dll", b, c), (f"pegado-0x{c:08x}.exe", c, c + len(solo_programa))], incrustados.buscar(envoltorio)
assert [d for _, d in dentro(envoltorio)] == [firmado, biblioteca, solo_programa]  # el que no lleva firma sale sin lo que tenía pegado: es el límite anotado
# Un controlador del núcleo sale como .sys (el de Windows que hay en todos los equipos)
controlador = (Path(os.environ["SystemRoot"]) / "System32" / "drivers" / "null.sys").read_bytes()
[(nombre, _, _)] = incrustados.buscar(lanzador + controlador)
assert nombre == f"pegado-0x{len(lanzador):08x}.sys", nombre
# Con relleno entre medias (no hace falta que empiecen en una posición redonda) y con texto que parece una cabecera
relleno = b"MZ no soy un programa" + b"\0" * 50 + b"MZ" + b"\x90" * 58 + (64).to_bytes(4, "little") + b"PE\0\0" + b"\xff" * 300
con_relleno = lanzador + relleno + firmado + b"cola MZ" * 9
assert [d for _, d in dentro(con_relleno)] == [firmado]
assert dentro(con_relleno)[0][0] == f"pegado-0x{len(lanzador) + len(relleno):08x}.exe"

# 3. Uno cortado no sale: ni con las cabeceras a medias, ni si le falta el final (pide más bytes de los que hay)
for corte in (0x40, 0x100, 5000, len(firmado) - 100):
    assert incrustados.buscar(lanzador + firmado[:corte]) == [], corte
assert [d for _, d in dentro(lanzador + firmado[:5000] + firmado)] == [firmado]  # ...y uno cortado no tapa al entero que viene después
# Sin la marca «PE» donde dice la cabecera no es un ejecutable, aunque todo lo demás cuadre
marca = int.from_bytes(firmado[0x3C:0x40], "little")
assert firmado[marca:marca + 4] == b"PE\0\0"
assert incrustados.buscar(lanzador + firmado[:marca] + b"XX\0\0" + firmado[marca + 4:]) == []

# 4. Los que van dentro de otro no salen sueltos: se ven al abrir ese
doble = lanzador + firmado  # un programa con otro pegado...
assert [d for _, d in dentro(doble)] == [firmado]
capas = b"".join((solo_programa, solo_programa, firmado))  # ...y sin firma que diga dónde acaba el de fuera, cada cabecera es uno más
assert [d for _, d in dentro(capas)] == [solo_programa, firmado]

# 5. El tope: no se listan más de TOPE
tope = incrustados.TOPE
incrustados.TOPE = 2
try:
    assert len(incrustados.buscar(lanzador + firmado * 5)) == 2
finally:
    incrustados.TOPE = tope

# 6. En un recurso (metido con la API de Windows en una copia del programa): el recurso dice el tamaño exacto, así que el que no lleva firma sale ENTERO,
# con lo que tenía pegado; uno que no empieza donde empieza el recurso sale como «seccion» y hasta donde dicen sus cabeceras
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.BeginUpdateResourceW.restype = wintypes.HANDLE
kernel32.BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
kernel32.UpdateResourceW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wintypes.WORD, ctypes.c_char_p, wintypes.DWORD]
kernel32.EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
DATOS_CRUDOS = 10  # RT_RCDATA
with tempfile.TemporaryDirectory() as tmp:
    programa = Path(tmp) / "con-recursos.exe"
    programa.write_bytes(solo_programa)
    manejador = kernel32.BeginUpdateResourceW(str(programa), False)
    assert manejador, ctypes.get_last_error()
    for numero, datos in ((101, lanzador), (102, firmado), (103, b"relleno!" + biblioteca), (104, b"un texto cualquiera"), (105, solo_programa + firmado)):
        assert kernel32.UpdateResourceW(manejador, DATOS_CRUDOS, numero, 1033, datos, len(datos)), ctypes.get_last_error()
    assert kernel32.EndUpdateResourceW(manejador, False), ctypes.get_last_error()
    con_recursos = programa.read_bytes()
    shutil.copy(programa, Path(tmp) / "copia.exe")  # que el fichero se puede leer entero tras cerrarlo
encontrados = dentro(con_recursos)
# El recurso 105 es un programa con otro pegado: sale como uno solo (el recurso entero) y el de dentro no sale suelto
assert sorted(d for _, d in encontrados) == sorted([lanzador, firmado, biblioteca, solo_programa + firmado]), [(n, len(d)) for n, d in encontrados]
por_bytes = {d: n for n, d in encontrados}
assert por_bytes[lanzador].startswith("recurso-0x") and por_bytes[lanzador].endswith(".exe")
assert por_bytes[firmado].startswith("recurso-0x") and por_bytes[biblioteca].startswith("seccion-0x") and por_bytes[biblioteca].endswith(".dll"), por_bytes.values()
# Un recurso más pequeño que el ejecutable que dice llevar (cortado) no sale
recursos = incrustados._recursos(incrustados.pefile.PE(data=con_recursos, fast_load=True))
posicion = next(p for p, largo in recursos.items() if largo == len(firmado))
de_verdad = incrustados._recursos
incrustados._recursos = lambda pe: {**de_verdad(pe), posicion: len(firmado) - 100}
try:
    assert firmado not in [d for _, d in dentro(con_recursos)]
finally:
    incrustados._recursos = de_verdad

print("OK")
