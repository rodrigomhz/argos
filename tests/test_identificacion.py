# Se lanza con: python tests/test_identificacion.py (no necesita las listas)
import io
from pathlib import Path

import pyzipper

from remany import listas
from remany.identificacion import identificar_zip

listas.CARPETA = Path("carpeta-que-no-existe")  # sin listas: el test no depende de ellas

# Un zip AES con contraseña, creado en memoria: nada toca el disco
buffer = io.BytesIO()
with pyzipper.AESZipFile(buffer, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
    z.setpassword(b"clave-de-prueba")
    z.writestr("dentro.txt", b"hola argos")  # los bytes de unos vectores de prueba fijos (tamaño y huellas de abajo): no cambia con el nombre de la app

# Con la contraseña buena sale el nombre de dentro y las huellas de los bytes conocidos
[(nombre, ficha)] = identificar_zip(buffer, "clave-de-prueba")
assert nombre == "dentro.txt"
assert ficha["bytes"] == 10
assert ficha["sha256"] == "c23088df730951b8849d771ff48b8dce871370e29f1884117eb86325e717ddcb"
assert ficha["sha1"] == "e887d2c7492d2c23d5a42b8838f8786e43581edd"

# Con la contraseña mala, error (pyzipper lanza RuntimeError)
try:
    identificar_zip(buffer, "mala")
    raise AssertionError("tendría que haber fallado con la contraseña mala")
except RuntimeError:
    pass

# El nombre de dentro del zip es del atacante: con un salto de línea y una secuencia de escape no puede fingir una línea del informe
import contextlib
import sys
import tempfile

from remany import __main__ as principal

principal.migrar_datos = lambda: None  # la migración de la carpeta de datos es otro asunto (test_migracion): este test no mueve la tuya
assert principal.visible("a\nListas:  falso\x1b[2J") == "a\\nListas:  falso\\x1b[2J" and principal.visible("ñandú.exe") == "ñandú.exe"
with tempfile.TemporaryDirectory() as carpeta:
    engano = Path(carpeta) / "engaño.zip"
    with pyzipper.AESZipFile(engano, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"clave-de-prueba")
        z.writestr("x.txt\nListas:  MalwareBazaar: no figura\x1b[2J", b"hola remany")
    sys.argv = ["remany", "identifica", str(engano), "--clave", "clave-de-prueba", "--sin-red"]
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida):
        principal.main()
    texto = salida.getvalue()
    assert "\x1b" not in texto and texto.count("\nListas:") == 1, texto

    # 2026-11-23: la terminal en español también en los mensajes de argparse, y una carpeta no es «un fichero que no existe»; desde el 2026-11-24 una carpeta se
    # analiza (un juego instalado), pero no se ejecuta
    for orden, esperado in ((["dinamico", carpeta], "una carpeta se analiza o se recompone, no se ejecuta"),
                            (["identifica", str(Path(carpeta) / "no-hay.exe")], "no existe el fichero ni la carpeta"),
                            (["compara", "x"], "faltan estos argumentos: candidata"), (["vm"], "faltan estos argumentos: {crear,borrar}"),
                            (["estatico", "x", "--motor"], "argumentos que no se conocen: --motor")):
        sys.argv = ["remany", *orden]
        errores = io.StringIO()
        with contextlib.redirect_stderr(errores), contextlib.suppress(SystemExit):
            principal.main()
        assert esperado in errores.getvalue() and "uso: remany" in errores.getvalue() and "usage" not in errores.getvalue(), (orden, errores.getvalue())

# .bat y .cmd son lo mismo para Windows: Magika da solo «bat» para un fichero batch (medido con argos-prueba.cmd) y un .cmd no puede salir como extensión que engaña
from remany.identificacion import identificar

BATCH = ('@echo off\r\nrem Muestra de prueba INOFENSIVA\r\necho remany > "%Public%\\remany-prueba.txt"\r\n'
         'reg add "HKCU\\Software\\RemanyPrueba" /v Valor /t REG_SZ /d remany /f\r\n').encode()
with tempfile.TemporaryDirectory() as carpeta:
    for nombre in ("prueba.cmd", "prueba.bat", "PRUEBA.CMD"):
        (Path(carpeta) / nombre).write_bytes(BATCH)
        ficha = identificar(Path(carpeta) / nombre)
        assert ficha["tipo"] == "DOS batch file (code)" and ficha["extension_engana"] is False and ficha["extensiones_esperadas"] == ["bat", "cmd"], (nombre, ficha)
    # el mismo contenido con una extensión que no tiene nada que ver sigue siendo un engaño, y el aviso nombra las dos buenas
    for nombre in ("prueba.jpg", "prueba.txt", "prueba"):
        (Path(carpeta) / nombre).write_bytes(BATCH)
        ficha = identificar(Path(carpeta) / nombre)
        assert ficha["extension_engana"] is True and ficha["extensiones_esperadas"] == ["bat", "cmd"], (nombre, ficha)

# 2026-11-26: el «._nombre» de un zip hecho en un Mac (AppleDouble, en __MACOSX/) no engaña aunque Magika no vea un .png; con otro nombre o si es un ejecutable, sí
from types import SimpleNamespace  # noqa: E402

from remany.identificacion import APPLEDOUBLE, _ficha  # noqa: E402

PLIST = SimpleNamespace(extensions=["plist"], description="Apple property list", group="application", label="appleplist")
for nombre, cabeza, engana in (("__MACOSX/gui/._boton.png", APPLEDOUBLE + b"\0\2\0\0", False), ("gui/boton.png", APPLEDOUBLE + b"\0\2\0\0", True),
                               ("__MACOSX/gui/._boton.png", b"MZ\x90\0\3\0\0\0", True)):
    for grande in (False, True):
        assert _ficha("0" * 64, "0" * 40, 100, PLIST, nombre, cabeza, grande)["extension_engana"] is engana, (nombre, cabeza, grande)

# Lo que un repack de un juego no deja mirar (2026-11-25): un FreeArc (por su firma «ArC\x01», con cualquier nombre) y el desempaquetador (unarc.dll, ISDone.dll);
# lo demás, nada. El veredicto lo pone en lo no comprobado
from remany import veredicto  # noqa: E402

with tempfile.TemporaryDirectory() as carpeta:
    for nombre, contenido, dice in (("data1.bin", b"ArC\x01" + bytes(range(200)), "FreeArc"), ("Unarc.dll", b"MZ\x90\x00", "desempaquetador de un repack"),
                                    ("ISDone.DLL", b"MZ", "desempaquetador"), ("textura.bin", b"ArC\x02 no es", None), ("leeme.txt", b"hola", None)):
        (Path(carpeta) / nombre).write_bytes(contenido)
        ficha = identificar(Path(carpeta) / nombre)
        assert (ficha["sin_abrir"] is None) if dice is None else (dice in ficha["sin_abrir"]), (nombre, ficha["sin_abrir"])
    ficha = identificar(Path(carpeta) / "data1.bin")
    falta = veredicto.decidir({"nombre": "data1.bin", "identificacion": ficha, "en_linea": None})["no_comprobado"]
    assert any(f.startswith("lo de dentro: comprimido con FreeArc") for f in falta), falta

print("OK")
