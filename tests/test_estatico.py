# Se lanza con: python tests/test_estatico.py (usa notepad.exe del propio Windows; la parte de las reglas YARA, la última, no usa la red ni los datos de remany-datos: reglas falsas en una carpeta temporal)
from pathlib import Path

from remany.estatico import analizar_pe, suplantacion, verificar_firma

datos = analizar_pe(Path(r"C:\Windows\System32\notepad.exe").read_bytes())
assert datos["arquitectura"] == "x64 (64 bits)"
nombres = [s["nombre"] for s in datos["secciones"]]
assert ".text" in nombres and ".rsrc" in nombres
assert all(0 <= s["entropia"] <= 8 for s in datos["secciones"])
assert "GDI32.dll" in datos["importaciones"]
assert sum(len(f) for f in datos["importaciones"].values()) > 100

# Lo que no es un ejecutable de Windows no rompe nada: da None
assert analizar_pe(b"esto no es un ejecutable") is None

# Firma: notepad.exe está firmado por Microsoft (en un catálogo de Windows); el lanzador remany.exe no lleva firma
import sys

firma = verificar_firma(r"C:\Windows\System32\notepad.exe")
assert firma["estado"] == "válida" and "Microsoft" in firma["firmante"]
assert verificar_firma(Path(sys.executable).with_name("remany.exe"))["estado"] == "sin firma"
# Si PowerShell falla, se pasa de tiempo o responde otra cosa, la firma sale «no se pudo comprobar» / «tiempo agotado» y el análisis sigue (antes la excepción
# tumbaba el análisis del fichero: visto en la VM, 2026-11-17)
import subprocess
from unittest import mock

from remany import estatico

for efecto, esperado in ((subprocess.CalledProcessError(1, "powershell", "", "Get-AuthenticodeSignature : algo falló"), "no se pudo comprobar (PowerShell salió con 1: Get-AuthenticodeSignature : algo falló)"),
                         (subprocess.TimeoutExpired("powershell", 120), "tiempo agotado")):
    with mock.patch.object(estatico.subprocess, "run", side_effect=efecto):
        f = verificar_firma(r"C:\Windows\System32\notepad.exe")
    assert f == {"estado": esperado, "tipo": "", "firmante": "", "serie": "", "emisor": ""}, f
with mock.patch.object(estatico.subprocess, "run", return_value=subprocess.CompletedProcess("powershell", 0, "no es json", "")):
    assert verificar_firma(r"C:\Windows\System32\notepad.exe")["estado"].startswith("no se pudo comprobar")

# Suplantación: un notepad de verdad no da indicios; su firma va en catálogo, así que no hay zona incrustada que revisar
assert suplantacion(datos, firma) == []
assert datos["zona_firma"] is None

# ...pero si los datos de versión dicen ser de Microsoft y firma otro, avisa
datos_mentirosos = {**datos, "version": {"empresa": "Microsoft Corporation", "nombre_original": "NOTEPAD.EXE"}}
avisos = suplantacion(datos_mentirosos, {"estado": "válida", "tipo": "incrustada en el fichero", "firmante": "CN=Evil Lda, O=Evil Lda"})
assert any("suplantación" in a and "Evil Lda" in a for a in avisos), avisos

# Un fabricante legítimo que no está en la lista de remAny y firma lo suyo no es suplantación: no da aviso
datos_nextcloud = {**datos, "version": {"empresa": "Nextcloud GmbH", "nombre_original": "nextcloud.exe"}}
assert suplantacion(datos_nextcloud, {"estado": "válida", "tipo": "incrustada en el fichero", "firmante": "CN=Nextcloud GmbH, O=Nextcloud GmbH"}) == []

# Sin firma y diciendo ser de Microsoft: también avisa
assert any("no está firmado" in a for a in suplantacion(datos_mentirosos, {"estado": "sin firma", "tipo": "", "firmante": ""}))

# Zona de firma de verdad: python.exe lleva firma incrustada y está limpio; con bytes pegados al final, remAny los cuenta
import shutil
import tempfile

base = Path(sys.base_prefix) / "python.exe"
assert base.is_file(), f"no encuentro el python base: {base}"
assert suplantacion(analizar_pe(base.read_bytes()), verificar_firma(base)) == []
with tempfile.TemporaryDirectory() as tmp:
    copia = Path(tmp) / "python-copia.exe"
    shutil.copyfile(base, copia)
    with open(copia, "ab") as f:
        f.write(b"x" * 512)
    pe_copia = analizar_pe(copia.read_bytes())
    assert pe_copia["zona_firma"]["tras"] == 512
    assert any("después de la firma" in a for a in suplantacion(pe_copia, verificar_firma(copia)))

# Las reglas YARA se guardan cifradas en disco (zip AES, clave fija): aquí con reglas falsas en una carpeta temporal, sin red y sin tocar remany-datos
import hashlib
import io
import logging
import zipfile
from unittest import mock

import pyzipper

from remany import actualiza, estatico

anterior = estatico.REGLAS
try:
    with tempfile.TemporaryDirectory(prefix="remany-test-estatico-") as carpeta:
        estatico.REGLAS = Path(carpeta)
        estatico.cargar_reglas.cache_clear()
        assert estatico.cargar_reglas() is None

        ruta = Path(carpeta) / estatico.REGLAS_ZIP
        with pyzipper.AESZipFile(ruta, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
            z.setpassword(estatico.CLAVE_REGLAS)
            z.writestr("prueba.yar", "rule prueba { condition: true }")
        estatico.cargar_reglas.cache_clear()
        assert estatico.cargar_reglas() is not None
        assert [nombre for nombre, _ in estatico.yara(b"x")] == ["prueba"]

        ruta.write_bytes(b"no es un zip")
        estatico.cargar_reglas.cache_clear()
        assert estatico.cargar_reglas() is None

        with mock.patch.object(estatico.pyzipper, "AESZipFile", side_effect=OSError(22, "archivo ocupado")):
            estatico.cargar_reglas.cache_clear()
            assert estatico.cargar_reglas() is None

        # Unas reglas que no compilan no tumban el análisis: se registran, con su traza, y es como no tener reglas
        with pyzipper.AESZipFile(ruta, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
            z.setpassword(estatico.CLAVE_REGLAS)
            z.writestr("rota.yar", "rule rota { condition: no_existe }")
        estatico.cargar_reglas.cache_clear()
        with mock.patch.object(logging.getLogger("remany"), "exception") as registrar:
            assert estatico.cargar_reglas() is None and estatico.yara(b"x") is None
        registrar.assert_called_once()  # una sola vez: cargar_reglas recuerda su resultado

        # Instalar las reglas (actualiza.instalar_reglas), con actualiza.abrir falso: «descarga» el zip de YARA Forge desde la memoria. La API de GitHub da el SHA-256
        # del asset: si no coincide no se escribe nada (ni el .parte ni version.txt) y, si coincide, queda el .yarz y la caché de cargar_reglas limpia
        oficial = io.BytesIO()
        with zipfile.ZipFile(oficial, "w") as z:
            z.writestr("yara-forge-rules-core.yar", 'rule instalada { meta: description = "la instaló el test" condition: true }')
        oficial = oficial.getvalue()
        huella = hashlib.sha256(oficial).hexdigest()
        instaladas = Path(carpeta) / "instaladas"
        destino, version = instaladas / estatico.REGLAS_ZIP, instaladas / "version.txt"

        def pendiente(huella):
            return actualiza.Pendiente("reglas YARA 20261027", "no hay copia", len(oficial), "https://ejemplo.invalid/yara-forge-rules-core.zip", destino, "20261027",
                                       actualiza.instalar_reglas, huella)

        estatico.REGLAS = instaladas
        estatico.cargar_reglas.cache_clear()
        with mock.patch.object(actualiza, "abrir", lambda url, *args, **kwargs: io.BytesIO(oficial)), mock.patch.object(actualiza, "VERSION_REGLAS", version):
            assert estatico.cargar_reglas() is None  # aún no hay reglas, y la caché lo recuerda
            try:
                actualiza.instalar_reglas(pendiente("0" * 64))
                raise AssertionError("tenía que fallar: la huella no coincide")
            except OSError as error:
                assert "huella" in str(error) and huella in str(error) and "0" * 64 in str(error), error
            assert not instaladas.exists() and estatico.cargar_reglas() is None  # ni la carpeta: no se escribió nada
            actualiza.instalar_reglas(pendiente(huella))
            assert sorted(p.name for p in instaladas.iterdir()) == sorted([estatico.REGLAS_ZIP, "version.txt"]) and version.read_text() == "20261027"  # sin .parte
            assert [nombre for nombre, _ in estatico.yara(b"x")] == ["instalada"]  # sin limpiar la caché a mano: instalar_reglas ya la limpió
            # ponytail: sin digest en la API (huella None) solo se comprueba el tamaño, como antes
            destino.unlink()
            actualiza.instalar_reglas(pendiente(None))
            assert destino.is_file()

        # pendiente_reglas pasa el digest de la API como huella, sin el «sha256:» (None si la API no lo trae o es de otro algoritmo)
        with mock.patch.object(actualiza, "REGLAS", Path(carpeta) / "nada"), mock.patch.object(actualiza, "VERSION_REGLAS", Path(carpeta) / "nada" / "version.txt"):
            for extra, esperada in (({"digest": f"sha256:{huella}"}, huella), ({}, None), ({"digest": None}, None), ({"digest": "sha1:abc"}, None)):
                release = ("20261027", {"size": len(oficial), "browser_download_url": "https://ejemplo.invalid/y.zip", **extra})
                with mock.patch.object(actualiza, "ultima_release", lambda api, patron, espera: release):
                    p = actualiza.pendiente_reglas(5)
                assert p.huella == esperada and p.instalador is actualiza.instalar_reglas and p.version == "20261027", (extra, p)
finally:
    estatico.REGLAS = anterior
    estatico.cargar_reglas.cache_clear()

print("OK")
