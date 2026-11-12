# Se lanza con: python tests/test_capesolo.py (no usa la red: las descargas y la comprobación de firmas son falsas y la carpeta de herramientas es temporal)
import os
import re
import tempfile
from pathlib import Path
from unittest import mock

from remany import actualiza, herramientas

# 1. capesolo.json: cada descarga de PyPI y Python con su huella; nada repetido; el wheel de CAPEsolo es el de la versión anotada
c = actualiza.CAPESOLO
assert c["python"]["url"] == f"https://www.python.org/ftp/python/{actualiza.PYTHON_VERSION}/python-{actualiza.PYTHON_VERSION}-amd64.exe"
for f in (c["python"], *c["pypi"]):
    assert re.fullmatch(r"[0-9a-f]{64}", f["sha256"]) and f["tamano"] > 0 and f["url"].startswith("https://") and f["url"].endswith("/" + f["nombre"]), f
assert all(f["url"].startswith("https://files.pythonhosted.org/") for f in c["pypi"])
assert len({f["nombre"] for f in c["pypi"]}) == len(c["pypi"]) == 80
assert f"capesolo-{c['version']}-py3-none-any.whl" in {f["nombre"] for f in c["pypi"]}
assert "netstruct-1.1.2.zip" in {f["nombre"] for f in c["pypi"]}, "netstruct no publica wheel: va su código fuente"

# 2. Solo con REMANY_CAPESOLO=acepto (sin distinguir mayúsculas ni espacios de los extremos)
for valor, esperado in (("acepto", True), ("  ACEPTO ", True), ("si", False), ("", False), (None, False)):
    with mock.patch.dict(os.environ, {} if valor is None else {"REMANY_CAPESOLO": valor}):
        if valor is None:
            os.environ.pop("REMANY_CAPESOLO", None)
        assert actualiza.capesolo_aceptado() is esperado, valor

with tempfile.TemporaryDirectory() as temporal, mock.patch.object(herramientas, "CARPETA", Path(temporal)):
    carpeta = Path(temporal) / "capesolo"

    # 3. Pendiente: nada sin aceptar; sin copia o de otra versión, sí; al día, no
    with mock.patch.dict(os.environ, {"REMANY_CAPESOLO": "no"}):
        assert actualiza.pendiente_capesolo() is None, "sin aceptarlo no se baja"
    with mock.patch.dict(os.environ, {"REMANY_CAPESOLO": "acepto"}):
        p = actualiza.pendiente_capesolo()
        assert p.motivo == "no hay copia" and p.destino == carpeta and p.version == c["version"] and p.instalador is actualiza.instalar_capesolo
        assert p.tamano == c["python"]["tamano"] + sum(f["tamano"] for f in c["pypi"])
        carpeta.mkdir()
        (carpeta / "version.txt").write_text("0.0.1")
        assert actualiza.pendiente_capesolo().motivo == "tu copia es la 0.0.1"
        (carpeta / "version.txt").write_text(c["version"])
        assert actualiza.pendiente_capesolo() is None

    # 4. instalar_capesolo: Python y los VC++ en la carpeta, lo de PyPI en wheels\, cada uno con su huella; si una descarga o una firma falla, la copia vieja sigue
    pequeno = {"version": "9.9", "python": {"nombre": "python.exe", "url": "https://x/python.exe", "sha256": "a" * 64, "tamano": 3},
               "pypi": [{"nombre": "uno.whl", "url": "https://x/uno.whl", "sha256": "b" * 64, "tamano": 4}, {"nombre": "dos.zip", "url": "https://x/dos.zip", "sha256": "c" * 64, "tamano": 5}]}
    bajadas, firmas, avances = [], [], []

    def descargar(url, destino, esperado, huella=None, progreso=None, fallar=None):
        if fallar and fallar in url:
            raise OSError("la descarga no coincide con la huella publicada")
        bajadas.append((url, destino.relative_to(Path(temporal)).as_posix(), esperado, huella))
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_bytes(b"x")
        progreso(esperado or 99, esperado)

    p = actualiza.Pendiente("CAPEsolo", "no hay copia", 12, None, carpeta, "9.9", actualiza.instalar_capesolo)
    with mock.patch.object(actualiza, "CAPESOLO", pequeno), mock.patch.object(actualiza, "descargar", descargar), \
            mock.patch.object(actualiza, "comprobar_firma", lambda exe, firmante: firmas.append((exe.name, firmante))):
        actualiza.instalar_capesolo(p, lambda recibidos, total: avances.append((recibidos, total)))
    assert bajadas == [("https://x/python.exe", "capesolo.parte/python.exe", 3, "a" * 64), ("https://x/uno.whl", "capesolo.parte/wheels/uno.whl", 4, "b" * 64),
                       ("https://x/dos.zip", "capesolo.parte/wheels/dos.zip", 5, "c" * 64),
                       (actualiza.URL_VC["vc_redist.x86.exe"], "capesolo.parte/vc_redist.x86.exe", None, None),
                       (actualiza.URL_VC["vc_redist.x64.exe"], "capesolo.parte/vc_redist.x64.exe", None, None)]
    assert firmas == [("vc_redist.x86.exe", "Microsoft Corporation"), ("vc_redist.x64.exe", "Microsoft Corporation")]
    assert avances == [(3, 12), (7, 12), (12, 12), (12, 12), (12, 12)], "acumulado y sin pasar del total"
    assert sorted(x.relative_to(carpeta).as_posix() for x in carpeta.rglob("*") if x.is_file()) == \
        ["python.exe", "vc_redist.x64.exe", "vc_redist.x86.exe", "version.txt", "wheels/dos.zip", "wheels/uno.whl"]
    assert (carpeta / "version.txt").read_text() == "9.9" and not (Path(temporal) / "capesolo.parte").exists()

    def firma_mala(exe, firmante):
        raise OSError(f"{exe.name} no lleva una firma válida de {firmante}")

    for parche in (mock.patch.object(actualiza, "descargar", lambda *a, **k: descargar(*a, **k, fallar="dos.zip")),
                   mock.patch.object(actualiza, "comprobar_firma", firma_mala)):
        with mock.patch.object(actualiza, "CAPESOLO", pequeno), mock.patch.object(actualiza, "descargar", descargar), mock.patch.object(actualiza, "comprobar_firma", lambda e, f: None), parche:
            try:
                actualiza.instalar_capesolo(p._replace(version="10.0"))
                raise AssertionError("tenía que fallar")
            except OSError:
                pass
        assert (carpeta / "version.txt").read_text() == "9.9", "la copia que había sigue intacta"
        assert not (Path(temporal) / "capesolo.parte").exists(), "sin restos"

print("OK")
