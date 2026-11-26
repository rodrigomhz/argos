# Se lanza con: python tests/test_recomposicion.py (usa el python.exe base de Windows, que lleva firma incrustada; datos inofensivos
# generados aquí, todo en carpetas temporales; no usa la red ni las listas ni las reglas YARA de tu remany-datos; capa, Detect It Easy
# y EMBER2024 van falsos: el motor común las calcula siempre, tardan (capa, minutos por ejecutable) y la recomposición no decide con ellas)
import contextlib
import hashlib
import io
import json
import os
import random
import re
import struct
import sys
import subprocess
import tempfile
import zipfile
from pathlib import Path

import pefile
import pyzipper
from magika import Magika

from remany import __main__ as principal
from remany import analisis, ember, enlinea, estatico, herramientas, incrustados, listas, recomposicion
from remany.estatico import verificar_firma

listas.CARPETA = Path("carpeta-que-no-existe")  # sin listas: el test no depende de ellas
estatico.yara = lambda datos: []  # sin reglas: ninguna coincidencia, salvo donde el test lo pida
estatico.consentimiento_muestras = lambda: 2  # puerta abierta; con 1 se cierra
herramientas.capa = herramientas.die = lambda fichero: {"estado": "no disponible", "detalle": ""}
ember.puntuar = lambda datos: {"estado": "no disponible", "detalle": ""}
magika = Magika()
analisis.Magika = recomposicion.Magika = lambda: magika  # el motor crea un Magika por llamada y cargar el modelo cuesta unos segundos

# Lo que recibe el motor común en cada recomponer(), un componente cada vez y en orden (2026-11-24: antes, una sola pasada con todo en memoria): el nombre de lo que
# mide, si va sin red y la huella de lo medido
llamadas = []
informe_de_verdad = analisis.informe_de


def espiar(nombre, datos, sin_red=False, *args, **kwargs):
    informe = informe_de_verdad(nombre, datos, sin_red, *args, **kwargs)
    llamadas.append((informe["nombre"], sin_red, informe["identificacion"]["sha256"]))
    return informe


analisis.informe_de = espiar

base = Path(sys.base_prefix) / "python.exe"
assert base.is_file(), f"no encuentro el python base: {base}"
original = base.read_bytes()


def directorio_seguridad(datos):
    """(offset de la tabla de certificados, su tamaño, offset del campo del directorio en el fichero)"""
    pe = pefile.PE(data=datos, fast_load=True)
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    return d.VirtualAddress, d.Size, d.get_file_offset()


def caso_a():
    """+512 bytes DESPUÉS de la tabla de certificados: Windows ya no reconoce la firma"""
    return original + b"x" * 512


def caso_b():
    """+512 bytes de relleno DENTRO del certificado (dwLength y Size aumentados): la forma de CVE-2013-3900, Windows sigue dándola por válida"""
    offset, size, entrada = directorio_seguridad(original)
    datos = bytearray(original + b"x" * 512)
    struct.pack_into("<I", datos, offset, struct.unpack_from("<I", datos, offset)[0] + 512)
    struct.pack_into("<I", datos, entrada + 4, size + 512)
    return bytes(datos)


def caso_c():
    """+64 bytes de hueco: el directorio declara más tamaño que las entradas"""
    _, size, entrada = directorio_seguridad(original)
    datos = bytearray(original + b"\0" * 64)
    struct.pack_into("<I", datos, entrada + 4, size + 64)
    return bytes(datos)


# 1. El python.exe de verdad tiene la zona limpia: nada que recortar
recortado, motivo = recomposicion.recortar_firma(original)
assert recortado is None and "limpia" in motivo, motivo
# ...y lo que no es un PE firmado tampoco se toca
assert recomposicion.recortar_firma(b"esto no es un ejecutable")[0] is None
sin_firma = Path(sys.executable).with_name("remany.exe").read_bytes()  # el lanzador de remAny no lleva firma
assert recomposicion.recortar_firma(sin_firma) == (None, "sin firma incrustada")

# 2. Casos A, B y C: el recorte devuelve el original byte a byte y Windows da la firma por válida
with tempfile.TemporaryDirectory() as tmp:
    for nombre, caso in (("a", caso_a), ("b", caso_b), ("c", caso_c)):
        sucio = caso()
        assert sucio != original
        recortado, motivo = recomposicion.recortar_firma(sucio)
        assert recortado == original, f"caso {nombre}: {motivo}"
        copia = Path(tmp) / f"{nombre}.exe"
        copia.write_bytes(recortado)
        assert verificar_firma(copia)["estado"] == "válida", nombre

# 3. Una tabla que se sale del fichero (fichero truncado) no se puede recuperar
recortado, motivo = recomposicion.recortar_firma(original[:-100])
assert recortado is None and "no recuperable" in motivo, motivo


# --- De punta a punta: recomponer() ---
CLAVE = "clave-de-prueba"
sha256_original = hashlib.sha256(original).hexdigest()


def crear_zip(ruta, miembros):
    with pyzipper.AESZipFile(ruta, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(CLAVE.encode())
        for nombre, datos in miembros:
            z.writestr(nombre, datos)


def contenido(carpeta):
    return sorted(p.name for p in carpeta.iterdir())


def falla(funcion):
    """El mensaje del ErrorRecomposicion que lanza funcion(); falla el test si no lo lanza."""
    try:
        funcion()
    except recomposicion.ErrorRecomposicion as error:
        return str(error)
    raise AssertionError("tenía que lanzar ErrorRecomposicion")


# 4. Fichero suelto, caso B: queda VERIFICADO y sale en claro, idéntico al original, con su manifiesto
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    entrada = tmp / "programa.exe"
    entrada.write_bytes(caso_b())
    llamadas.clear()
    r = recomposicion.recomponer(entrada, None, [], True)
    assert r["estado"] == "VERIFICADO", r
    # Las evidencias salen del motor común, y sobre los bytes finales (los recortados), no sobre los de la entrada
    assert llamadas == [("programa.exe", True, sha256_original)], llamadas
    salida = tmp / "programa-recompuesto.exe"
    assert salida.read_bytes() == original
    assert verificar_firma(salida)["estado"] == "válida"
    manifiesto = json.loads((tmp / "programa-recompuesto.json").read_text(encoding="utf-8"))
    [c] = manifiesto["componentes"]
    assert c["decision"] == "recortado" and c["verificado"] and c["firma"]["estado"] == "válida" and not c["evidencias"]
    assert c["sha256_despues"] == sha256_original != c["sha256_antes"]
    assert c["bytes_antes"] == len(original) + 512 and c["bytes_despues"] == len(original)
    assert "consultas por huella (--sin-red)" in c["sin_comprobar"]  # sin red no se comprueba: el manifiesto lo dice
    assert manifiesto["estado"] == "VERIFICADO" and "no cambia el veredicto" in manifiesto["nota"]
    assert manifiesto["entrada"] == {"nombre": "programa.exe", "sha256": hashlib.sha256(caso_b()).hexdigest()}
    assert contenido(tmp) == ["programa-recompuesto.exe", "programa-recompuesto.json", "programa.exe"]

# 4b. propuesta(): mide y propone sin escribir nada; no salen ni la salida ni el manifiesto
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    entrada = tmp / "programa.exe"
    entrada.write_bytes(caso_b())
    r = recomposicion.propuesta(entrada, None, True)
    assert r["estado"] == "VERIFICADO" and r["salidas"] == [] and r["propuesta"] == [], r
    assert contenido(tmp) == ["programa.exe"] and "_finales" not in r
# ...y recomponer() avisa de sus fases, también antes de escribir
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    entrada = tmp / "programa.exe"
    entrada.write_bytes(caso_b())
    fases = []
    r = recomposicion.recomponer(entrada, None, [], True, avisar=fases.append)
    assert [f["fase"] for f in fases] == ["midiendo", "medido", "escribiendo", "fin"], fases
    assert r["estado"] == "VERIFICADO" and (tmp / "programa-recompuesto.exe").is_file()

# 5. Zip AES con un ejecutable con bytes tras la firma (caso A), un texto y un nombre que se sale de la carpeta
miembros = [("programa.exe", caso_a()), ("leeme.txt", b"texto inofensivo"), ("../escape.bat", b"@echo inofensivo\r\n")]
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "paquete.zip", miembros)
    llamadas.clear()
    r = recomposicion.recomponer(tmp / "paquete.zip", CLAVE, [], True)
    assert [(nombre, sin_red) for nombre, sin_red, _ in llamadas] == [("programa.exe", True), ("leeme.txt", True), ("../escape.bat", True)], llamadas  # uno a uno
    assert llamadas[0][2] == sha256_original  # el ejecutable se midió ya recortado
    por_nombre = {c["nombre"]: c for c in r["componentes"]}
    assert por_nombre["programa.exe"]["decision"] == "recortado" and por_nombre["programa.exe"]["verificado"]
    assert por_nombre["leeme.txt"]["decision"] == "conservado" and not por_nombre["leeme.txt"]["evidencias"]
    assert por_nombre["../escape.bat"]["decision"] == "conservado"
    assert any("nombre peligroso" in e for e in por_nombre["../escape.bat"]["evidencias"])
    assert r["propuesta"] == ["../escape.bat"]  # remAny propone; no quita nada por su cuenta
    assert r["estado"] == "SIN VERIFICAR"  # leeme.txt y el .bat no se pueden verificar: nunca «limpio»
    with pyzipper.AESZipFile(tmp / "paquete-recompuesto.zip") as z:
        try:
            z.read("leeme.txt")
            raise AssertionError("el zip de salida tiene que estar cifrado")
        except RuntimeError:
            pass
        z.setpassword(CLAVE.encode())
        assert z.namelist() == ["programa.exe", "leeme.txt", "../escape.bat"]
        assert z.read("programa.exe") == original  # recortado

# 5b. Con --quitar ../escape.bat: fuera del zip de salida, que sigue cifrado
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "paquete.zip", miembros)
    r = recomposicion.recomponer(tmp / "paquete.zip", CLAVE, ["../escape.bat"], True)
    por_nombre = {c["nombre"]: c for c in r["componentes"]}
    assert por_nombre["../escape.bat"]["decision"] == "quitado" and por_nombre["../escape.bat"]["sha256_despues"] is None
    assert "sin evidencias" not in por_nombre["../escape.bat"]["motivo"]  # tenía una: el nombre
    assert r["propuesta"] == [] and r["estado"] == "SIN VERIFICAR"
    with pyzipper.AESZipFile(tmp / "paquete-recompuesto.zip") as z:
        z.setpassword(CLAVE.encode())
        assert z.namelist() == ["programa.exe", "leeme.txt"]
        assert z.read("leeme.txt") == b"texto inofensivo"
    with pyzipper.AESZipFile(tmp / "paquete-recompuesto.zip") as z:
        try:
            z.read("leeme.txt")
            raise AssertionError("el zip de salida tiene que estar cifrado")
        except RuntimeError:
            pass
    # Lo quitado no se escribe en ningún sitio: solo sus datos en el manifiesto
    assert contenido(tmp) == ["paquete-recompuesto.json", "paquete-recompuesto.zip", "paquete.zip"]

# 5c. Quitando también el texto, solo queda el ejecutable firmado: VERIFICADO, y el zip sale sin cifrar
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "paquete.zip", miembros)
    r = recomposicion.recomponer(tmp / "paquete.zip", CLAVE, ["../escape.bat", "leeme.txt"], True)
    assert r["estado"] == "VERIFICADO", r
    por_nombre = {c["nombre"]: c for c in r["componentes"]}
    assert "sin evidencias" in por_nombre["leeme.txt"]["motivo"]  # «lo quitaste tú sin evidencias»
    with zipfile.ZipFile(tmp / "paquete-recompuesto.zip") as z:  # sin contraseña
        assert z.namelist() == ["programa.exe"] and z.read("programa.exe") == original

# 6. --quitar con un nombre que no existe: error que lista los válidos, y no se escribe nada
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "paquete.zip", miembros)
    mensaje = falla(lambda: recomposicion.recomponer(tmp / "paquete.zip", CLAVE, ["no-existe.txt"], True))
    assert "no-existe.txt" in mensaje and all(nombre in mensaje for nombre, _ in miembros), mensaje
    assert contenido(tmp) == ["paquete.zip"]
    # La contraseña mala también es un error de uso, no una traza
    assert "contraseña" in falla(lambda: recomposicion.recomponer(tmp / "paquete.zip", "mala", [], True))

# 7. Puerta cerrada (envío automático de muestras activado): se calcula todo, pero no se escribe nada
estatico.consentimiento_muestras = lambda: 1
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    entrada = tmp / "programa.exe"
    entrada.write_bytes(caso_a())
    r = recomposicion.recomponer(entrada, None, [], True)
    assert r["estado"] == "SIN VERIFICAR" and r["salidas"] == []  # sin poder leer la firma no hay verificación
    assert r["no_escrito"] == estatico.motivo_puerta({"estado": "omitido"}) and "envío automático" in r["no_escrito"]
    assert contenido(tmp) == ["programa.exe"]
estatico.consentimiento_muestras = lambda: 2

# 8. Una salida que ya existe no se toca: la copia nueva lleva un número (antes, recomponer dos veces el mismo fichero daba error)
for existente in ("programa-recompuesto.json", "programa-recompuesto.exe"):
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        entrada = tmp / "programa.exe"
        entrada.write_bytes(caso_b())
        (tmp / existente).write_bytes(b"lo mio, no lo toques")
        hecho = recomposicion.recomponer(entrada, None, [], True)
        assert [Path(s).name for s in hecho["salidas"]] == ["programa-recompuesto-2.exe", "programa-recompuesto-2.json"], hecho["salidas"]
        assert (tmp / existente).read_bytes() == b"lo mio, no lo toques"
        assert contenido(tmp) == sorted(["programa.exe", existente, "programa-recompuesto-2.exe", "programa-recompuesto-2.json"])

# 9. Una evidencia de malware simulada (YARA) en un miembro: el paquete lleva malware y lo que tiene evidencias se va solo, sin que haga falta nombrarlo (2026-11-26,
# CON_MALWARE_FUERA; antes solo se proponía y, sin cambios, no se escribía nada); un texto, que no se ejecuta, se queda
estatico.yara = lambda datos: [("regla_falsa", "regla de prueba")] if datos == b"marca" else []
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "paquete.zip", [("bueno.txt", b"texto inofensivo"), ("malo.bin", b"marca")])
    r = recomposicion.recomponer(tmp / "paquete.zip", CLAVE, [], True)
    malo = next(c for c in r["componentes"] if c["nombre"] == "malo.bin")
    assert malo["evidencias"] == ["YARA: regla_falsa (regla de prueba)"] and malo["decision"] == "quitado" and malo["motivo"] == recomposicion.CON_MALWARE_FUERA, malo
    assert r["propuesta"] == [] and r["estado"] == "SIN VERIFICAR" and "malo.bin: YARA" in r["con_malware"], r
    with pyzipper.AESZipFile(r["salidas"][0]) as z:
        assert z.namelist() == ["bueno.txt"], z.namelist()
    # La propuesta dice lo mismo, sin escribir
    p = recomposicion.propuesta(tmp / "paquete.zip", CLAVE, True)
    assert p["estado"] == "SIN VERIFICAR" and p["propuesta"] == [] and p["salidas"] == [] and p["con_malware"] == r["con_malware"], p
    assert next(c for c in p["componentes"] if c["nombre"] == "malo.bin")["decision"] == "quitado"

# 9b. Un juego falso (2026-11-26, el banco de juegos): con malware en el paquete, lo que no está verificado y se ejecuta (un .exe sin firma, sin evidencias propias) o
# lleva código (un .class) también se va, aunque esté antes que lo que lo delata y ya estuviera en el zip de espera; los datos (una textura, un texto) y lo verificado
# por su firma (el python.exe base de Windows) se quedan. Sin el malware, el mismo paquete lo conserva todo
CLASE = bytes.fromhex("cafebabe00000034") + b"\x00\x10" + b"\x07\x00\x02\x01\x00\x04Main" * 40
PNG = bytes.fromhex("89504e470d0a1a0a") + b"\x00" * 200
# Y lo que no es de ningún formato conocido, como la carga cifrada de un mod de SilentNet (assets/wsoezfax.tmp): aquí, bytes al azar, que Magika no sabe qué son
CIFRADO = random.Random(1).randbytes(5000)
JUEGO = [("juego.exe", b"MZ" + b"\x00" * 300), ("mods/Main.class", CLASE), ("datos/textura.png", PNG), ("datos/leeme.txt", b"texto del juego"),
         ("bin/python.exe", original), ("assets/wsoezfax.tmp", CIFRADO)]
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "juego.zip", JUEGO + [("zz/malo.dll", b"marca")])
    r = recomposicion.recomponer(tmp / "juego.zip", CLAVE, [], True)
    decisiones = {c["nombre"]: (c["decision"], c["codigo"], c["desconocido"]) for c in r["componentes"]}
    assert decisiones == {"juego.exe": ("quitado", True, False), "mods/Main.class": ("quitado", True, False), "datos/textura.png": ("conservado", False, False),
                          "datos/leeme.txt": ("conservado", False, False), "bin/python.exe": ("conservado", True, False),
                          "assets/wsoezfax.tmp": ("quitado", False, True), "zz/malo.dll": ("quitado", True, False)}, decisiones
    assert next(c for c in r["componentes"] if c["nombre"] == "assets/wsoezfax.tmp")["motivo"] == recomposicion.CON_MALWARE_DESCONOCIDO
    assert r["estado"] == "SIN VERIFICAR" and "(zz/malo.dll: YARA" in r["con_malware"] and "(como una carga cifrada): 4 ficheros." in r["con_malware"], r["con_malware"]
    assert "Se quedan 1 fichero verificado por la firma de su fabricante y 2 ficheros de datos" in r["con_malware"], r["con_malware"]
    with pyzipper.AESZipFile(r["salidas"][0]) as z:
        z.setpassword(CLAVE.encode())
        assert sorted(z.namelist()) == ["bin/python.exe", "datos/leeme.txt", "datos/textura.png"], z.namelist()
        assert z.read("bin/python.exe") == original
    crear_zip(tmp / "limpio.zip", JUEGO)
    r = recomposicion.propuesta(tmp / "limpio.zip", CLAVE, True)
    assert r["con_malware"] is None and all(c["decision"] == "conservado" for c in r["componentes"]) and r["estado"] == "SIN CAMBIOS", r
# Qué cuenta como malware: no una suplantación, un nombre peligroso ni un crack (lo que Defender llama herramienta); sí Defender con un troyano, YARA o la lista
assert recomposicion._malware(["suplantación: dice ser de Microsoft y no lleva firma", "nombre peligroso dentro del zip (ruta absoluta, con unidad o con «..»)",
                               "Defender: HackTool:Win32/Keygen", "Defender: PUA:Win32/Presenoker"]) is None
assert recomposicion._malware(["Defender: HackTool:Win32/Keygen", "Defender: Trojan:Win32/Wacatac.B!ml"]) == "Defender: Trojan:Win32/Wacatac.B!ml"
assert recomposicion._malware(["MalwareBazaar (lista local del 2026-11-20): malware conocido"]).startswith("MalwareBazaar")

# 10. Un fichero suelto con evidencia y nada que recortar: NO RECUPERABLE, nada escrito
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    (tmp / "suelto.bin").write_bytes(b"marca")
    r = recomposicion.recomponer(tmp / "suelto.bin", None, [], True)
    assert r["estado"] == "NO RECUPERABLE" and r["salidas"] == [] and r["propuesta"] == [], r
    assert contenido(tmp) == ["suelto.bin"]
estatico.yara = lambda datos: []

# 10b. Documentos de Office: las macros se quitan solas (como el recorte: no se pierde nada del documento), el resultado es SIN VERIFICAR y sale en zip cifrado
R, M = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/", "http://schemas.microsoft.com/office/2006/relationships/"
XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


def documento(macros):
    """Un .docm (macros=True) o el mismo .docx sin ellas, con lo mínimo que lleva uno de Word."""
    partes = {
        "[Content_Types].xml": XML + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
        + ('<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>'
           '<Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>' if macros else
           '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>') + "</Types>",
        "_rels/.rels": XML + f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{R}officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": XML + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Factura</w:t></w:r></w:p></w:body></w:document>',
    }
    partes["word/_rels/document.xml.rels"] = (
        XML + f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{R}hyperlink" Target="https://example.com/" TargetMode="External"/>'
        + (f'<Relationship Id="rId2" Type="{M}vbaProject" Target="vbaProject.bin"/>' if macros else "") + "</Relationships>")
    if macros:
        partes["word/vbaProject.bin"] = "relleno que hace de proyecto VBA" * 40
    memoria = io.BytesIO()
    with zipfile.ZipFile(memoria, "w", zipfile.ZIP_DEFLATED) as z:
        for nombre, datos in partes.items():
            z.writestr(nombre, datos)
    return memoria.getvalue()


def partes_de(datos):
    with zipfile.ZipFile(io.BytesIO(datos)) as z:
        return {nombre: z.read(nombre) for nombre in z.namelist()}


docm, docx = documento(True), documento(False)
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    # a) Suelto: la propuesta ya lo dice y no escribe nada; recomponer escribe factura-recompuesto.zip (cifrado, con «infected») con factura.docx dentro
    (tmp / "factura.docm").write_bytes(docm)
    p = recomposicion.propuesta(tmp / "factura.docm", None, True)
    [c] = p["componentes"]
    assert p["estado"] == "SIN VERIFICAR" and c["decision"] == "desarmado" and c["nombre_despues"] == "factura.docx" and contenido(tmp) == ["factura.docm"], p
    llamadas.clear()
    r = recomposicion.recomponer(tmp / "factura.docm", None, [], True)
    [c] = r["componentes"]
    assert r["estado"] == "SIN VERIFICAR" and not c["verificado"] and c["nombre"] == "factura.docm" and c["nombre_despues"] == "factura.docx", r
    assert c["motivo"].startswith("macros VBA fuera (word/vbaProject.bin; 1280 bytes); ") and c["motivo"].endswith("; pasa a llamarse factura.docx"), c["motivo"]
    assert c["sha256_antes"] == hashlib.sha256(docm).hexdigest() and c["bytes_antes"] == len(docm) and c["sha256_despues"] != c["sha256_antes"]
    assert contenido(tmp) == ["factura-recompuesto.json", "factura-recompuesto.zip", "factura.docm"] and (tmp / "factura.docm").read_bytes() == docm  # la entrada no se toca
    with pyzipper.AESZipFile(tmp / "factura-recompuesto.zip") as z:
        z.setpassword(recomposicion.CLAVE_POR_DEFECTO.encode())
        assert z.namelist() == ["factura.docx"]
        sin_macros = z.read("factura.docx")
    assert hashlib.sha256(sin_macros).hexdigest() == c["sha256_despues"] and len(sin_macros) == c["bytes_despues"]
    # El motor mide lo que se queda (el .docx, con su nombre nuevo), no lo que entró
    assert llamadas == [("factura.docx", True, c["sha256_despues"])], llamadas
    # Lo que sale es el .docx de partida: las mismas partes con los mismos bytes, salvo el índice de tipos, que dice lo mismo
    assert sorted(partes_de(sin_macros)) == sorted(partes_de(docx))
    assert all(partes_de(sin_macros)[n] == d for n, d in partes_de(docx).items() if n not in ("[Content_Types].xml", "word/_rels/document.xml.rels"))
    assert b"example.com" in partes_de(sin_macros)["word/_rels/document.xml.rels"] and b"vbaProject" not in partes_de(sin_macros)["word/_rels/document.xml.rels"]
    assert b"vba" not in partes_de(sin_macros)["[Content_Types].xml"].lower() and b"macroEnabled" not in partes_de(sin_macros)["[Content_Types].xml"]
    assert json.loads((tmp / "factura-recompuesto.json").read_text(encoding="utf-8"))["componentes"][0]["nombre_despues"] == "factura.docx"

with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    # b) Dentro de un zip con contraseña, junto a otro fichero que ya se llama como se llamaría el desarmado: no lo tapa
    crear_zip(tmp / "paquete.zip", [("factura.docm", docm), ("factura.docx", docx), ("leeme.txt", b"texto")])
    r = recomposicion.recomponer(tmp / "paquete.zip", CLAVE, [], True)
    por_nombre = {c["nombre"]: c for c in r["componentes"]}
    assert r["estado"] == "SIN VERIFICAR" and r["propuesta"] == [], r
    assert por_nombre["factura.docm"]["decision"] == "desarmado" and por_nombre["factura.docm"]["nombre_despues"] == "factura-sin-macros.docx"
    assert por_nombre["factura.docx"]["decision"] == "conservado" and por_nombre["factura.docx"]["motivo"].startswith("documento de Office sin nada activo")
    with pyzipper.AESZipFile(tmp / "paquete-recompuesto.zip") as z:
        z.setpassword(CLAVE.encode())
        assert z.namelist() == ["factura-sin-macros.docx", "factura.docx", "leeme.txt"], z.namelist()
        assert z.read("factura.docx") == docx and b"vbaProject" not in b"".join(partes_de(z.read("factura-sin-macros.docx")).values())

with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    # c) Un documento sin macros: SIN CAMBIOS y nada escrito. Y si tras quitar las macros sigue habiendo una evidencia (aquí, YARA), NO RECUPERABLE
    (tmp / "carta.docx").write_bytes(docx)
    r = recomposicion.recomponer(tmp / "carta.docx", None, [], True)
    assert r["estado"] == "SIN CAMBIOS" and r["componentes"][0]["decision"] == "conservado" and contenido(tmp) == ["carta.docx"], r
    assert r["no_escrito"] == "no hay nada que quitar ni recortar", r["no_escrito"]  # un documento sí sabe mirarlo
    (tmp / "factura.docm").write_bytes(docm)
    estatico.yara = lambda datos: [("regla_falsa", "regla de prueba")] if b"PK" == datos[:2] else []
    r = recomposicion.recomponer(tmp / "factura.docm", None, [], True)
    estatico.yara = lambda datos: []
    assert r["estado"] == "NO RECUPERABLE" and "la recomposición no arregla" in r["no_escrito"] and contenido(tmp) == ["carta.docx", "factura.docm"], r

# 10c. Un ejecutable que lleva otros dentro a la vista (--abrir): se recompone como un paquete y el envoltorio nunca se conserva
solo_programa = sin_firma[:incrustados._fin(sin_firma, 0, len(sin_firma))]  # el lanzador sin lo que lleva pegado: así sale uno sin firma que no está en un recurso
envoltorio = sin_firma + original + sin_firma  # el lanzador (sin firma) con el python.exe firmado y otra copia del lanzador pegados detrás
nombre_firmado, nombre_otro = f"pegado-0x{len(sin_firma):08x}.exe", f"pegado-0x{len(sin_firma) + len(original):08x}.exe"
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    entrada = tmp / "instalador.exe"
    entrada.write_bytes(envoltorio)
    # a) Sin --abrir es un fichero suelto como siempre, pero el motivo avisa de lo que lleva
    r = recomposicion.recomponer(entrada, None, [], True)
    assert r["estado"] == "SIN CAMBIOS" and "lleva dentro 2 ejecutables a la vista" in r["componentes"][0]["motivo"] and contenido(tmp) == ["instalador.exe"], r
    # b) La propuesta con abrir: el envoltorio fuera, el firmado verificado y el otro no; nada escrito
    p = recomposicion.propuesta(entrada, None, True, abrir=True)
    assert [(c["nombre"], c["decision"], c["verificado"]) for c in p["componentes"]] == [
        ("instalador.exe", "quitado", False), (nombre_firmado, "conservado", True), (nombre_otro, "conservado", False)], p
    assert p["estado"] == "SIN VERIFICAR" and p["propuesta"] == [] and p["componentes"][0]["motivo"] == recomposicion.ENVOLTORIO + " sin evidencias"
    assert contenido(tmp) == ["instalador.exe"]
    # c) Recomponer con abrir: el motor mide cada uno (el envoltorio también) y sale un zip cifrado con los dos de dentro, porque uno queda sin verificar
    llamadas.clear()
    r = recomposicion.recomponer(entrada, None, [], True, abrir=True)
    assert r["estado"] == "SIN VERIFICAR" and contenido(tmp) == ["instalador-recompuesto.json", "instalador-recompuesto.zip", "instalador.exe"], r
    assert [nombre for nombre, _, _ in llamadas] == ["instalador.exe", nombre_firmado, nombre_otro], llamadas
    with pyzipper.AESZipFile(tmp / "instalador-recompuesto.zip") as z:
        z.setpassword(recomposicion.CLAVE_POR_DEFECTO.encode())
        assert z.namelist() == [nombre_firmado, nombre_otro] and z.read(nombre_firmado) == original and z.read(nombre_otro) == solo_programa
    assert entrada.read_bytes() == envoltorio  # la entrada no se toca

with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    entrada = tmp / "instalador.exe"
    entrada.write_bytes(envoltorio)
    # d) Con --solo-verificados: solo queda lo que firmó su fabricante, VERIFICADO y en un zip sin cifrar; sale idéntico y Windows da su firma por válida
    r = recomposicion.recomponer(entrada, None, [], True, abrir=True, solo_verificados=True)
    por_nombre = {c["nombre"]: c for c in r["componentes"]}
    assert r["estado"] == "VERIFICADO" and por_nombre[nombre_otro]["decision"] == "quitado" and "--solo-verificados" in por_nombre[nombre_otro]["motivo"], r
    assert por_nombre[nombre_otro]["sha256_despues"] is None and por_nombre[nombre_otro]["sha256_antes"] == hashlib.sha256(solo_programa).hexdigest()
    assert por_nombre[nombre_firmado]["sha256_despues"] == sha256_original and por_nombre["instalador.exe"]["sha256_antes"] == hashlib.sha256(envoltorio).hexdigest()
    with zipfile.ZipFile(tmp / "instalador-recompuesto.zip") as z:  # zipfile no sabe de contraseñas AES: si lo abre, no va cifrado
        assert z.namelist() == [nombre_firmado]
        z.extract(nombre_firmado, tmp)
    assert (tmp / nombre_firmado).read_bytes() == original and verificar_firma(tmp / nombre_firmado)["estado"] == "válida"

with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    entrada = tmp / "instalador.exe"
    entrada.write_bytes(envoltorio)
    # e) Lo mismo nombrando lo que sobra con --quitar; y los errores de uso
    r = recomposicion.recomponer(entrada, None, [nombre_otro], True, abrir=True)
    assert r["estado"] == "VERIFICADO" and {c["nombre"]: c["motivo"] for c in r["componentes"]}[nombre_otro].startswith("lo quitaste tú"), r
    (tmp / "nada.exe").write_bytes(original)
    assert "no se ve ningún ejecutable dentro" in falla(lambda: recomposicion.recomponer(tmp / "nada.exe", None, [], True, abrir=True))
    (tmp / "texto.txt").write_bytes(b"texto")
    assert "no se ve ningún ejecutable dentro" in falla(lambda: recomposicion.recomponer(tmp / "texto.txt", None, [], True, abrir=True))
    crear_zip(tmp / "paquete.zip", [("a.txt", b"a"), ("b.txt", b"b")])
    assert "necesita un zip con un solo fichero" in falla(lambda: recomposicion.recomponer(tmp / "paquete.zip", CLAVE, [], True, abrir=True))
    # e2) --abrir con --clave: el envoltorio es el único fichero de un zip cifrado (como llega una muestra) y se abre en memoria; mismo resultado que suelto
    crear_zip(tmp / "muestra.zip", [("instalador.exe", envoltorio)])
    r = recomposicion.recomponer(tmp / "muestra.zip", CLAVE, [], True, abrir=True, solo_verificados=True)
    assert r["estado"] == "VERIFICADO" and [(c["nombre"], c["decision"]) for c in r["componentes"]] == [
        ("instalador.exe", "quitado"), (nombre_firmado, "conservado"), (nombre_otro, "quitado")], r
    with zipfile.ZipFile(tmp / "muestra-recompuesto.zip") as z:
        assert z.namelist() == [nombre_firmado] and z.read(nombre_firmado) == original
    # f) Si nada de dentro está verificado, con --solo-verificados no queda nada: NO RECUPERABLE y nada escrito
    (tmp / "sin-firmas.exe").write_bytes(sin_firma + solo_programa)
    r = recomposicion.recomponer(tmp / "sin-firmas.exe", None, [], True, abrir=True, solo_verificados=True)
    assert r["estado"] == "NO RECUPERABLE" and r["salidas"] == [] and not (tmp / "sin-firmas-recompuesto.zip").exists(), r
    # g) --solo-verificados vale también para un zip: se va lo que no lleva una firma válida
    crear_zip(tmp / "mezcla.zip", [("programa.exe", original), ("leeme.txt", b"texto")])
    r = recomposicion.recomponer(tmp / "mezcla.zip", CLAVE, [], True, solo_verificados=True)
    assert r["estado"] == "VERIFICADO" and {c["nombre"]: c["decision"] for c in r["componentes"]} == {"programa.exe": "conservado", "leeme.txt": "quitado"}, r
    with zipfile.ZipFile(tmp / "mezcla-recompuesto.zip") as z:
        assert z.namelist() == ["programa.exe"] and z.read("programa.exe") == original

# Fuentes de evidencia: lista local, Defender y servicios por huella (simulados). Los servicios sin clave o caídos no son evidencia, pero se anotan
escanear, malwarebazaar, consultar = estatico._escanear, listas.en_malwarebazaar, enlinea.consultar
estatico._escanear = lambda ruta: {"estado": "DETECTADO", "detalle": "Virus:Test/Falso"}
listas.en_malwarebazaar = lambda sha256: (True, "2026-01-01")
enlinea.consultar = lambda sha256: {"Falso": {"estado": "malware", "detalle": "MALWARE CONOCIDO"}, "Otro": {"estado": "sin clave", "detalle": ""}}
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    (tmp / "texto.txt").write_bytes(b"texto inofensivo")
    r = recomposicion.recomponer(tmp / "texto.txt", None, [], False)
    [c] = r["componentes"]
    assert len(c["evidencias"]) == 3 and r["estado"] == "NO RECUPERABLE", c
    assert c["evidencias"][0].startswith("MalwareBazaar") and "Virus:Test/Falso" in c["evidencias"][1] and c["evidencias"][2].startswith("Falso:")
    assert c["sin_comprobar"] == ["Otro (sin clave)"]
estatico._escanear, listas.en_malwarebazaar, enlinea.consultar = escanear, malwarebazaar, consultar
principal.migrar_datos = lambda: None  # la migración de la carpeta de datos es otro asunto (test_migracion): este test no mueve la tuya

# La orden «remany recompone»: lo que imprime y cómo sale cuando hay un error de uso
def orden(*argumentos):
    """(salida impresa, mensaje de error o None) de ejecutar «remany recompone ...» con --sin-red"""
    sys.argv = ["remany", "recompone", *argumentos, "--sin-red"]
    salida = io.StringIO()
    try:
        with contextlib.redirect_stdout(salida):
            principal.main()
    except SystemExit as error:
        return salida.getvalue(), str(error)
    return salida.getvalue(), None


with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "paquete.zip", miembros)
    texto, error = orden(str(tmp / "paquete.zip"), "--clave", CLAVE, "--quitar", "../escape.bat")
    assert error is None
    assert "Recomposición de paquete.zip:" in texto and "  ../escape.bat: quitado (lo quitaste tú)" in texto, texto
    # tras el nombre, entre paréntesis, qué programa es (su bloque de versión: «Python 3.12.x», según el Python del equipo)
    assert re.search(r"  programa\.exe \(Python [\d.]+\): recortado \(512 bytes fuera de la zona de firma \(512 tras la tabla\)\); sin evidencias; verificado", texto), texto
    assert "Estado: SIN VERIFICAR" in texto and "paquete-recompuesto.zip" in texto and texto.endswith("La recomposición no cambia el veredicto del análisis.\n")
    # Repetirla no sobrescribe: la copia nueva lleva un número
    texto, error = orden(str(tmp / "paquete.zip"), "--clave", CLAVE)
    assert error is None and "paquete-recompuesto-2.zip" in texto, (texto, error)
    texto, error = orden(str(tmp / "paquete.zip"), "--clave", CLAVE, "--quitar", "no-existe")
    assert error.startswith("error: --quitar 'no-existe'") and "programa.exe" in error, error
    (tmp / "programa.exe").write_bytes(caso_b())
    texto, error = orden(str(tmp / "programa.exe"))
    assert "Estado: VERIFICADO (íntegro: idéntico a lo que firmó «Python Software Foundation»" in texto, texto
    assert "remAny propone" not in texto

# La orden con --abrir y --solo-verificados: del envoltorio sale solo el programa que firmó su fabricante
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    (tmp / "instalador.exe").write_bytes(envoltorio)
    texto, error = orden(str(tmp / "instalador.exe"), "--abrir", "--solo-verificados")
    # tras cada nombre puede ir, entre paréntesis, qué programa es (su bloque de versión)
    programa = r"(?: \([^)]*\))?"
    assert error is None and re.search(r"  instalador\.exe" + programa + r": quitado \(el envoltorio no se conserva: queda fuera sin evidencias\)", texto), texto
    assert re.search(r"  " + re.escape(nombre_firmado) + programa + r": conservado \(zona de firma limpia\); sin evidencias; verificado", texto), texto
    assert re.search(r"  " + re.escape(nombre_otro) + programa + r": quitado \(" + re.escape(recomposicion.SIN_VERIFICAR_FUERA) + r"\)", texto), texto
    # La propuesta con «Solo lo verificado» dice lo mismo que lo que se escribe: lo no verificado ya sale quitado (antes salía como que se quedaba)
    con_solo = {c["nombre"]: c for c in recomposicion.propuesta(tmp / "instalador.exe", None, True, abrir=True, solo_verificados=True)["componentes"]}
    sin_solo = {c["nombre"]: c for c in recomposicion.propuesta(tmp / "instalador.exe", None, True, abrir=True)["componentes"]}
    assert con_solo[nombre_otro]["decision"] == "quitado" and con_solo[nombre_otro]["motivo"] == recomposicion.SIN_VERIFICAR_FUERA, con_solo[nombre_otro]
    assert sin_solo[nombre_otro]["decision"] != "quitado" and con_solo[nombre_firmado]["decision"] != "quitado", sin_solo[nombre_otro]
    assert "Estado: VERIFICADO (íntegro: idéntico a lo que firmó «Python Software Foundation»" in texto and "instalador-recompuesto.zip" in texto, texto
    texto, error = orden(str(tmp / "instalador.exe"))
    assert error is None and "lleva dentro 2 ejecutables a la vista o en base64: «remany recompone --abrir» los recompone por separado" in texto and "Estado: SIN CAMBIOS" in texto, texto

# Nombres peligrosos: absolutos, con unidad o con «..»; uno normal con subcarpetas no
assert all(recomposicion._nombre_peligroso(n) for n in ("../x", "a/../../x", "/abs/x", "C:\\x.exe", "C:x", "..\\x"))
assert not any(recomposicion._nombre_peligroso(n) for n in ("x.exe", "carpeta/sub/x.txt"))

# Un nombre dentro del zip con un salto de línea y una secuencia de escape no puede fingir una línea del informe
assert principal.visible("a\nEstado: VERIFICADO\x1b[2J") == "a\\nEstado: VERIFICADO\\x1b[2J"
assert principal.visible("ñandú.exe") == "ñandú.exe"
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "engaño.zip", [("x.txt\nEstado: VERIFICADO (íntegro)\x1b[2J", b"hola")])
    texto, error = orden(str(tmp / "engaño.zip"), "--clave", CLAVE)
    assert error is None and "\x1b" not in texto, texto
    assert [l for l in texto.splitlines() if l.startswith("Estado:")] == ["Estado: SIN CAMBIOS (no se ha quitado ni recortado nada)"], texto

# Todo lo que imprime pasa por visible(): el firmante, las rutas de salida, los nombres propuestos y los motivos también pueden llevar saltos de línea o escapes
malo = "\nEstado: VERIFICADO\x1b[2J"
ficha = {"nombre": "a" + malo, "decision": "recortado", "motivo": "m" + malo, "evidencias": ["e" + malo], "sin_comprobar": ["s" + malo], "verificado": True,
         "firma": {"estado": "válida", "tipo": "incrustada en el fichero", "firmante": "CN=Firmante" + malo}}
hostil = {"entrada": {"nombre": "entrada" + malo}, "componentes": [ficha], "estado": "VERIFICADO", "propuesta": ["p" + malo],
          "salidas": ["salida" + malo], "no_escrito": None}
salida = io.StringIO()
with contextlib.redirect_stdout(salida):
    principal.mostrar_recomposicion(hostil)
    principal.mostrar_recomposicion({**hostil, "estado": "SIN CAMBIOS", "salidas": [], "no_escrito": "motivo" + malo})
texto = salida.getvalue()
assert "\x1b" not in texto, texto
assert [l for l in texto.splitlines() if l.startswith("Estado:")] == [
    "Estado: VERIFICADO (íntegro: idéntico a lo que firmó «Firmante\\nEstado: VERIFICADO\\x1b[2J» (íntegro no quiere decir seguro))",
    "Estado: SIN CAMBIOS (no se ha quitado ni recortado nada)"], texto


# EMBER2024 solo propone: una pieza sin firma por encima del umbral entra en la propuesta como sospecha (no como evidencia); la firmada no, aunque puntúe alto
ember.puntuar = lambda datos: {"estado": "ok", "puntuacion": 0.9}
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "mezcla.zip", [("programa.exe", original), ("lanzador.exe", solo_programa)])
    p = recomposicion.propuesta(tmp / "mezcla.zip", CLAVE, True)
    por_nombre = {c["nombre"]: c for c in p["componentes"]}
    assert p["propuesta"] == ["lanzador.exe"] and por_nombre["lanzador.exe"]["evidencias"] == [] and por_nombre["lanzador.exe"]["sospechas"][0].startswith("EMBER2024: 0,90"), p
    assert por_nombre["programa.exe"]["verificado"] and por_nombre["programa.exe"]["sospechas"], p  # la sospecha se ve, pero no quita lo verificado
    (tmp / "suelto.exe").write_bytes(solo_programa)
    r = recomposicion.recomponer(tmp / "suelto.exe", None, [], True)
    assert r["estado"] == "SIN CAMBIOS" and r["propuesta"] == [], r  # suelto: una sospecha no lo vuelve NO RECUPERABLE
    texto, error = orden(str(tmp / "mezcla.zip"), "--clave", CLAVE)
    assert error is None and "sospechas (proponen, no deciden): EMBER2024: 0,90" in texto and '--quitar "lanzador.exe"' in texto, texto
ember.puntuar = lambda datos: {"estado": "no disponible", "detalle": ""}

# Instaladores (--abrir con 7-Zip): un autoextraíble de 7-Zip con el programa firmado, otro sin firma y un texto. Solo si el equipo tiene 7-Zip
from remany import instaladores
if instaladores.siete():
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        (tmp / "carga").mkdir()
        (tmp / "carga" / "programa.exe").write_bytes(original)
        (tmp / "carga" / "lanzador.exe").write_bytes(solo_programa)
        (tmp / "carga" / "leeme.txt").write_bytes(b"texto")
        sfx = Path(instaladores.siete()).with_name("7z.sfx")
        subprocess.run([instaladores.siete(), "a", f"-sfx{sfx}", str(tmp / "setup.exe"), str(tmp / "carga" / "*")], check=True, capture_output=True)
        # a) Sin --abrir: un fichero suelto, como siempre
        r = recomposicion.recomponer(tmp / "setup.exe", None, [], True)
        assert r["estado"] == "SIN CAMBIOS" and contenido(tmp) == ["carga", "setup.exe"], r
        # b) Con --abrir: se abre como instalador 7z, se queda con todo lo que instala (desde el 2026-11-24 también el texto: de un juego, sus datos) y el
        # envoltorio fuera; con tan pocos ficheros, el texto también se mira a fondo (Defender lo escanea)
        p = recomposicion.propuesta(tmp / "setup.exe", None, True, abrir=True)
        assert [(c["nombre"], c["decision"], c["verificado"]) for c in p["componentes"]] == [
            ("setup.exe", "quitado", False), ("lanzador.exe", "conservado", False), ("leeme.txt", "conservado", False), ("programa.exe", "conservado", True)], p
        assert "instalador 7z abierto con 7-Zip: 2 ejecutables y 1 fichero más" in p["componentes"][0]["motivo"], p
        assert not any("Defender" in s for s in p["componentes"][2]["sin_comprobar"]), p["componentes"][2]
        # c) Con --solo-verificados sale solo el firmado, idéntico; y lo mismo dentro de un zip cifrado (--clave)
        r = recomposicion.recomponer(tmp / "setup.exe", None, [], True, abrir=True, solo_verificados=True)
        assert r["estado"] == "VERIFICADO", r
        with zipfile.ZipFile(tmp / "setup-recompuesto.zip") as z:
            assert z.namelist() == ["programa.exe"] and z.read("programa.exe") == original
        crear_zip(tmp / "muestra.zip", [("setup.exe", (tmp / "setup.exe").read_bytes())])
        r = recomposicion.recomponer(tmp / "muestra.zip", CLAVE, [], True, abrir=True, solo_verificados=True)
        assert r["estado"] == "VERIFICADO" and [c["nombre"] for c in r["componentes"] if c["decision"] != "quitado"] == ["programa.exe"], r
        # d) Un ejecutable que no es instalador sigue como antes (lo que lleva a la vista), y 7-Zip no se usa con lo que no es un PE
        assert instaladores.abrir(original, "python.exe") is None and instaladores.abrir(b"PK\x03\x04 no es un PE", "x.zip") is None
        # e) Un instalador con un programa pegado detrás (un autoextraíble de malware con el legítimo pegado): sale lo que instala Y lo pegado
        crear_zip(tmp / "pegado.zip", [("setup.exe", (tmp / "setup.exe").read_bytes() + original)])
        r = recomposicion.recomponer(tmp / "pegado.zip", CLAVE, [], True, abrir=True, solo_verificados=True)
        assert r["estado"] == "VERIFICADO", r
        conservados = [c for c in r["componentes"] if c["decision"] != "quitado"]
        # programa.exe (dentro del 7z) y el pegado son el mismo contenido: sale una sola vez
        assert [c["sha256_despues"] for c in conservados] == [sha256_original], conservados
else:
    print("aviso: sin 7-Zip en el equipo, no se prueban los instaladores")

from remany import herramientas

# Contenedores (ISO, IMG, 7z, RAR...: no son un ejecutable): con --abrir, 7-Zip saca todos sus ficheros y cada uno se recompone por separado. Un 7z con el
# programa firmado, otro sin firma, un documento con macros y un acceso directo: con --solo-verificados sale solo el firmado; sin ello, el documento sale desarmado
if instaladores.siete():
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        (tmp / "carga").mkdir()
        (tmp / "carga" / "programa.exe").write_bytes(original)
        (tmp / "carga" / "lanzador.exe").write_bytes(solo_programa)
        (tmp / "carga" / "factura.docm").write_bytes(documento(True))
        (tmp / "carga" / "abrir.lnk").write_bytes(b"L\0\0\0 un acceso directo de mentira")
        subprocess.run([instaladores.siete(), "a", str(tmp / "paquete.7z"), str(tmp / "carga" / "*")], check=True, capture_output=True)
        paquete = (tmp / "paquete.7z").read_bytes()
        tipo, ficheros, bloqueados = instaladores.abrir_contenedor(paquete, "paquete.7z")
        assert tipo == "7z" and sorted(n for n, _ in ficheros) == ["abrir.lnk", "factura.docm", "lanzador.exe", "programa.exe"] and bloqueados == [], (tipo, ficheros)
        assert instaladores.abrir_contenedor(original, "python.exe") is None and instaladores.abrir_contenedor(b"texto", "x.txt") is None
        crear_zip(tmp / "muestra.zip", [("paquete.7z", paquete)])
        r = recomposicion.recomponer(tmp / "muestra.zip", CLAVE, [], True, abrir=True, solo_verificados=True)
        assert r["estado"] == "VERIFICADO" and [c["sha256_despues"] for c in r["componentes"] if c["decision"] != "quitado"] == [sha256_original], r
        assert "contenedor 7z abierto con 7-Zip: 4 ficheros" in r["componentes"][0]["motivo"], r["componentes"][0]
        p = recomposicion.propuesta(tmp / "muestra.zip", CLAVE, True, abrir=True)
        doc = next(c for c in p["componentes"] if c["nombre"] == "factura.docm")
        assert doc["decision"] == "desarmado" and doc["nombre_despues"] == "factura.docx", doc
        # Un 7z cifrado con su propia contraseña (la que manda el atacante en el correo), con la cabecera cifrada o sin cifrar: sin ella se dice y no se abre
        # (ContenedorCifrado, para que la ventana la pida); con ella se abre (2026-11-24, con espacios y una eñe); con una mala, «no es esa»
        BUENA = "la del correo ñ"
        for nombre_7z, cabecera in (("cifrado.7z", "-mhe=on"), ("cifrado-lista.7z", "-mhe=off")):
            subprocess.run([instaladores.siete(), "a", f"-p{BUENA}", cabecera, str(tmp / nombre_7z), str(tmp / "carga" / "programa.exe")], check=True, capture_output=True)
            cifrado = (tmp / nombre_7z).read_bytes()
            for clave, dice in ((None, "va cifrado con su propia contraseña"), ("noesesa", "no es esa"), ("infected", "no es esa")):
                try:
                    instaladores.abrir_contenedor(cifrado, nombre_7z, clave)
                    raise AssertionError("tenía que decir que va cifrado")
                except instaladores.ContenedorCifrado as error:
                    assert dice in str(error), (nombre_7z, clave, error)
            tipo, ficheros, bloqueados = instaladores.abrir_contenedor(cifrado, nombre_7z, BUENA)
            assert tipo == "7z" and [(n, d) for n, d in ficheros] == [("programa.exe", original)] and bloqueados == [], (nombre_7z, tipo, ficheros)
        # Unas comillas, un carácter de control o una «\» al final no llegan a 7-Zip (la contraseña puede venir del texto de un correo, por el MCP)
        for mala in ('x" -oC:\\fuera "', "a\nb", "acaba\\", ""):
            try:
                instaladores.abrir_contenedor(cifrado, "cifrado-lista.7z", mala)
                raise AssertionError(f"tenía que rechazar {mala!r}")
            except instaladores.ContenedorCifrado:
                raise AssertionError(f"{mala!r} no es una contraseña mala: no se tenía que probar") from None
            except instaladores.ErrorInstalador as error:
                assert "no puede ir vacía" in str(error), (mala, error)
        # Por la recomposición, como llega una muestra (el 7z dentro del zip de siempre): sin la contraseña, ContenedorCifrado; con ella, VERIFICADO
        crear_zip(tmp / "con-clave.zip", [("cifrado.7z", (tmp / "cifrado.7z").read_bytes())])
        try:
            recomposicion.propuesta(tmp / "con-clave.zip", CLAVE, True, abrir=True, solo_verificados=True)
            raise AssertionError("tenía que pedir la contraseña del contenedor")
        except recomposicion.ContenedorCifrado as error:
            assert "va cifrado con su propia contraseña" in str(error), error
        p = recomposicion.propuesta(tmp / "con-clave.zip", CLAVE, True, abrir=True, solo_verificados=True, clave_contenedor=BUENA)
        assert p["estado"] == "VERIFICADO" and "contenedor 7z abierto con 7-Zip: 1 fichero" in p["componentes"][0]["motivo"], p
        r = recomposicion.recomponer(tmp / "con-clave.zip", CLAVE, [], True, abrir=True, solo_verificados=True, clave_contenedor=BUENA)
        assert r["estado"] == "VERIFICADO" and len(r["salidas"]) == 2, r
        assert BUENA not in Path(r["salidas"][1]).read_text(encoding="utf-8")  # la contraseña no va al manifiesto
    # Un MSI (un fichero compuesto de OLE, no un ejecutable): con un MSI pequeño de los que Windows guarda al instalar (aquí no se sabe escribir uno), 7-Zip saca
    # lo que instala, cabinet incluido, y el tipo dice MSI; un documento antiguo (otro fichero compuesto) no pasa por MSI
    pequenos = sorted((p for p in Path(os.environ.get("SystemRoot", r"C:\Windows"), "Installer").glob("*.msi") if p.stat().st_size < 30_000_000), key=lambda p: p.stat().st_size)
    con_ejecutables = next((m for p in pequenos if (m := instaladores.abrir(p.read_bytes(), "x.msi")) and m[1]), None)
    if con_ejecutables:
        assert con_ejecutables[0] == "MSI" and all(instaladores._es_pe(d) for _, d in con_ejecutables[1]), con_ejecutables[0]
    else:
        print("aviso: no hay en este equipo un MSI pequeño con ejecutables: no se prueba el MSI")
    assert instaladores.abrir(bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 600, "x.doc") is None
else:
    print("aviso: sin 7-Zip en el equipo, no se prueban los contenedores")


# Inno Setup (lo abre innoextract, de mentira aquí): se reconoce por su marca, y si saca algo y falla en un fichero vale lo sacado y el tipo lo dice
def innoextract_de_mentira(ruta, destino, codigo=2):
    destino.mkdir(exist_ok=True)  # desde el 2026-11-24 la carpeta ya existe (instaladores._carpeta_temporal), como para innoextract de verdad
    (destino / "app").mkdir()
    (destino / "app" / "programa.exe").write_bytes(original)
    (destino / "app" / "leeme.txt").write_bytes(b"texto")
    return codigo, "", "Done with 1 error."


ruta_de_verdad, innoextract_de_verdad, innounp_de_verdad = herramientas.ruta, instaladores._innoextract, instaladores._innounp
herramientas.ruta = lambda herramienta: "innoextract.exe" if herramienta == "innoextract" else ruta_de_verdad(herramienta)
instaladores._innoextract = innoextract_de_mentira
try:
    inno = original + b"Inno Setup Setup Data (5.5.0)"
    assert instaladores.abrir(inno, "setup.exe") == ("Inno Setup 5.5.0 (a medias: Done with 1 error.)", [("app/programa.exe", original)], ["app/leeme.txt"])
    instaladores._innoextract = lambda ruta, destino: (3, "", "not a supported Inno Setup installer")  # no sacó nada: error, con lo que dijo
    try:
        instaladores.abrir(inno, "setup.exe")
        raise AssertionError("tenía que fallar")
    except instaladores.ErrorInstalador as error:
        assert "(Inno Setup 5.5.0): código 3: not a supported Inno Setup installer" in str(error), error
    herramientas.ruta = lambda herramienta: None if herramienta == "innoextract" else ruta_de_verdad(herramienta)  # sin innoextract: como antes, a 7-Zip
    assert instaladores.abrir(inno, "setup.exe") is None
    # 2026-11-23: del 6.1 en adelante, innounp si está (innoextract 1.9 no los sabe); sin él, innoextract; y los anteriores, siempre innoextract
    usada = []
    instaladores._innounp = lambda ruta, destino: (usada.append("innounp"), innoextract_de_mentira(ruta, destino, 0))[1]
    instaladores._innoextract = lambda ruta, destino: (usada.append("innoextract"), innoextract_de_mentira(ruta, destino, 0))[1]
    herramientas.ruta = lambda herramienta: f"{herramienta}.exe" if herramienta in ("innoextract", "innounp") else ruta_de_verdad(herramienta)
    nuevo = original + b"Inno Setup Setup Data (6.7.0)"
    assert instaladores.abrir(nuevo, "setup.exe") == ("Inno Setup 6.7.0", [("app/programa.exe", original)], ["app/leeme.txt"])
    instaladores.abrir(inno, "setup.exe")
    herramientas.ruta = lambda herramienta: "innoextract.exe" if herramienta == "innoextract" else None if herramienta == "innounp" else ruta_de_verdad(herramienta)
    instaladores.abrir(nuevo, "setup.exe")
    assert usada == ["innounp", "innoextract", "innoextract"], usada
    assert [instaladores.inno_con(v) for v in ("6.0.5", "6.1.0", "7.1.1")] == ["innoextract"] * 3, "sin innounp, siempre innoextract (el motivo lo nombra)"
    herramientas.ruta = lambda herramienta: f"{herramienta}.exe" if herramienta in ("innoextract", "innounp") else ruta_de_verdad(herramienta)
    assert [instaladores.inno_con(v) for v in ("5.5.0", "6.0.5", "6.1.0", "6.7.0", "7.1.1")] == ["innoextract"] * 2 + ["innounp"] * 3
finally:
    herramientas.ruta, instaladores._innoextract, instaladores._innounp = ruta_de_verdad, innoextract_de_verdad, innounp_de_verdad

# innounp no consta que limpie las rutas con «..» (innoextract sí): primero lista y, si una se saldría de la carpeta, no saca nada
lanzar_de_verdad, ordenes = herramientas._lanzar, []
for mala in (r"{app}\..\..\Windows\malo.exe", r"C:\Windows\malo.exe", r"\malo.exe"):
    ordenes.clear()
    herramientas._lanzar = lambda orden, espera, env=None: (ordenes.append(orden[1]), (0, f"   12345  2026-11-23 10:00     {{app}}\\bueno.exe\n       9  2026-11-23 10:00     {mala}\n", ""))[1]
    try:
        instaladores._innounp(Path("setup.exe"), Path("dentro"))
        raise AssertionError("tenía que fallar")
    except instaladores.ErrorInstalador as error:
        assert "se saldría de su carpeta" in str(error) and ordenes == ["-v"], (error, ordenes)
herramientas._lanzar = lambda orden, espera, env=None: (ordenes.append(orden[1]), (0, "   12345  2026-11-23 10:00     {app}\\bueno..exe\n", ""))[1]
ordenes.clear()
assert instaladores._innounp(Path("setup.exe"), Path("dentro"))[0] == 0 and ordenes == ["-v", "-x"], ordenes  # «bueno..exe» no es «..»: se saca
# 2026-11-23: un «..» en una línea con otro formato (que no se lee como fichero) también para; y un listado del que no se entiende nada, igual
for salida, motivo in (("   12345  2026-11-23 10:00     {app}\\bueno.exe\n  ?? 10  {app}\\..\\..\\malo.exe\n", "se saldría de su carpeta"),
                       ("Inno Setup archive: setup.exe\nformato nuevo que no se entiende\n", "no se entiende el listado")):
    herramientas._lanzar = lambda orden, espera, env=None, salida=salida: (ordenes.append(orden[1]), (0, salida, ""))[1]
    ordenes.clear()
    try:
        instaladores._innounp(Path("setup.exe"), Path("dentro"))
        raise AssertionError("tenía que fallar")
    except instaladores.ErrorInstalador as error:
        assert motivo in str(error) and ordenes == ["-v"], (error, ordenes)
herramientas._lanzar = lanzar_de_verdad

# Cargas en base64 (los «binders» .NET guardan así lo que sueltan): como texto y como cadena UTF-16, con un ejecutable sin firma detrás
import base64
from remany import incrustados
texto64 = base64.b64encode(original)
assert [d for _, d in incrustados.codificados(b"xx" + texto64 + b"yy")] == [original]
assert [d for _, d in incrustados.codificados(b"\0" + texto64.decode().encode("utf-16-le") + b"\0")] == [original]
assert incrustados.codificados(base64.b64encode(b"MZ no es un PE" * 40)) == []
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "binder.zip", [("binder.exe", solo_programa + b"\0" * 16 + texto64.decode().encode("utf-16-le"))])
    r = recomposicion.recomponer(tmp / "binder.zip", CLAVE, [], True, abrir=True, solo_verificados=True)
    assert r["estado"] == "VERIFICADO" and [c["nombre"].startswith("base64-") for c in r["componentes"] if c["decision"] != "quitado"] == [True], r
    with zipfile.ZipFile(tmp / "binder-recompuesto.zip") as z:
        assert [z.read(n) for n in z.namelist()] == [original]

# Suplantación con firma VÁLIDA: no es evidencia (filiales, compras, empaquetadores), va a sospechas y no quita lo verificado
suplantacion_real = estatico.suplantacion
estatico.suplantacion = lambda pe, firma: ["dice ser «Otra Empresa» (x.exe) y firma «Python Software Foundation»"]
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "filial.zip", [("programa.exe", original), ("lanzador.exe", solo_programa)])
    p = recomposicion.propuesta(tmp / "filial.zip", CLAVE, True)
    por_nombre = {c["nombre"]: c for c in p["componentes"]}
    assert por_nombre["programa.exe"]["verificado"] and por_nombre["programa.exe"]["evidencias"] == [], p
    assert por_nombre["programa.exe"]["sospechas"][0].startswith("suplantación (con firma válida): "), p
    assert "programa.exe" not in p["propuesta"], p  # verificado: la sospecha no lo propone
    assert por_nombre["lanzador.exe"]["evidencias"][0].startswith("suplantación: "), p  # sin firma sí es evidencia
estatico.suplantacion = suplantacion_real

# Sin red, un VERIFICADO lleva el aviso de que lo verificado no se contrastó por su huella (malware firmado con un certificado válido); con red, no
for sin_red in (True, False):
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        crear_zip(tmp / "mezcla.zip", [("programa.exe", original), ("leeme.txt", b"texto")])
        consultar_real = enlinea.consultar
        enlinea.consultar = lambda sha256: {"MalwareBazaar": {"estado": "no figura", "detalle": "no figura"}}
        try:
            r = recomposicion.recomponer(tmp / "mezcla.zip", CLAVE, [], sin_red, solo_verificados=True)
        finally:
            enlinea.consultar = consultar_real
        assert r["estado"] == "VERIFICADO" and r["aviso"] == (recomposicion.AVISO_SIN_RED if sin_red else None), r
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    crear_zip(tmp / "mezcla.zip", [("programa.exe", original), ("leeme.txt", b"texto")])
    texto, error = orden(str(tmp / "mezcla.zip"), "--clave", CLAVE, "--solo-verificados")
    assert error is None and f"Aviso: {recomposicion.AVISO_SIN_RED}" in texto, texto

# CSCB: si el certificado que firma está en la lista de MalwareBazaar de certificados que firman malware, la firma válida no verifica nada (evidencia),
# y en el análisis salta la regla CERTIFICADO-MALWARE. Lista sintética con el certificado del python.exe de prueba
from remany import veredicto
firma_python = verificar_firma(base)
carpeta_antes = listas.CARPETA
with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    listas.CARPETA = tmp / "listas"
    listas.CARPETA.mkdir()
    assert listas.en_cscb(firma_python["serie"], firma_python["emisor"]) is None  # sin la lista
    emisor_cn = firma_python["emisor"].split(",")[0].removeprefix("CN=")
    (listas.CARPETA / listas.CSCB).write_text(json.dumps({"fecha": "2026-11-17", "certificados": [
        {"serial_number": "0" + firma_python["serie"].lower(), "issuer_cn": emisor_cn, "cscb_listed": True, "cscb_reason": "Prueba"}]}), encoding="utf-8")
    assert listas.en_cscb(firma_python["serie"], firma_python["emisor"]) == ("Prueba", "2026-11-17")
    assert listas.en_cscb(firma_python["serie"], "CN=Otro emisor") == (None, "2026-11-17")  # la serie solo vale con su emisor
    crear_zip(tmp / "firmado.zip", [("programa.exe", original)])
    p = recomposicion.propuesta(tmp / "firmado.zip", CLAVE, True)
    c = p["componentes"][0]
    assert not c["verificado"] and c["evidencias"][0].startswith("certificado de firma en la lista de MalwareBazaar") and c["decision"] == "quitado", p
    assert p["estado"] == "NO RECUPERABLE" and p["con_malware"].endswith("No se queda nada."), p["con_malware"]  # con malware en el paquete se va solo (2026-11-26)
    prueba = veredicto._certificado_malware({"estatico": {"firma": firma_python}}, None, {})
    assert prueba and "Prueba" in prueba and firma_python["serie"] in prueba, prueba
    assert veredicto._certificado_malware({"estatico": {"firma": {**firma_python, "serie": "1234"}}}, None, {}) is None
listas.CARPETA = carpeta_antes

# Rama B, recomponer ejecutando. a) El invitado (invitado/analiza.py) guarda en soltados.zip, cifrado, los ejecutables que aparecieron desde que arrancó la
# muestra: ni los de antes, ni lo que no es un ejecutable, ni la muestra misma, ni lo de las carpetas excluidas, y el mismo contenido una sola vez
import os
import shutil
import time
from remany import dinamico, vm
from remany.invitado import analiza

with tempfile.TemporaryDirectory() as t:
    tmp = Path(t)
    raiz, excluida, resultados = tmp / "perfil", tmp / "perfil" / "remany", tmp / "resultados"
    for carpeta in (raiz / "Temp" / "instalador", excluida, resultados):
        carpeta.mkdir(parents=True)
    (raiz / "viejo.exe").write_bytes(original)
    inicio = time.time() + 1
    time.sleep(1.5)  # lo de antes de `inicio` no cuenta
    (raiz / "Temp" / "instalador" / "programa.exe").write_bytes(original)
    (raiz / "Temp" / "copia.exe").write_bytes(original)  # el mismo contenido: una vez
    (raiz / "Temp" / "lanzador.exe").write_bytes(solo_programa)
    (raiz / "Temp" / "muestra.exe").write_bytes(b"MZ la muestra misma")
    (raiz / "Temp" / "notas.txt").write_bytes(b"no es un ejecutable")
    (excluida / "herramienta.exe").write_bytes(solo_programa + b"x")
    # Una copia de un fichero de Windows (System32) que la muestra deja junto a sí: firmada por Microsoft, pero no es ningún programa recuperado
    (tmp / "windows" / "System32").mkdir(parents=True)
    (tmp / "windows" / "System32" / "dnsapi.dll").write_bytes(solo_programa + b"de Windows")
    (raiz / "Temp" / "dnsapi.dll").write_bytes(solo_programa + b"de Windows")
    # Un componente de Windows firmado por catálogo (no está en el System32 «de mentira» de esta prueba): el invitado lo guarda, y el anfitrión lo quita
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "where.exe", raiz / "Temp" / "where.exe")
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "ncrypt.dll", raiz / "Temp" / "ncrypt.dll")  # «Microsoft Windows»: incrustada o por catálogo, según la compilación
    propia = hashlib.sha256(b"MZ la muestra misma").hexdigest()
    assert analiza.recoger_soltados(inicio, [excluida], {propia}, resultados, raices=[raiz], sistema=tmp / "windows") == 4
    assert not (resultados / "soltados.zip.tmp").exists()
    with pyzipper.AESZipFile(resultados / "soltados.zip") as z:
        z.setpassword(analiza.CLAVE_SOLTADOS)
        guardados = {n.rsplit("/", 1)[-1]: z.read(n) for n in z.namelist()}
        assert all(i.flag_bits & 1 for i in z.infolist())  # cifrado
    assert len(guardados) == 4 and original in guardados.values() and solo_programa in guardados.values() and "where.exe" in guardados and set(guardados) & {"programa.exe", "copia.exe"} and "lanzador.exe" in guardados, guardados

    # b) El anfitrión: con ejecutar, lo soltado (aquí, un dinamico.analizar de mentira que deja ese zip) se mide como una pieza más y se verifica por su firma
    ejecuciones = []

    def analizar_de_mentira(fichero, clave, tiempo=None, aviso=None, recoger=False, argumentos=()):
        ejecuciones.append((Path(fichero).name, clave, recoger))
        carpeta = tmp / f"dinamico-{len(ejecuciones)}"
        carpeta.mkdir()
        shutil.copyfile(resultados / "soltados.zip", carpeta / "soltados.zip")
        return {"resultados": carpeta, "estado": "ok", "motivo": "", "maquina": "sandbox"}

    dinamico_de_verdad = dinamico.analizar
    dinamico.analizar = analizar_de_mentira
    try:
        crear_zip(tmp / "dropper.zip", [("dropper.exe", solo_programa + b"carga cifrada que la rama A no ve")])
        (tmp / "salida").mkdir()
        r = recomposicion.recomponer(tmp / "dropper.zip", CLAVE, [], True, solo_verificados=True, ejecutar="sandbox", carpeta=tmp / "salida")
        assert ejecuciones == [("dropper.zip", CLAVE, True)], ejecuciones
        assert r["estado"] == "VERIFICADO", r
        conservados = [c for c in r["componentes"] if c["decision"] != "quitado"]
        assert [c["sha256_despues"] for c in conservados] == [sha256_original] and conservados[0]["nombre"].startswith("soltado-"), conservados
        assert "ejecutado en el Espacio aislado: 4 ejecutables soltados" in r["componentes"][0]["motivo"], r["componentes"][0]
        assert "; soltado en C:\\" in conservados[0]["motivo"] and conservados[0]["motivo"].endswith(("programa.exe", "copia.exe")), conservados[0]["motivo"]
        where = next(c for c in r["componentes"] if c["nombre"].endswith("where.exe"))
        assert where["decision"] == "quitado" and not where["verificado"] and where["motivo"].startswith("componente de Windows (verificado solo por un catálogo"), where
        ncrypt = next(c for c in r["componentes"] if c["nombre"].endswith("ncrypt.dll"))
        assert ncrypt["decision"] == "quitado" and ncrypt["motivo"].startswith(("componente de Windows (firmado como «Microsoft Windows»)", "componente de Windows (verificado solo por un catálogo")) and "; soltado en C:" in ncrypt["motivo"], ncrypt
        assert not (tmp / "dinamico-1" / "soltados.zip").exists()  # leído en memoria y borrado
        with zipfile.ZipFile(tmp / "salida" / "dropper-recompuesto.zip") as z:
            assert [z.read(n) for n in z.namelist()] == [original]
        # La ventana propone y luego recompone: la segunda vez se usa lo soltado la primera, sin volver a ejecutar
        recomposicion.propuesta(tmp / "dropper.zip", CLAVE, True, ejecutar="sandbox")
        assert len(ejecuciones) == 1, ejecuciones
        recomposicion._SOLTADO_ANTES.clear()
        dinamico.analizar = lambda fichero, clave, tiempo=None, aviso=None, recoger=False, argumentos=(): {"resultados": tmp, "estado": "error", "motivo": "la muestra no arrancó", "maquina": "sandbox"}
        # Sin nada soltado (y nada a la vista): solo el envoltorio, que se quita; NO RECUPERABLE, y el motivo dice qué pasó en la máquina aislada
        r = recomposicion.recomponer(tmp / "dropper.zip", CLAVE, [], True, ejecutar="sandbox")
        assert r["estado"] == "NO RECUPERABLE" and len(r["componentes"]) == 1, r
        assert "ejecutado en el Espacio aislado (error: la muestra no arrancó), sin nada soltado que recoger" in r["componentes"][0]["motivo"], r["componentes"][0]
        # Sin máquina aislada: error claro
        def sin_sandbox(*a, **k):
            raise dinamico.ErrorDinamico("no hay Espacio aislado")
        dinamico.analizar = sin_sandbox
        recomposicion._SOLTADO_ANTES.clear()
        try:
            recomposicion.recomponer(tmp / "dropper.zip", CLAVE, [], True, ejecutar="sandbox")
            raise AssertionError("tenía que fallar")
        except recomposicion.ErrorRecomposicion as error:
            assert str(error) == "no se pudo ejecutar en el Espacio aislado: no hay Espacio aislado", error
    finally:
        dinamico.analizar = dinamico_de_verdad

print("OK")
