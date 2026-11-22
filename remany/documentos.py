"""Documentos de Office modernos (.docx, .docm, .xlsx, .xlsm, .pptx, .pptm...): qué contenido activo llevan y una copia sin sus macros.

Un documento moderno es un zip de «partes» (el texto, las imágenes, las macros...) con dos índices: [Content_Types].xml dice de qué tipo es cada parte y los
.rels dicen qué parte usa a cuál. Las macros VBA viven en una parte propia (vbaProject.bin): quitarlas es rehacer el zip sin esa parte y sin sus entradas en
los dos índices, y cambiar el tipo del documento al equivalente sin macros (.docm -> .docx). Las demás partes se quedan byte a byte.

Todo lo de dentro lo escribió quien mandó el documento: se lee con topes y sin DTD, y ante un paquete raro (nombres repetidos, índices ilegibles, datos
delante del zip) no se toca nada y se dice por qué.
"""
import io
import posixpath
import re
import struct
import zipfile
from pathlib import PurePosixPath
from urllib.parse import unquote
from xml.parsers import expat
from xml.sax.saxutils import quoteattr

TIPOS = "[Content_Types].xml"
NS_TIPOS = "http://schemas.openxmlformats.org/package/2006/content-types"
NS_RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
CABECERA = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
TOPE_PARTES = 20_000  # un documento de verdad tiene decenas o cientos de partes
TOPE_BYTES = 1024 ** 3  # descomprimido, sumando lo que declara cada parte: lo que cabe en memoria; más es una bomba zip o no es un documento

# Tipo del documento con macros -> (el mismo sin macros, la extensión que le toca). Es lo que hace Office con «Guardar como» sin macros
SIN_MACROS = {
    "application/vnd.ms-word.document.macroenabled.main+xml": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml", ".docx"),
    "application/vnd.ms-word.template.macroenabledtemplate.main+xml": ("application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml", ".dotx"),
    "application/vnd.ms-excel.sheet.macroenabled.main+xml": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml", ".xlsx"),
    "application/vnd.ms-excel.template.macroenabled.main+xml": ("application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml", ".xltx"),
    "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml": ("application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml", ".pptx"),
    "application/vnd.ms-powerpoint.template.macroenabled.main+xml": ("application/vnd.openxmlformats-officedocument.presentationml.template.main+xml", ".potx"),
    "application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml": ("application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml", ".ppsx"),
}
# Un complemento (.xlam, .ppam) solo sirve por sus macros: no hay «el mismo sin macros». En un zip se quita entero con --quitar
COMPLEMENTOS = ("application/vnd.ms-excel.addin.macroenabled.main+xml", "application/vnd.ms-powerpoint.addin.macroenabled.main+xml")

# Las macros VBA, por cualquiera de las tres señas (basta una): el último tramo del tipo de la relación, el tipo de contenido o el nombre de la parte
MACROS_REL = {"vbaproject", "wordvbadata", "vbaprojectsignature", "vbaprojectsignatureagile", "vbaprojectsignaturev3"}
MACROS_TIPO = ("application/vnd.ms-office.vbaproject", "application/vnd.ms-word.vbadata")
MACROS_NOMBRE = {"vbaproject.bin", "vbadata.xml", "vbaprojectsignature.bin", "vbaprojectsignatureagile.bin", "vbaprojectsignaturev3.bin"}
# Lo que también es contenido activo y esta versión todavía no quita: se cuenta en el motivo para que nadie lo dé por limpio.
# clase: (tramos del tipo de relación, comienzos del tipo de contenido)
QUEDA = {
    "macros de Excel 4.0": ({"xlmacrosheet", "xlintlmacrosheet"}, ("application/vnd.ms-excel.macrosheet", "application/vnd.ms-excel.intlmacrosheet")),
    "objetos OLE incrustados": ({"oleobject"}, ("application/vnd.openxmlformats-officedocument.oleobject",)),
    "controles ActiveX": ({"control", "activexcontrolbinary"}, ("application/vnd.ms-office.activex",)),
    "documentos importados al abrir (altChunk)": ({"afchunk"}, ()),
}
OLE = "objetos OLE incrustados"
ALTCHUNK = "documentos importados al abrir (altChunk)"
PLANTILLA = "plantilla remota"
# Además de las macros, se neutraliza lo más usado por los documentos maliciosos reales (banco del 2026-11-22 con 80 de MalwareBazaar: 9 de 15 .docx llevan un RTF
# importado al abrir con el exploit del editor de ecuaciones, CVE-2017-11882, y 7 hojas lo llevan como objeto OLE). La parte no se borra (el documento la nombra y
# quedaría roto): su contenido pasa a ser uno vacío del mismo tipo. La plantilla remota sí se quita: su relación y su elemento en settings.xml
VACIOS = {".rtf": b"{\\rtf1}", ".htm": b"<html></html>", ".html": b"<html></html>", ".xhtml": b"<html></html>", ".mht": b"<html></html>", ".mhtml": b"<html></html>",
          ".txt": b""}
PLANTILLA_XML = re.compile(rb"<(?:[A-Za-z_][\w.-]*:)?attachedTemplate\b[^>]*/>")


def _ole_vacio():
    """Un fichero compuesto de OLE válido y vacío (versión 3, sectores de 512 bytes): la cabecera, un sector de la FAT y uno de directorio con solo la raíz."""
    libre, fin, fat, nada = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF
    cabecera = (bytes.fromhex("d0cf11e0a1b11ae1") + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
                + struct.pack("<IIIIIIIII", 0, 1, 1, 0, 4096, fin, 0, fin, 0) + struct.pack("<I", 0) + struct.pack("<I", libre) * 108)
    tabla = struct.pack("<II", fat, fin) + struct.pack("<I", libre) * 126
    nombre = "Root Entry".encode("utf-16-le") + b"\0\0"
    raiz = nombre.ljust(64, b"\0") + struct.pack("<HBBIII", len(nombre), 5, 1, nada, nada, nada) + b"\0" * 36 + struct.pack("<IQ", fin, 0)
    vacia = b"\0" * 64 + struct.pack("<HBBIII", 0, 0, 0, nada, nada, nada) + b"\0" * 36 + struct.pack("<IQ", 0, 0)
    return cabecera + tabla + raiz + vacia * 3


OLE_VACIO = _ole_vacio()
# ponytail: lo que vive dentro del texto de las partes (campos DDE, fórmulas, acciones de PowerPoint) no se mira; mejorar: recorrer las partes con expat
SIN_MIRAR = "sin mirar todavía: campos DDE, fórmulas y acciones"


def _elementos(xml):
    """[(nombre con su espacio de nombres, atributos)] de un índice (XML pequeño y plano). ValueError si no es XML válido o trae DTD (un índice de verdad nunca lo trae)."""
    encontrados = []
    lector = expat.ParserCreate(namespace_separator=" ")

    def dtd(*_):
        raise ValueError("un índice lleva DTD")

    lector.StartDoctypeDeclHandler = dtd
    lector.StartElementHandler = lambda nombre, atributos: encontrados.append((nombre, atributos))
    try:
        lector.Parse(xml, True)
    except expat.ExpatError:
        raise ValueError("un índice no es XML válido") from None
    return encontrados


def _tramo(tipo):
    """El último tramo del tipo de una relación, en minúsculas: vale igual para el esquema de siempre, el estricto y los de Microsoft."""
    return tipo.rstrip("/").rpartition("/")[2].lower()


def _origen(nombre):
    """La parte dueña de un .rels («word/_rels/document.xml.rels» -> «word/document.xml»; «_rels/.rels» -> «», el paquete entero). None si no es un .rels."""
    tramos = nombre.split("/")
    if len(tramos) < 2 or tramos[-2].lower() != "_rels" or not tramos[-1].lower().endswith(".rels"):
        return None
    return "/".join(tramos[:-2] + [tramos[-1][:-5]]).rstrip("/").lower()


def _destino(origen, relacion):
    """La parte (en minúsculas) a la que apunta una relación; None si apunta fuera del documento."""
    if relacion.get("TargetMode", "").lower() == "external":
        return None
    destino = unquote(relacion.get("Target", "").split("#", 1)[0]).replace("\\", "/")
    if not destino.startswith("/"):
        destino = posixpath.join(posixpath.dirname(origen), destino)
    return posixpath.normpath(destino).lstrip("/").lower()


def _paquete(datos):
    """El documento leído (dict) o None si `datos` no es un documento de Office moderno. ValueError(motivo) si lo es pero no se puede leer con garantías."""
    parece = datos[:4] == b"PK\x03\x04" and TIPOS.encode() in datos
    try:
        z = zipfile.ZipFile(io.BytesIO(datos))
    except Exception:  # no es un zip, o lo es y Python no sabe leerlo
        if parece:
            raise ValueError("su zip está roto") from None
        return None
    with z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        claves = [i.filename.lstrip("/").lower() for i in infos]
        if TIPOS.lower() not in claves or any(i.flag_bits & 0x1 for i in infos):  # el zip de un documento de verdad no va cifrado: eso es un zip con contraseña
            return None
        if len(set(claves)) != len(claves):  # dos partes con el mismo nombre: cada lector se quedaría con una distinta
            raise ValueError("lleva partes con el nombre repetido")
        if len(infos) > TOPE_PARTES or sum(i.file_size for i in infos) > TOPE_BYTES:
            raise ValueError("es demasiado grande para leerlo en memoria")
        try:
            partes = [(i.filename.lstrip("/"), z.read(i)) for i in infos]  # zipfile corta cada parte en el tamaño que declara y comprueba su CRC
        except Exception:
            raise ValueError("su zip está roto") from None
    contenido = dict(zip(claves, (datos_parte for _, datos_parte in partes)))
    rels = {}  # nombre del .rels en minúsculas -> (parte dueña, [relaciones])
    for clave in claves:
        origen = _origen(clave)
        if origen is not None:
            rels[clave] = (origen, [a for nombre, a in _elementos(contenido[clave]) if nombre == f"{NS_RELS} Relationship"])
    if not any(_tramo(r.get("Type", "")) == "officedocument" for r in rels.get("_rels/.rels", ("", []))[1]):
        return None  # otro paquete con la misma forma (.nupkg, .vsix, .xps...): no es un documento de Office
    if datos[:4] != b"PK\x03\x04":
        raise ValueError("lleva datos delante del zip (pueden ser dos ficheros en uno)")
    # [("Default", extensión, tipo) | ("Override", parte, tipo)], en su orden
    tipos = [(nombre.rpartition(" ")[2], a.get("Extension", a.get("PartName", "")), a.get("ContentType", ""))
             for nombre, a in _elementos(contenido[TIPOS.lower()]) if nombre in (f"{NS_TIPOS} Default", f"{NS_TIPOS} Override")]
    return {"partes": partes, "claves": claves, "rels": rels, "tipos": tipos}


def _tipos_de(paquete):
    """tipo(clave): el tipo de contenido (en minúsculas) de una parte: el suyo propio (Override) o, si no tiene, el de su extensión (Default)."""
    por_parte = {unquote(nombre).lstrip("/").lower(): tipo for clase, nombre, tipo in paquete["tipos"] if clase == "Override"}
    por_extension = {nombre.lower(): tipo for clase, nombre, tipo in paquete["tipos"] if clase == "Default"}
    return lambda clave: (por_parte.get(clave) or por_extension.get(PurePosixPath(clave).suffix.lstrip("."), "")).lower()


def _inventario(paquete):
    """(macros, queda): las partes (claves) que son macros VBA, y {clase: [parte o destino]} del resto del contenido activo, que esta versión no quita."""
    macros, queda = set(), {}
    existentes, tipo_de = set(paquete["claves"]), _tipos_de(paquete)
    for clave in existentes:
        tipo = tipo_de(clave)
        if tipo.startswith(MACROS_TIPO) or PurePosixPath(clave).name in MACROS_NOMBRE:
            macros.add(clave)
        for clase, (_, comienzos) in QUEDA.items():
            if tipo.startswith(comienzos):
                queda.setdefault(clase, set()).add(clave)
    for origen, relaciones in paquete["rels"].values():
        for r in relaciones:
            tramo, destino = _tramo(r.get("Type", "")), _destino(origen, r)
            if destino is None:
                if tramo != "hyperlink":  # un enlace que el usuario pulsa es contenido; lo demás de fuera se carga solo al abrir
                    clase = PLANTILLA if tramo == "attachedtemplate" else "contenido de fuera que se carga solo"
                    queda.setdefault(clase, set()).add(r.get("Target", "")[:80])
                continue
            if destino not in existentes:
                continue
            if tramo in MACROS_REL:
                macros.add(destino)
                continue
            for clase, (tramos, _) in QUEDA.items():
                if tramo in tramos:
                    queda.setdefault(clase, set()).add(destino)
    return macros, {clase: sorted(q - macros) for clase, q in queda.items() if q - macros}


def _nombrar(nombres, tope=3):
    nombres = sorted(nombres)
    return ", ".join(n[:80] for n in nombres[:tope]) + (f" y {len(nombres) - tope} más" if len(nombres) > tope else "")


def _texto_queda(queda):
    if not queda:
        return SIN_MIRAR
    return "queda contenido activo que remAny aún no quita: " + "; ".join(f"{clase} ({_nombrar(q)})" for clase, q in sorted(queda.items())) + "; " + SIN_MIRAR


def _sin_macros(paquete, nombre):
    """(bytes sin macros ni lo que se neutraliza | None, nombre final, motivo) de un documento ya leído."""
    macros, queda = _inventario(paquete)
    # Lo que se neutraliza además de las macros (ver VACIOS): objetos OLE y documentos importados de los que se sabe hacer uno vacío; y las plantillas remotas
    neutros = {c: OLE_VACIO for c in queda.get(OLE, ())}
    neutros.update({c: VACIOS[PurePosixPath(c).suffix.lower()] for c in queda.get(ALTCHUNK, ()) if PurePosixPath(c).suffix.lower() in VACIOS})
    plantillas = {(clave, r.get("Id")): (origen, r.get("Target", "")) for clave, (origen, relaciones) in paquete["rels"].items() for r in relaciones
                  if _tramo(r.get("Type", "")) == "attachedtemplate" and _destino(origen, r) is None}
    if not macros and not neutros and not plantillas:
        return None, nombre, "documento de Office sin macros; " + _texto_queda(queda)
    if macros and any(tipo.lower() in COMPLEMENTOS for _, _, tipo in paquete["tipos"]):
        raise ValueError("es un complemento, que solo sirve por sus macros (en un zip se quita entero con --quitar)")

    # Con las macros se va lo que solo ellas usaban: sus .rels y las partes a las que solo se llega desde ellas (vbaData.xml, su firma)
    fuera, existentes = set(macros), set(paquete["claves"])
    while True:
        usadas = {d for origen, relaciones in paquete["rels"].values() if origen not in fuera for r in relaciones if (d := _destino(origen, r))}
        huerfanas = {d for origen, relaciones in paquete["rels"].values() if origen in fuera for r in relaciones
                     if (d := _destino(origen, r)) in existentes and d not in fuera and d not in usadas}
        if not huerfanas:
            break
        fuera |= huerfanas

    nuevos, sufijo = {}, None  # clave -> bytes nuevos de los índices que cambian
    tipos = []
    for clase, parte, tipo in paquete["tipos"]:
        # Fuera las entradas de las partes que se van y toda entrada con tipo de macros, exista o no su parte (ninguna parte que se queda lo tiene: sería una macro)
        if clase == "Override" and unquote(parte).lstrip("/").lower() in fuera or tipo.lower().startswith(MACROS_TIPO):
            continue
        if tipo.lower() in SIN_MACROS:
            tipo, sufijo = SIN_MACROS[tipo.lower()]
        tipos.append((clase, parte, tipo))
    nuevos[TIPOS.lower()] = (CABECERA + f'<Types xmlns="{NS_TIPOS}">' + "".join(
        f"<{clase} {'Extension' if clase == 'Default' else 'PartName'}={quoteattr(parte)} ContentType={quoteattr(tipo)}/>" for clase, parte, tipo in tipos
    ) + "</Types>").encode()
    for clave, (origen, relaciones) in paquete["rels"].items():
        if origen in fuera:
            fuera.add(clave)  # el .rels de una parte que se va
            continue
        se_quedan = [r for r in relaciones if _destino(origen, r) not in fuera and _tramo(r.get("Type", "")) not in MACROS_REL and (clave, r.get("Id")) not in plantillas]
        if len(se_quedan) != len(relaciones):
            # Solo los cuatro atributos que define el formato: lo demás no es de una relación
            nuevos[clave] = (CABECERA + f'<Relationships xmlns="{NS_RELS}">' + "".join(
                "<Relationship" + "".join(f" {a}={quoteattr(r[a])}" for a in ("Id", "Type", "Target", "TargetMode") if a in r) + "/>" for r in se_quedan
            ) + "</Relationships>").encode()

    contenido = dict(zip(paquete["claves"], (datos_parte for _, datos_parte in paquete["partes"])))
    for origen, _ in plantillas.values():  # el elemento que nombraba la relación quitada (word/settings.xml): sin él no queda nada apuntando a ella
        if origen in contenido and origen not in fuera:
            nuevos[origen] = PLANTILLA_XML.sub(b"", nuevos.get(origen, contenido[origen]))
    nuevos.update({c: v for c, v in neutros.items() if c not in fuera})

    salida = io.BytesIO()
    with zipfile.ZipFile(salida, "w", zipfile.ZIP_DEFLATED) as z:
        for (nombre_parte, datos_parte), clave in zip(paquete["partes"], paquete["claves"]):
            if clave not in fuera:
                # Fecha fija: la misma entrada da siempre los mismos bytes
                z.writestr(zipfile.ZipInfo(nombre_parte, (1980, 1, 1, 0, 0, 0)), nuevos.get(clave, datos_parte), zipfile.ZIP_DEFLATED)
    resultado = salida.getvalue()

    # Segunda pasada sobre lo escrito: si aún se viera alguna macro, una plantilla remota o un objeto sin vaciar, no se entrega nada
    comprobado = _paquete(resultado)
    if comprobado is None or _inventario(comprobado)[0] or any(tipo.lower() in SIN_MACROS for _, _, tipo in comprobado["tipos"]):
        raise ValueError("tras quitar las macros todavía se veía alguna")
    final_partes = dict(zip(comprobado["claves"], (d for _, d in comprobado["partes"])))
    if plantillas and PLANTILLA in _inventario(comprobado)[1] or any(final_partes.get(c) != v for c, v in neutros.items() if c not in fuera):
        raise ValueError("tras neutralizarlo todavía se veía contenido activo")

    quitadas = [nombre_parte for (nombre_parte, _), clave in zip(paquete["partes"], paquete["claves"]) if clave in macros]
    pesan = sum(len(datos_parte) for (_, datos_parte), clave in zip(paquete["partes"], paquete["claves"]) if clave in macros)
    final = nombre
    if sufijo and not nombre.lower().endswith(sufijo):
        carpeta, barra, fichero = nombre.rpartition("/")
        final = carpeta + barra + (fichero.rpartition(".")[0] or fichero) + sufijo
    hecho = [f"macros VBA fuera ({_nombrar(quitadas)}; {pesan} bytes)"] if macros else []
    vaciados_ole = [c for c in neutros if c in queda.get(OLE, ()) and c not in fuera]
    vaciados_chunk = [c for c in neutros if c in queda.get(ALTCHUNK, ()) and c not in fuera]
    if vaciados_ole:
        hecho.append(f"objetos OLE vaciados ({_nombrar(vaciados_ole)})")
    if vaciados_chunk:
        hecho.append(f"documentos importados al abrir vaciados ({_nombrar(vaciados_chunk)})")
    if plantillas:
        hecho.append(f"plantilla remota quitada ({_nombrar(t for _, t in plantillas.values())})")
    resto = {clase: q for clase, q in queda.items() if clase not in (OLE, PLANTILLA) and not (clase == ALTCHUNK and set(q) <= set(neutros))}
    return resultado, final, "; ".join(hecho) + "; " + _texto_queda(resto)


def desarmar(datos, nombre):
    """None si `datos` no es un documento de Office. Si lo es: (bytes desarmados, nombre que le toca, motivo), o (None, nombre, motivo) si no hay nada que
    quitar o no se puede hacer con garantías. Quita las macros VBA y la plantilla remota y vacía los objetos OLE y los documentos importados al abrir;
    el resto del contenido activo que ve (ActiveX, Excel 4.0, vínculos externos) lo cuenta en el motivo."""
    if datos[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        # ponytail: el formato de antes (.doc, .xls, .ppt, y también un documento moderno con contraseña o un .msi) es otro contenedor; mejorar: leerlo y quitar sus macros
        return None, nombre, "fichero compuesto de OLE (un documento de Office antiguo o con contraseña, un .msi...): remAny todavía no sabe mirar dentro"
    try:
        paquete = _paquete(datos)
        return None if paquete is None else _sin_macros(paquete, nombre)
    except ValueError as motivo:
        return None, nombre, f"documento de Office que no se puede desarmar: {motivo}"
