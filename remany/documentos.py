"""Documentos de Office modernos (.docx, .docm, .xlsx, .xlsm, .pptx, .pptm...): qué contenido activo llevan y una copia sin sus macros.

Un documento moderno es un zip de «partes» (el texto, las imágenes, las macros...) con dos índices: [Content_Types].xml dice de qué tipo es cada parte y los
.rels dicen qué parte usa a cuál. Las macros VBA viven en una parte propia (vbaProject.bin): quitarlas es rehacer el zip sin esa parte y sin sus entradas en
los dos índices, y cambiar el tipo del documento al equivalente sin macros (.docm -> .docx). Las demás partes se quedan byte a byte.

Todo lo de dentro lo escribió quien mandó el documento: se lee con topes y sin DTD, y ante un paquete raro (nombres repetidos, índices ilegibles, datos
delante del zip) no se toca nada y se dice por qué.
"""
import html
import io
import posixpath
import re
import struct
import zipfile
import zlib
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
FUERA = "contenido de fuera que se carga solo"
ACTIVEX = "controles ActiveX"
# Lo de fuera que se carga solo (vínculos externos de Excel, marcos, OLE vinculado) no se borra (las fórmulas y el texto lo nombran): su dirección pasa a ser
# una ruta local que no existe, así Office ya no va a la red. Un ActiveX pasa a tener el classid nulo (no se crea ningún control) y su binario, vacío
DESVIADO = "remany-quitado"
CLASSID = re.compile(rb'((?:[A-Za-z_][\w.-]*:)?classid\s*=\s*["\'])\{[^"\'}]*\}(["\'])', re.I)
CLASSID_NULO = b"{00000000-0000-0000-0000-000000000000}"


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

# Lo que vive dentro del texto de las partes y se desactiva en su sitio, con expresiones sobre los bytes (cada parte es XML de Office, sin DTD: lo comprueba
# _paquete en los índices y aquí no hace falta entenderlo entero):
# - campos DDE de Word ({ DDEAUTO c:\\...\\cmd.exe "/c ..." }): su instrucción pasa a ser QUOTE "", que no hace nada; lo que el campo enseñaba se queda. Un campo
#   cuya instrucción empieza por otro campo anidado (así se esconde «DDE» con QUOTE 68 68 69) se desactiva igual: su primera palabra se calcula al abrir
# - fórmulas DDE de Excel (=cmd|'/c calc'!A0) en las hojas: se quita la fórmula y se queda el último valor calculado; y los vínculos DDE guardados
#   (externalLink con ddeLink): su servicio pasa a ser DESVIADO, que no existe
# - fórmulas de Excel que, sin DDE, arrancan algo o van a la red al calcularse (2026-11-23): RTD (arranca el servidor COM que nombra), WEBSERVICE e IMAGE (piden
#   una URL), CALL y REGISTER (llaman a una función de una DLL). Como las DDE: fuera la fórmula y se queda su último valor. Los vínculos a otros libros no van en
#   la fórmula sino en una parte externalLink, que ya se desvía; HYPERLINK solo va a la red si alguien pulsa
# - macros de Excel 4.0 en una hoja de macros XML: sus celdas se vacían (la hoja se queda, el libro la nombra); en .xlsb son binarias y se cuentan
# - acciones de PowerPoint que lanzan un programa o un objeto al pulsar o pasar por encima: pasan a ppaction://noaction y su destino a DESVIADO
DDE = "campos DDE"
XLM = "macros de Excel 4.0"
ACCIONES = "acciones que lanzan un programa (PowerPoint)"
FORMULAS = "fórmulas que arrancan un programa o van a la red (Excel)"
_P = rb"(?:[A-Za-z_][\w.-]*:)?"
CAMPO = re.compile(rb"<" + _P + rb"fldChar\b[^>]*?fldCharType\s*=\s*[\"'](begin|separate|end)[\"'][^>]*>|<" + _P + rb"instrText\b[^>]*(?<!/)>(.*?)</" + _P + rb"instrText>", re.S)
CAMPO_SIMPLE = re.compile(rb"(<" + _P + rb"fldSimple\b[^>]*?\b" + _P + rb"instr\s*=\s*)([\"'])(.*?)\2", re.S)
FORMULA = re.compile(rb"<" + _P + rb"f\b([^>]*)(?<!/)>(.*?)</" + _P + rb"f>", re.S)  # (atributos, texto)
FORMULA_VACIA = re.compile(rb"<" + _P + rb"f\b([^>]*)/>")  # la de una celda que usa una fórmula compartida: <f t="shared" si="0"/>
COMPARTIDA = re.compile(rb"\bt\s*=\s*[\"']shared[\"']")
INDICE_COMPARTIDA = re.compile(rb"\bsi\s*=\s*[\"'](\d+)[\"']")
DDE_FORMULA = re.compile(rb"[\w.]+\|")  # app|tema!dato, mirado fuera de las cadenas entre comillas
# El nombre de la función, con o sin el prefijo con que se guardan las nuevas («_xlfn.WEBSERVICE»), y sin ser el final de otro nombre («MICALL(»)
FUNCION_ACTIVA = re.compile(rb"(?<![\w.])(?:_xlfn\.)?(?:RTD|WEBSERVICE|IMAGE|CALL|REGISTER(?:\.ID)?)\s*\(", re.I)
SERVICIO_DDE = re.compile(rb"(\bddeService\s*=\s*)([\"'])(.*?)\2", re.S)
CELDAS = re.compile(rb"(<" + _P + rb"sheetData\b[^>]*?)(?:>.*?</" + _P + rb"sheetData>|/>)", re.S)
ACCION = re.compile(rb"<" + _P + rb"hlink(?:Click|Hover)\b[^>]*>", re.S)
ACCION_PELIGROSA = re.compile(rb"(\baction\s*=\s*[\"'])ppaction://(?:program|ole|macro)[^\"']*([\"'])", re.I)
ID_REL = re.compile(rb"\b(?:[\w.-]+:)?id\s*=\s*[\"']([^\"']*)[\"']")
INOCUO = b' QUOTE "" '


def _primera(instruccion):
    """La primera palabra de una instrucción de campo, en mayúsculas («DDEAUTO»)."""
    palabras = html.unescape(instruccion.decode("utf-8", "replace")).split()
    return palabras[0].upper() if palabras else ""


def _sin_dde_word(xml):
    """El XML de una parte de Word con sus campos DDE desactivados (el mismo objeto si no lleva ninguno)."""
    pila, malos = [], []  # cada campo: [hay texto propio, campo anidado antes de su primera palabra, [tramos de su instrucción], dentro de la instrucción]
    for m in CAMPO.finditer(xml):
        if m.group(1) == b"begin":
            if pila and pila[-1][3] and not pila[-1][0]:
                pila[-1][1] = True
            pila.append([b"", False, [], True])
        elif m.group(1):
            if pila and m.group(1) == b"separate":
                pila[-1][3] = False
            elif pila:
                campo = pila.pop()
                malos.append(campo)
        elif pila and pila[-1][3]:
            pila[-1][0] += m.group(2)
            pila[-1][2].append(m.span(2))
    malos += pila  # un campo sin cerrar también cuenta
    tramos = []
    for texto, anidado, spans, _ in malos:
        if spans and (_primera(texto) in ("DDE", "DDEAUTO") or anidado):
            tramos += [(a, b, INOCUO if i == 0 else b"") for i, (a, b) in enumerate(spans)]
    for a, b, nuevo in sorted(tramos, reverse=True):
        xml = xml[:a] + nuevo + xml[b:]
    return CAMPO_SIMPLE.sub(lambda m: m.group(1) + m.group(2) + b'QUOTE ""' + m.group(2) if _primera(m.group(3)) in ("DDE", "DDEAUTO") else m.group(0), xml)


def _sin_formulas(xml, patron):
    """La hoja sin las fórmulas en que patron encuentra algo, mirado fuera de las cadenas entre comillas; de cada celda se queda su último valor calculado.

    Una fórmula compartida (t="shared") va escrita entera en su primera celda, y las demás la usan con un <f t="shared" si="N"/> vacío: calculan lo mismo (con las
    referencias desplazadas), así que si se quita la primera, se quitan también ellas. Si no, apuntarían a una fórmula que ya no existe y Excel daría el libro por dañado
    (2026-11-23). Si no hay nada que quitar, devuelve el mismo objeto."""
    compartidas = set()  # el si de las compartidas quitadas

    def quitar(m):
        if not patron.search(re.sub(rb'"[^"]*"', b"", html.unescape(m.group(2).decode("utf-8", "replace")).encode())):
            return m.group(0)
        if COMPARTIDA.search(m.group(1)) and (indice := INDICE_COMPARTIDA.search(m.group(1))):
            compartidas.add(indice.group(1))
        return b""

    def usa_quitada(m):
        indice = INDICE_COMPARTIDA.search(m.group(1))
        return b"" if COMPARTIDA.search(m.group(1)) and indice and indice.group(1) in compartidas else m.group(0)

    xml = FORMULA.sub(quitar, xml)
    return FORMULA_VACIA.sub(usa_quitada, xml) if compartidas else xml


def _sin_dde_excel(xml):
    """Una hoja o un vínculo externo de Excel sin fórmulas DDE ni servicio DDE (el mismo objeto si no lleva)."""
    xml = _sin_formulas(xml, DDE_FORMULA)
    return SERVICIO_DDE.sub(lambda m: m.group(0) if m.group(3) == DESVIADO.encode() else m.group(1) + m.group(2) + DESVIADO.encode() + m.group(2), xml)


def _sin_formulas_activas(xml):
    """Una hoja de Excel sin las fórmulas de FUNCION_ACTIVA (el mismo objeto si no lleva)."""
    return _sin_formulas(xml, FUNCION_ACTIVA)


def _sin_acciones(xml):
    """(XML de una diapositiva sin acciones que lanzan un programa, ids de las relaciones de esas acciones)."""
    ids = []

    def cambiar(m):
        if not ACCION_PELIGROSA.search(m.group(0)):
            return m.group(0)
        ids.extend(i.decode("utf-8", "replace") for i in ID_REL.findall(m.group(0)) if i)
        return ACCION_PELIGROSA.sub(rb"\1ppaction://noaction\2", m.group(0))

    return ACCION.sub(cambiar, xml), ids


def _texto_activo(paquete, queda):
    """({parte: bytes nuevos}, {clase: [partes]}, {(clave del .rels, Id)}): lo que se desactiva dentro del texto de las partes y las relaciones de las acciones."""
    contenido = dict(zip(paquete["claves"], (d for _, d in paquete["partes"])))
    rels_de = {origen: clave for clave, (origen, _) in paquete["rels"].items()}
    nuevos, clases, desviar = {}, {}, set()
    for clave, xml in contenido.items():
        if not clave.endswith(".xml") or clave == TIPOS.lower():
            continue
        pasos = []  # (clase, función): cada una sobre lo que dejó la anterior
        if clave.startswith("word/"):
            pasos.append((DDE, _sin_dde_word))
        elif clave.startswith(("xl/worksheets/", "xl/externallinks/")):
            pasos += [(DDE, _sin_dde_excel), (FORMULAS, _sin_formulas_activas)]
        elif clave.startswith("ppt/"):
            nuevo, ids = _sin_acciones(xml)
            pasos.append((ACCIONES, lambda _: nuevo))
            desviar |= {(rels_de[clave], i) for i in ids if clave in rels_de}
        if clave in queda.get(XLM, ()):
            pasos.append((XLM, lambda x: CELDAS.sub(rb"\1/>", x)))
        actual = xml
        for clase, paso in pasos:
            if (siguiente := paso(actual)) != actual:
                clases.setdefault(clase, []).append(clave)
                actual = siguiente
        if actual != xml:
            nuevos[clave] = actual
    return nuevos, clases, desviar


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
                if tramo != "hyperlink" and r.get("Target", "") != DESVIADO:  # un enlace que se pulsa es contenido; lo demás de fuera se carga solo al abrir
                    clase = PLANTILLA if tramo == "attachedtemplate" else FUERA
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
    """Lo que queda sin quitar; "" si nada."""
    return "queda contenido activo que remAny aún no quita: " + "; ".join(f"{clase} ({_nombrar(q)})" for clase, q in sorted(queda.items())) if queda else ""


def _sin_inerte(queda):
    """queda sin las hojas de macros de Excel 4.0 en XML: tras _texto_activo no les queda ninguna celda (las .bin de un .xlsb sí se cuentan)."""
    if all(c.endswith(".xml") for c in queda.get(XLM, ())):
        return {clase: q for clase, q in queda.items() if clase != XLM}
    return queda


def _sin_macros(paquete, nombre):
    """(bytes sin macros ni lo que se neutraliza | None, nombre final, motivo) de un documento ya leído."""
    macros, queda = _inventario(paquete)
    # Lo que se neutraliza además de las macros (ver VACIOS): objetos OLE y documentos importados de los que se sabe hacer uno vacío; y las plantillas remotas
    neutros = {c: OLE_VACIO for c in queda.get(OLE, ())}
    neutros.update({c: VACIOS[PurePosixPath(c).suffix.lower()] for c in queda.get(ALTCHUNK, ()) if PurePosixPath(c).suffix.lower() in VACIOS})
    plantillas = {(clave, r.get("Id")): (origen, r.get("Target", "")) for clave, (origen, relaciones) in paquete["rels"].items() for r in relaciones
                  if _tramo(r.get("Type", "")) == "attachedtemplate" and _destino(origen, r) is None}
    externas = {(clave, r.get("Id")): r.get("Target", "") for clave, (origen, relaciones) in paquete["rels"].items() for r in relaciones
                if _destino(origen, r) is None and _tramo(r.get("Type", "")) not in ("hyperlink", "attachedtemplate") and r.get("Target", "") != DESVIADO}
    contenido = dict(zip(paquete["claves"], (datos_parte for _, datos_parte in paquete["partes"])))
    for c in queda.get(ACTIVEX, ()):
        if c in contenido:  # solo cuenta como desactivado si de verdad cambia (un .xml sin classid se queda y se dice)
            nuevo = OLE_VACIO if contenido[c][:8] == OLE_VACIO[:8] else CLASSID.sub(rb"\1" + CLASSID_NULO + rb"\2", contenido[c])
            if nuevo != contenido[c]:
                neutros[c] = nuevo
    textos, clases_texto, acciones = _texto_activo(paquete, queda)
    neutros.update({c: v for c, v in textos.items() if c not in neutros})
    acciones = {(k, r.get("Id")): r.get("Target", "") for k, (_, relaciones) in paquete["rels"].items() for r in relaciones
                if (k, r.get("Id")) in acciones and r.get("Target", "") != DESVIADO}
    externas.update(acciones)
    neutros = {c: v for c, v in neutros.items() if contenido.get(c) != v}  # lo ya vacío (un documento que remAny ya desarmó) no se vuelve a tocar
    if not macros and not neutros and not plantillas and not externas:
        resto = _texto_queda(_sin_inerte(queda))
        return None, nombre, "documento de Office sin macros; " + resto if resto else "documento de Office sin nada activo"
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
        se_quedan = [{**r, "Target": DESVIADO, "TargetMode": "External"} if (clave, r.get("Id")) in externas else r for r in se_quedan]
        if len(se_quedan) != len(relaciones) or any((clave, r.get("Id")) in externas for r in relaciones):
            # Solo los cuatro atributos que define el formato: lo demás no es de una relación
            nuevos[clave] = (CABECERA + f'<Relationships xmlns="{NS_RELS}">' + "".join(
                "<Relationship" + "".join(f" {a}={quoteattr(r[a])}" for a in ("Id", "Type", "Target", "TargetMode") if a in r) + "/>" for r in se_quedan
            ) + "</Relationships>").encode()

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
    queda_final = _inventario(comprobado)[1]
    if (plantillas and PLANTILLA in queda_final or externas and FUERA in queda_final
            or any(final_partes.get(c) != v for c, v in neutros.items() if c not in fuera) or _texto_activo(comprobado, queda_final)[0]):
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
    controles = [c for c in neutros if c in queda.get(ACTIVEX, ()) and c not in fuera]
    if vaciados_ole:
        hecho.append(f"objetos OLE vaciados ({_nombrar(vaciados_ole)})")
    if vaciados_chunk:
        hecho.append(f"documentos importados al abrir vaciados ({_nombrar(vaciados_chunk)})")
    if plantillas:
        hecho.append(f"plantilla remota quitada ({_nombrar(t for _, t in plantillas.values())})")
    if controles:
        hecho.append(f"controles ActiveX desactivados ({_nombrar(controles)})")
    if set(externas) - set(acciones):
        hecho.append(f"contenido de fuera desviado a una ruta local que no existe ({_nombrar(t for k, t in externas.items() if k not in acciones)})")
    for clase, texto in ((DDE, "campos DDE desactivados"), (XLM, "macros de Excel 4.0 vaciadas"), (ACCIONES, "acciones que lanzan un programa desactivadas"),
                         (FORMULAS, "fórmulas que arrancan un programa o van a la red quitadas, con su último valor")):
        if hechas := [c for c in clases_texto.get(clase, ()) if c in neutros and c not in fuera]:
            hecho.append(f"{texto} ({_nombrar(hechas)})")
    resto = {clase: q for clase, q in _sin_inerte(queda).items() if clase not in (OLE, PLANTILLA, FUERA) and not (clase in (ALTCHUNK, ACTIVEX) and set(q) <= set(neutros))}
    if ACTIVEX in resto:  # lo que sí se desactivó ya está dicho arriba: aquí solo lo que queda
        definiciones = [c for c in queda[ACTIVEX] if c.endswith(".xml")]
        if definiciones and all(c in neutros for c in definiciones):
            del resto[ACTIVEX]  # con la clase anulada en todas sus definiciones no se crea ningún control: lo que quede son sus datos guardados, inertes
        else:
            resto[ACTIVEX] = [c for c in resto[ACTIVEX] if c not in neutros]
    return resultado, final, "; ".join(hecho + [t for t in [_texto_queda(resto)] if t])


# Documentos antiguos (.doc, .xls, .ppt): un fichero compuesto de OLE, un sistema de ficheros en miniatura (almacenes y flujos repartidos en sectores). No se rehace
# (un error ahí rompe el documento): los flujos de las macros y de los objetos incrustados se rellenan de ceros en sus mismos sectores. Office no puede cargar un
# proyecto VBA vacío y abre el documento sin macros; un objeto incrustado vacío (CVE-2017-0199: un vínculo OLE a una dirección, en los .xls del banco) ya no lleva
# a ningún sitio. Banco del 2026-11-22: 21 documentos antiguos de MalwareBazaar, todos con macros VBA
CFB = bytes.fromhex("d0cf11e0a1b11ae1")
ALMACENES_MACROS = {"macros", "vba", "_vba_project_cur"}  # Word guarda el proyecto en «Macros», Excel en «_VBA_PROJECT_CUR»; dentro, siempre «VBA»
ALMACENES_OBJETOS = ("objectpool", "mbd")  # Word: «ObjectPool»; Excel: un almacén «MBD...» por objeto
FIN_CADENA = 0xFFFFFFFA  # de aquí para arriba, marcas (fin de cadena, sector libre, sector de la FAT...)
# Un .ppt guarda su proyecto VBA y sus objetos incrustados DENTRO del flujo «PowerPoint Document», cada uno en un registro ExOleObjStg (tipo 0x1011): un
# fichero compuesto entero, comprimido con zlib si la instancia del registro es 1 (delante, 4 bytes con su tamaño sin comprimir). Su contenido pasa a ser el
# fichero compuesto vacío (OLE_VACIO), relleno de ceros hasta el largo del registro, que no cambia: el flujo mide lo mismo
PPT_FLUJO, PPT_OBJETO = "powerpoint document", 0x1011
# Un .xls (BIFF8, flujo «Workbook») declara cada hoja en un registro BoundSheet8 (0x0085; su tipo, el 6.º byte: 1 = hoja de macros de Excel 4.0) y la abre con
# un BOF (0x0809; su tipo, bytes 2-3: 0x0040 = hoja de macros). Las dos pasan a ser de hoja normal (0 y 0x0010): las celdas se quedan, pero en una hoja normal
# EXEC, CALL o REGISTER no se ejecutan. Tras un FILEPASS (0x002F, libro con contraseña) lo demás va cifrado y no se toca
XLS_FLUJO, XLS_HOJA, XLS_BOF, XLS_CIFRADO = "workbook", 0x0085, 0x0809, 0x002F


class _Compuesto:
    """Lector mínimo de un fichero compuesto de OLE (versiones 3 y 4): la FAT, la MiniFAT, el miniflujo y el árbol del directorio. ValueError si está roto."""

    def __init__(self, datos):
        self.d = datos
        if datos[:8] != CFB or len(datos) < 512:
            raise ValueError("no es un fichero compuesto")
        self.tam = 1 << struct.unpack_from("<H", datos, 0x1E)[0]
        self.mini = 1 << struct.unpack_from("<H", datos, 0x20)[0]
        if self.tam not in (512, 4096) or self.mini != 64:
            raise ValueError("tamaño de sector raro")
        n_fat, primer_dir = struct.unpack_from("<II", datos, 0x2C)
        self.corte, primer_minifat, n_minifat, primer_difat, n_difat = struct.unpack_from("<IIIII", datos, 0x38)
        difat = list(struct.unpack_from("<109I", datos, 0x4C))
        vistos = set()
        while primer_difat < FIN_CADENA and n_difat:
            if primer_difat in vistos:
                raise ValueError("DIFAT en bucle")
            vistos.add(primer_difat)
            valores = struct.unpack_from(f"<{self.tam // 4}I", self._sector(primer_difat))
            difat += valores[:-1]
            primer_difat, n_difat = valores[-1], n_difat - 1
        self.fat = []
        for sector in difat[:n_fat]:
            if sector >= FIN_CADENA:
                break
            self.fat += struct.unpack_from(f"<{self.tam // 4}I", self._sector(sector))
        self.minifat = []
        for sector in self._cadena(primer_minifat):
            self.minifat += struct.unpack_from(f"<{self.tam // 4}I", self._sector(sector))
        self.entradas = []  # (nombre, tipo, izquierda, derecha, hijo, inicio, tamaño)
        for sector in self._cadena(primer_dir):
            bloque = self._sector(sector)
            for i in range(0, self.tam, 128):
                e = bloque[i:i + 128]
                largo = min(struct.unpack_from("<H", e, 64)[0], 64)
                nombre = e[:max(0, largo - 2)].decode("utf-16-le", "replace")
                izquierda, derecha, hijo = struct.unpack_from("<III", e, 68)
                inicio, tamano = struct.unpack_from("<IQ", e, 116)
                self.entradas.append((nombre, e[66], izquierda, derecha, hijo, inicio, tamano if self.tam == 4096 else tamano & 0xFFFFFFFF))
        if not self.entradas or self.entradas[0][1] != 5:
            raise ValueError("sin raíz")
        self.miniflujo = self._cadena(self.entradas[0][5])

    def _sector(self, n):
        inicio = (n + 1) * self.tam
        if inicio + self.tam > len(self.d):
            raise ValueError("sector fuera del fichero")
        return self.d[inicio:inicio + self.tam]

    def _cadena(self, primero, tabla=None):
        tabla = self.fat if tabla is None else tabla
        cadena, vistos = [], set()
        while primero < FIN_CADENA:
            if primero in vistos or primero >= len(tabla):
                raise ValueError("cadena de sectores rota o en bucle")
            vistos.add(primero)
            cadena.append(primero)
            primero = tabla[primero]
        return cadena

    def hijos(self, indice):
        """Los índices de las entradas que cuelgan de un almacén (su árbol rojo-negro, recorrido entero)."""
        encontrados, pendientes, vistos = [], [self.entradas[indice][4]], set()
        while pendientes:
            i = pendientes.pop()
            if i >= len(self.entradas) or i in vistos:  # 0xFFFFFFFF: sin hijo
                continue
            vistos.add(i)
            encontrados.append(i)
            pendientes += [self.entradas[i][2], self.entradas[i][3]]
        return encontrados

    def flujos_bajo(self, indice):
        """Los flujos que cuelgan, a cualquier profundidad, de la entrada `indice`."""
        flujos, pendientes = [], [indice]
        while pendientes:
            for h in self.hijos(pendientes.pop()):
                (flujos if self.entradas[h][1] == 2 else pendientes).append(h)
        return flujos

    def tramos(self, indice):
        """[(inicio, fin)] en el fichero de los bytes de un flujo (de sus sectores o, si es pequeño, de los del miniflujo)."""
        _, _, _, _, _, inicio, tamano = self.entradas[indice]
        tramos, falta = [], tamano
        if tamano < self.corte:
            for m in self._cadena(inicio, self.minifat):
                desde = m * self.mini
                sector = self.miniflujo[desde // self.tam]
                ini = (sector + 1) * self.tam + desde % self.tam
                tramos.append((ini, ini + min(self.mini, falta)))
                falta -= self.mini
        else:
            for sector in self._cadena(inicio):
                ini = (sector + 1) * self.tam
                tramos.append((ini, ini + min(self.tam, falta)))
                falta -= self.tam
        return [(a, b) for a, b in tramos if b > a]


def _flujo(c, nombre):
    """(tramos, bytes) del flujo con ese nombre (sin mirar mayúsculas), o None si no lo hay."""
    for i, e in enumerate(c.entradas):
        if e[1] == 2 and e[0].lower() == nombre:
            tramos = c.tramos(i)
            return tramos, b"".join(c.d[a:b] for a, b in tramos)
    return None


def _en_tramos(destino, tramos, desde, nuevo):
    """Escribe `nuevo` en la posición `desde` de un flujo, repartido por los tramos del fichero donde vive."""
    pos = 0
    for a, b in tramos:
        ini, fin = max(desde, pos), min(desde + len(nuevo), pos + b - a)
        if ini < fin:
            destino[a + ini - pos:a + fin - pos] = nuevo[ini - desde:fin - desde]
        pos += b - a


def _ppt_objetos(flujo):
    """[(posición en el flujo, bytes nuevos)] de los ExOleObjStg de «PowerPoint Document» que aún no son el compuesto vacío."""
    cambios, pos = [], 0
    while pos + 8 <= len(flujo):
        version, tipo, largo = struct.unpack_from("<HHI", flujo, pos)
        if version & 0xF == 0xF:  # un contenedor: se entra en él
            pos += 8
            continue
        if tipo == PPT_OBJETO and pos + 8 + largo <= len(flujo):
            vacio = struct.pack("<I", len(OLE_VACIO)) + zlib.compress(OLE_VACIO, 9) if version >> 4 == 1 else OLE_VACIO
            nuevo = vacio.ljust(largo, b"\0") if len(vacio) <= largo else bytes(largo)
            if flujo[pos + 8:pos + 8 + largo] != nuevo:
                cambios.append((pos + 8, nuevo))
        pos += 8 + largo
    return cambios


def _xls_macros(flujo):
    """([(posición en el flujo, bytes nuevos)] que pasan las hojas de macros de Excel 4.0 a hojas normales, si el libro va cifrado)."""
    cambios, pos = [], 0
    while pos + 4 <= len(flujo):
        tipo, largo = struct.unpack_from("<HH", flujo, pos)
        datos = pos + 4
        if tipo == XLS_CIFRADO:
            return cambios, True
        if tipo == XLS_HOJA and largo >= 6 and datos + 6 <= len(flujo) and flujo[datos + 5] == 1:
            cambios.append((datos + 5, b"\0"))
        elif tipo == XLS_BOF and largo >= 4 and datos + 4 <= len(flujo) and struct.unpack_from("<H", flujo, datos + 2)[0] == 0x0040:
            cambios.append((datos + 2, struct.pack("<H", 0x0010)))
        pos = datos + largo
    return cambios, False


def _ole_desarmar(datos, nombre):
    """(bytes con las macros y los objetos vaciados | None, nombre, motivo) de un fichero compuesto de OLE."""
    try:
        c = _Compuesto(datos)
        objetivos = {}  # índice del almacén -> clase
        for i, (n, tipo, *_resto) in enumerate(c.entradas):
            bajo = n.lower()
            if tipo == 1 and bajo in ALMACENES_MACROS:
                objetivos[i] = "macros VBA"
            elif tipo == 1 and bajo.startswith(ALMACENES_OBJETOS):
                objetivos[i] = "objetos incrustados"
        vaciar = {}  # índice del flujo -> clase
        for i, clase in objetivos.items():
            for f in c.flujos_bajo(i):
                vaciar.setdefault(f, clase)
        presentacion, libro = _flujo(c, PPT_FLUJO), _flujo(c, XLS_FLUJO)
        objetos_ppt = _ppt_objetos(presentacion[1]) if presentacion else []
        hojas_xlm, cifrado = _xls_macros(libro[1]) if libro else ([], False)
        if not vaciar and not objetos_ppt and not hojas_xlm:
            return None, nombre, ("fichero compuesto de OLE (un documento de Office antiguo, cifrado, o un .msi) sin macros ni objetos incrustados que remAny sepa vaciar"
                                  + ("; libro con contraseña: sus hojas no se miran" if cifrado else ""))
        nuevo = bytearray(datos)
        for f in vaciar:
            for a, b in c.tramos(f):
                nuevo[a:b] = bytes(b - a)
        for flujo, cambios in ((presentacion, objetos_ppt), (libro, hojas_xlm)):
            for desde, bytes_nuevos in cambios:
                _en_tramos(nuevo, flujo[0], desde, bytes_nuevos)
        resultado = bytes(nuevo)
        comprobado = _Compuesto(resultado)  # segunda pasada: sigue siendo un fichero compuesto legible, lo vaciado está a ceros y no queda nada por cambiar
        if (len(comprobado.entradas) != len(c.entradas) or any(any(resultado[a:b].strip(b"\0") for a, b in comprobado.tramos(f)) for f in vaciar)
                or presentacion and _ppt_objetos(_flujo(comprobado, PPT_FLUJO)[1]) or libro and _xls_macros(_flujo(comprobado, XLS_FLUJO)[1])[0]):
            raise ValueError("tras vaciarlo no quedaba como debía")
    except (ValueError, struct.error, IndexError) as motivo:
        return None, nombre, f"fichero compuesto de OLE que no se puede desarmar: {motivo}"
    hecho = []
    for clase in ("macros VBA", "objetos incrustados"):
        flujos = [c.entradas[f][0] for f, k in vaciar.items() if k == clase]
        if flujos:
            pesan = sum(c.entradas[f][6] for f, k in vaciar.items() if k == clase)
            hecho.append(f"{clase} vaciados en su sitio ({len(flujos)} flujos, {pesan} bytes a ceros: {_nombrar(n.replace(chr(1), '').replace(chr(5), '') for n in flujos)})")
    if objetos_ppt:
        hecho.append(f"proyecto VBA y objetos incrustados de la presentación cambiados por uno vacío ({len(objetos_ppt)} registros, el flujo mide lo mismo)")
    if hojas_xlm:
        hojas = sum(1 for _, b in hojas_xlm if len(b) == 1)  # el tipo del BoundSheet8 (1 byte); el del BOF son 2
        hecho.append(f"macros de Excel 4.0 desactivadas ({hojas} hojas de macros pasan a hojas normales)")
    sin_mirar = "los campos DDE del texto" + ("; libro con contraseña: sus hojas no se miran" if cifrado else "")
    return resultado, nombre, "documento antiguo: " + "; ".join(hecho) + "; sin mirar todavía: " + sin_mirar


def desarmar(datos, nombre):
    """None si `datos` no es un documento de Office. Si lo es: (bytes desarmados, nombre que le toca, motivo), o (None, nombre, motivo) si no hay nada que
    quitar o no se puede hacer con garantías. Quita las macros VBA y la plantilla remota, vacía los objetos OLE, los documentos importados al abrir y las hojas
    de macros de Excel 4.0, desactiva los ActiveX, los campos DDE y las acciones que lanzan un programa y desvía lo de fuera que se carga solo; lo que aún no
    sabe quitar lo cuenta en el motivo."""
    if datos[:8] == CFB:
        return _ole_desarmar(datos, nombre)
    try:
        paquete = _paquete(datos)
        return None if paquete is None else _sin_macros(paquete, nombre)
    except ValueError as motivo:
        return None, nombre, f"documento de Office que no se puede desarmar: {motivo}"
