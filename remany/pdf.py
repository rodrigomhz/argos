"""PDF: una copia con su contenido activo desactivado (JavaScript, acciones al abrir, lanzar programas, ficheros adjuntos, enlaces, formularios que envían...).

Un PDF es texto con objetos y una tabla que dice en qué byte empieza cada uno: si algo cambia de tamaño, la tabla deja de valer. Por eso no se reescribe:
cada clave activa (/JavaScript, /URI...) se desactiva EN SU SITIO cambiando de mayúscula a minúscula (o al revés) su primera letra, como hace pdfid --disarm. Los
nombres de PDF distinguen mayúsculas: /uRI ya no es un enlace y ningún lector la entiende, y el fichero sigue midiendo lo mismo, byte a byte salvo esas letras.
Una clave escrita con escapes (/J#61vaScript) se cambia igual, en su escape. Si la clave va dentro de un flujo comprimido (FlateDecode, los flujos de objetos), se
descomprime, se cambia y se vuelve a comprimir: solo si cabe en el mismo hueco (lo que sobra se rellena con ceros, que el lector no lee); si no cabe, se dice.
Banco del 2026-11-22 con PDF reales de MalwareBazaar: casi todos son de phishing, con enlaces.
"""
import re
import zlib

# Las claves que hacen algo solas o con un clic: código, acciones al abrir o al pasar por un sitio, lanzar programas, adjuntos, enlaces a fuera, formularios que
# envían, contenido multimedia o XFA (formularios con su propio código)
ACTIVAS = {"JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "EmbeddedFiles", "URI", "SubmitForm", "GoToR", "GoToE", "ImportData", "RichMedia", "XFA"}
# Lo que es cada clave, en palabras (el motivo lo lee alguien que no conoce el formato PDF); el nombre de la clave va detrás, para quien sí
EN_PALABRAS = {"JavaScript": "código JavaScript", "JS": "código JavaScript", "OpenAction": "acción al abrir", "AA": "acciones automáticas", "Launch": "lanzar programas",
               "EmbeddedFile": "ficheros adjuntos", "EmbeddedFiles": "ficheros adjuntos", "URI": "enlaces", "SubmitForm": "formularios que envían datos",
               "GoToR": "saltos a otro documento", "GoToE": "saltos a un adjunto", "ImportData": "importar datos", "RichMedia": "multimedia", "XFA": "formularios XFA"}
NOMBRE = re.compile(rb"/((?:[A-Za-z]|#[0-9A-Fa-f]{2})(?:[^\s/\[\]<>(){}%])*)")
FLUJO = re.compile(rb"(?<!end)stream(\r\n|\n|\r)")  # «endstream» también acaba en «stream» y un salto de línea: ese no abre nada
TOPE = 256 * 1024 ** 2  # un PDF mayor no se lee en memoria


def _decodificar(crudo):
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), crudo).decode("latin-1")


def _espacios(datos):
    """[(inicio, fin)] de los datos de cada flujo («stream» ... «endstream»): binario que no se mira como texto."""
    espacios = []
    for m in FLUJO.finditer(datos):
        fin = datos.find(b"endstream", m.end())
        if fin != -1:
            espacios.append((m.end(), fin))
    return espacios


def _fuera(espacios):
    """Una función posición -> True si no cae dentro de ningún flujo."""
    import bisect
    inicios = [a for a, _ in espacios]

    def fuera(pos):
        i = bisect.bisect_right(inicios, pos) - 1
        return i < 0 or pos >= espacios[i][1]
    return fuera


def _desactivar(texto, valida=lambda pos: True):
    """(texto con las claves activas desactivadas, {clave: cuántas}): mismo tamaño, solo cambia la primera letra de cada clave. valida(pos) dice qué posiciones
    se miran (lo de fuera de los flujos, en el fichero entero)."""
    nuevo, hechas = bytearray(texto), {}
    for m in NOMBRE.finditer(texto):
        if not valida(m.start()):
            continue
        clave = _decodificar(m.group(1))
        if clave not in ACTIVAS:
            continue
        i = m.start(1)
        if texto[i:i + 1] == b"#":  # la primera letra va escapada: se cambia el escape (#4A <-> #6A)
            letra = int(texto[i + 1:i + 3], 16) ^ 0x20
            nuevo[i + 1:i + 3] = f"{letra:02X}".encode()
        else:
            nuevo[i] ^= 0x20  # A <-> a
        hechas[clave] = hechas.get(clave, 0) + 1
    return bytes(nuevo), hechas


def _activas(texto, valida=lambda pos: True):
    return {c for c in (_decodificar(m.group(1)) for m in NOMBRE.finditer(texto) if valida(m.start())) if c in ACTIVAS}


def _flujos(datos):
    """[(inicio, fin, descomprimido)] de los flujos que se pueden descomprimir con zlib (FlateDecode)."""
    encontrados = []
    for m in FLUJO.finditer(datos):
        fin = datos.find(b"endstream", m.end())
        if fin == -1:
            continue
        lector = zlib.decompressobj()
        try:
            claro = lector.decompress(datos[m.end():fin], TOPE)
        except zlib.error:
            continue
        encontrados.append((m.end(), fin, claro))
    return encontrados


def desarmar(datos, nombre):
    """None si `datos` no es un PDF. Si lo es: (bytes desactivados, nombre, motivo), o (None, nombre, motivo) si no lleva nada activo o no se puede."""
    if b"%PDF-" not in datos[:1024]:
        return None
    if len(datos) > TOPE:
        return None, nombre, "PDF demasiado grande para leerlo en memoria"
    fuera = _fuera(_espacios(datos))
    visto, hechas = _desactivar(datos, fuera)  # lo que está a la vista, fuera de los flujos (dentro hay binario: casaría por azar)
    nuevo = bytearray(visto)
    sin_hueco = 0
    for inicio, fin, claro in _flujos(datos):
        if not _activas(claro):
            continue
        cambiado, dentro = _desactivar(claro)
        comprimido = min((zlib.compress(cambiado, nivel) for nivel in (9, 6)), key=len)
        hueco = datos[inicio:fin]
        # El flujo acaba en su último byte de datos o lleva un salto de línea antes de «endstream»: se respeta lo que hubiera detrás de lo comprimido
        if len(comprimido) > len(hueco):
            sin_hueco += 1
            continue
        nuevo[inicio:fin] = comprimido + b"\0" * (len(hueco) - len(comprimido))
        for clave, n in dentro.items():
            hechas[clave] = hechas.get(clave, 0) + n
    resultado = bytes(nuevo)
    if not hechas:
        return None, nombre, "PDF sin contenido activo que remAny reconozca" + (f"; {sin_hueco} flujos comprimidos con contenido activo que no se pueden reescribir en su sitio" if sin_hueco else "")
    # Segunda pasada: el mismo tamaño, y nada activo ni a la vista ni en los flujos que se reescribieron
    if len(resultado) != len(datos) or _activas(resultado, _fuera(_espacios(resultado))) or any(_activas(claro) for _, _, claro in _flujos(resultado)) and not sin_hueco:
        return None, nombre, "PDF que no se puede desarmar con garantías: tras desactivarlo aún se veía contenido activo"
    grupos = {}
    for clave, n in sorted(hechas.items()):
        grupos.setdefault(EN_PALABRAS.get(clave, clave), []).append(f"{clave} ×{n}")
    motivo = "PDF: desactivado en su sitio, sin borrar nada: " + ", ".join(f"{palabras} ({', '.join(claves)})" for palabras, claves in grupos.items())
    if "URI" in hechas:
        motivo += "; los enlaces ya no llevan a ningún sitio"
    if sin_hueco:
        motivo += f"; quedan {sin_hueco} flujos comprimidos con contenido activo que no se pueden reescribir en su sitio"
    return resultado, nombre, motivo
