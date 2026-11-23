# Se lanza con: python tests/test_pdf.py (PDF inofensivos escritos aquí, en memoria; no usa la red ni tu remany-datos)
import zlib

from remany import pdf


def documento(*objetos, flujos=()):
    """Un PDF mínimo: los objetos de texto y, detrás, los flujos (bytes ya codificados), cada uno en su objeto."""
    cuerpo = b"%PDF-1.7\n"
    for n, o in enumerate(objetos, 1):
        cuerpo += f"{n} 0 obj\n".encode() + o + b"\nendobj\n"
    for n, f in enumerate(flujos, len(objetos) + 1):
        cuerpo += f"{n} 0 obj\n<< /Length {len(f)} /Filter /FlateDecode >>\nstream\n".encode() + f + b"\nendstream\nendobj\n"
    return cuerpo + b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"


# 1. Lo que no es un PDF: None. Un PDF sin nada activo: no se toca
assert pdf.desarmar(b"hola", "x.txt") is None
limpio = documento(b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [] /Count 0 >>")
assert pdf.desarmar(limpio, "x.pdf") == (None, "x.pdf", "PDF sin contenido activo que remAny reconozca")

# 2. A la vista: una acción al abrir con JavaScript, un enlace y un lanzar programa. Se desactivan en su sitio (misma longitud, solo cambia una letra)
activo = documento(b"<< /Type /Catalog /OpenAction 2 0 R /AA << /O 3 0 R >> >>", b"<< /S /JavaScript /JS (app.alert(1)) >>",
                   b"<< /S /Launch /F (calc.exe) >>", b"<< /Type /Annot /A << /S /URI /URI (https://203.0.113.9/x) >> >>")
desarmado, nombre, motivo = pdf.desarmar(activo, "factura.pdf")
assert nombre == "factura.pdf" and len(desarmado) == len(activo), motivo
assert sum(a != b for a, b in zip(activo, desarmado)) == 7, "una letra por cada clave (OpenAction, AA, JavaScript, JS, Launch, URI ×2) y nada más"
assert b"/oPENACTION" not in desarmado and b"/openAction" in desarmado and b"/uRI" in desarmado and b"/jS" in desarmado and b"/launch" in desarmado
assert not pdf._activas(desarmado), pdf._activas(desarmado)
assert motivo == ("PDF: desactivado en su sitio, sin borrar nada: acciones automáticas (AA ×1), código JavaScript (JS ×1, JavaScript ×1), lanzar programas (Launch ×1), "
                  "acción al abrir (OpenAction ×1), enlaces (URI ×2); los enlaces ya no llevan a ningún sitio"), motivo
assert pdf.desarmar(desarmado, "factura.pdf")[0] is None, "lo ya desarmado no se vuelve a tocar"

# 3. Una clave escrita con escapes (/J#61vaScript es /JavaScript): se cambia su primera letra, también si es el escape (#4A -> #6A)
escapado = documento(b"<< /S /J#61vaScript /#4AS (x) >>")
desarmado, _, motivo = pdf.desarmar(escapado, "x.pdf")
assert b"/j#61vaScript" in desarmado and b"/#6AS" in desarmado and len(desarmado) == len(escapado) and not pdf._activas(desarmado), (desarmado, motivo)

# 4. Dentro de un flujo comprimido (un flujo de objetos): se descomprime, se cambia y se vuelve a comprimir en el mismo hueco (lo que sobra, ceros)
objetos = b"<< /S /JavaScript /JS (app.launchURL('https://203.0.113.9')) >> " * 3
hueco = zlib.compress(objetos, 1) + b"\0" * 40  # comprimido flojo y con sitio: el nuevo cabe
comprimido = documento(b"<< /Type /Catalog >>", flujos=[hueco])
desarmado, _, motivo = pdf.desarmar(comprimido, "x.pdf")
assert len(desarmado) == len(comprimido) and "JavaScript ×3" in motivo, motivo
assert not any(pdf._activas(claro) for _, _, claro in pdf._flujos(desarmado)), "lo de dentro del flujo, desactivado"
# Un flujo binario que por azar lleva «/JS» no se toca a la vista (solo se mira descomprimido)
binario = documento(b"<< /Type /Catalog >>", flujos=[b"\x00\x01/JS\x02\x03 no es zlib"])
assert pdf.desarmar(binario, "x.pdf")[0] is None
print("OK")
