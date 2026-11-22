"""Prueba de la reconstrucción con IA de la rama B (2026-11-22), repetible: un programa firmado con algo cambiado DENTRO de su código, que la rama A no puede
recuperar, y la reconstrucción que propuso el agente siguiendo el prompt «reconstruir» del MCP. La firma del fabricante hace de juez: si la reconstrucción
la vuelve válida, es idéntica a lo que firmó; una equivocada la deja rota.

El caso: pageant.exe (PuTTY, firmado por Simon Tatham) con su dirección web cambiada en .rdata por un dominio .example (reservado: no existe), como haría un
troyano que desvía las actualizaciones; ningún código malicioso, solo esa cadena. El agente no usa el original: compara las URL del código (lo que cubre
el hash de la firma) con la web del fabricante que lleva el propio certificado y propone devolverla, con la misma longitud; si queda más de una candidata,
la firma decide (la que la vuelve válida).

  python -X utf8 prueba_reconstruccion_ia.py RUTA\\pageant.exe CARPETA   (pageant.exe firmado, de PuTTY 0.83; la carpeta, para el caso y lo reconstruido)
"""
import re
import sys
from pathlib import Path

import pefile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from remany import estatico, recomposicion  # noqa: E402

URL = re.compile(rb"https?://[A-Za-z0-9.\-]+(?:/[A-Za-z0-9./~_\-]*)?")
CAMBIADA = b"https://update.putty-secure.example/download/latest"


def reconstruir(datos):
    """La propuesta del agente: [(posición, URL del código, URL del fabricante)] y los bytes reconstruidos (None si no hay una única candidata)."""
    pe = pefile.PE(data=datos, fast_load=True)
    entrada = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    firma = datos[entrada.VirtualAddress:entrada.VirtualAddress + entrada.Size]
    en_codigo = [(m.start(), m.group()) for m in URL.finditer(datos[:entrada.VirtualAddress])]
    # De las URL del certificado, fuera la infraestructura de las CA (listas de revocación, certificados, OCSP): la web del fabricante es una página
    de_la_firma = {u for u in (m.group().rstrip(b"0") for m in URL.finditer(firma)) if not u.endswith((b".crl", b".crt", b".p7c")) and b"ocsp." not in u}
    propuestas = [(p, u, b) for p, u in en_codigo if not u.split(b"/")[2].endswith((b"microsoft.com", b"w3.org"))
                  for b in de_la_firma if len(b) == len(u) and b.split(b"/")[2] != u.split(b"/")[2]]
    if len(propuestas) != 1:
        return propuestas, None
    p, u, b = propuestas[0]
    return propuestas, datos[:p] + b + datos[p + len(u):]


def juez(datos, propuestas, carpeta):
    """Si hay varias candidatas, la firma decide: la que la vuelve válida (cada prueba se escribe y se comprueba con Windows). None si ninguna."""
    for p, u, b in propuestas:
        prueba = carpeta / "pageant-candidata.exe"
        prueba.write_bytes(datos[:p] + b + datos[p + len(u):])
        if estatico.verificar_firma(prueba)["estado"] == "válida":
            return prueba.read_bytes()
    return None


def main():
    original, carpeta = Path(sys.argv[1]), Path(sys.argv[2])
    datos = original.read_bytes()
    viejo = b"https://www.chiark.greenend.org.uk/~sgtatham/putty/"
    caso = carpeta / "pageant-cambiado.exe"
    caso.write_bytes(datos.replace(viejo, CAMBIADA, 1))
    print("caso:", estatico.verificar_firma(caso)["estado"], "|", recomposicion.propuesta(caso, None, True)["estado"])
    propuestas, reconstruido = reconstruir(caso.read_bytes())
    for p, u, b in propuestas:
        print(f"propuesta: en {hex(p)}, «{u.decode()}» → «{b.decode()}»")
    if reconstruido is None:
        reconstruido = juez(caso.read_bytes(), propuestas, carpeta)
    salida = carpeta / "pageant-reconstruido.exe"
    salida.write_bytes(reconstruido)
    r = recomposicion.propuesta(salida, None, True)
    bien = estatico.verificar_firma(salida)["estado"] == "válida" and r["componentes"][0]["verificado"] and reconstruido == datos
    mala = carpeta / "pageant-mal.exe"
    mala.write_bytes(caso.read_bytes().replace(CAMBIADA, viejo.replace(b"putty/", b"PuTTY/"), 1))
    control = estatico.verificar_firma(mala)["estado"] != "válida"
    print("reconstrucción:", estatico.verificar_firma(salida)["estado"], "| verificada:", r["componentes"][0]["verificado"], "| idéntica al original:", reconstruido == datos)
    print("control (una equivocada no valida):", control)
    print("ÉXITO" if bien and control else "FALLO")


if __name__ == "__main__":
    main()
