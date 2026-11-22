"""Banco de la recomposición de documentos de Office con muestras reales de MalwareBazaar (pruebas\\documentos, zips cifrados con «infected»).

Para cada documento: «remany recompone» (sin red) y, de la copia que sale (cifrada), se mira en memoria qué contenido activo queda: macros VBA, macros de
Excel 4.0, objetos OLE, controles ActiveX y relaciones EXTERNAS de las que se cargan solas (plantilla remota, marcos, subdocumentos, OLE vinculados,
vínculos externos de Excel). Un documento queda «limpio» si sale un paquete válido sin nada de eso; «con resto» si se quitó algo pero queda otra cosa;
«sin tocar» si remAny no lo desarma (los .doc/.xls de antes) o no encontró nada que quitar. Nunca se escribe un documento en claro en el disco.

  python -X utf8 evaluar_documentos.py SALIDA [--documentos DIR]
"""
import argparse
import io
import json
import re
import sys
import tempfile
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import pyzipper

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from remany import documentos, pdf, recomposicion  # noqa: E402

CLAVE = "infected"
# Relaciones externas que Office carga solo al abrir (los hipervínculos no: hace falta pulsarlos)
EXTERNAS_ACTIVAS = ("attachedtemplate", "frame", "subdocument", "oleobject", "externallinkpath", "externallink", "aFChunk".lower())
REL = re.compile(rb'<Relationship\b[^>]*>', re.I)


def activo_antiguo(datos):
    """Lo que de activo lleva un documento antiguo (fichero compuesto de OLE): macros u objetos incrustados con algo que no sean ceros. None si no se lee."""
    try:
        c = documentos._Compuesto(datos)
    except (ValueError, IndexError):
        return None
    hay = []
    for i, (nombre, tipo, *_resto) in enumerate(c.entradas):
        bajo = nombre.lower()
        clase = "macros VBA" if tipo == 1 and bajo in documentos.ALMACENES_MACROS else "objetos OLE" if tipo == 1 and bajo.startswith(documentos.ALMACENES_OBJETOS) else None
        if clase and any(b"".join(datos[a:b] for a, b in c.tramos(f)).strip(b"\0") for f in c.flujos_bajo(i)):
            hay.append(clase)
    presentacion, libro = documentos._flujo(c, documentos.PPT_FLUJO), documentos._flujo(c, documentos.XLS_FLUJO)
    if presentacion and documentos._ppt_objetos(presentacion[1]):
        hay.append("proyecto VBA u objetos en la presentación")
    if libro and documentos._xls_macros(libro[1])[0]:
        hay.append("macros de Excel 4.0")
    return sorted(set(hay))


def activo(datos):
    """Lo que de activo lleva un documento (moderno o antiguo): [clase]. None si no es un documento legible."""
    if datos[:8] == documentos.CFB:
        return activo_antiguo(datos)
    if b"%PDF-" in datos[:1024]:  # las claves activas, fuera de los flujos y dentro de los comprimidos
        a_la_vista = pdf._activas(datos, pdf._fuera(pdf._espacios(datos)))
        en_flujos = set().union(*(pdf._activas(claro) for _, _, claro in pdf._flujos(datos)))
        return sorted(f"PDF: {c}" for c in a_la_vista | en_flujos)
    try:
        z = zipfile.ZipFile(io.BytesIO(datos))
        nombres = z.namelist()
    except zipfile.BadZipFile:
        return None
    if "[Content_Types].xml" not in nombres:
        return None
    hay = []
    bajos = [n.lower() for n in nombres]
    if any(posixpath_nombre(n) in documentos.MACROS_NOMBRE for n in bajos):
        hay.append("macros VBA")
    # Una hoja de macros de Excel 4.0 cuenta si le queda alguna celda (remAny las vacía: la hoja se queda sin celdas); en .xlsb, siempre
    if any(("macrosheets/" in b or "/intlmacrosheets/" in b) and (not b.endswith(".xml") or re.search(rb"<(?:\w+:)?c\b", z.read(n))) for n, b in zip(nombres, bajos)):
        hay.append("macros de Excel 4.0")
    # Comprobación propia, sin el código de remAny: DDE en los campos de Word (todo el texto de las instrucciones de una parte junto), en las fórmulas y en los
    # vínculos de Excel, y acciones de PowerPoint que lanzan un programa
    for n, b in zip(nombres, bajos):
        if not b.endswith(".xml"):
            continue
        xml = z.read(n)
        instrucciones = b"".join(re.findall(rb"<(?:\w+:)?instrText\b[^>]*>(.*?)</(?:\w+:)?instrText>", xml, re.S)) + b" ".join(re.findall(rb"\binstr\s*=\s*\"([^\"]*)\"", xml))
        if (re.search(rb"\bdde(?:auto)?\b", instrucciones, re.I) or any(re.search(rb"[\w.]+\|", re.sub(rb'(?:"|&quot;).*?(?:"|&quot;)', b"", f)) for f in re.findall(rb"<(?:\w+:)?f\b[^>]*>(.*?)</", xml, re.S))
                or re.search(rb'ddeService="(?!remany-quitado")', xml)):
            hay.append("campos DDE")
        if re.search(rb"ppaction://(?:program|ole|macro)", xml, re.I):
            hay.append("acciones que lanzan un programa")
    # Un objeto OLE es cualquier parte bajo embeddings/ que sea un contenedor OLE de verdad, se llame como se llame (los del exploit del editor de ecuaciones
    # llevan nombres al azar), menos el contenedor vacío con que remAny los neutraliza
    if any("/embeddings/" in n.lower() and z.read(n)[:8] == bytes.fromhex("d0cf11e0a1b11ae1") and z.read(n) != documentos.OLE_VACIO for n in nombres):
        hay.append("objetos OLE")
    # Un ActiveX cuenta si alguna de sus definiciones (.xml) lleva una clase que no es la nula (con la nula no se crea ningún control)
    if any("/activex/" in n.lower() and n.lower().endswith(".xml") and re.search(rb'classid\s*=\s*["\']\{(?!0{8}-0{4}-0{4}-0{4}-0{12})', z.read(n), re.I) for n in nombres):
        hay.append("controles ActiveX")
    for n in nombres:
        if not n.endswith(".rels"):
            continue
        for rel in REL.findall(z.read(n)):
            tipo_rel = re.search(rb'Type="([^"]+)"', rel)
            if tipo_rel and tipo_rel.group(1).lower().endswith(b"/afchunk") and b"External" not in rel:
                destino = re.search(rb'Target="([^"]+)"', rel)
                carpeta, objetivo = n.rsplit("_rels/", 1)[0], destino.group(1).decode(errors="replace") if destino else ""
                parte = objetivo.lstrip("/") if objetivo.startswith("/") else (carpeta + objetivo).lstrip("/")  # absoluta (/word/x.rtf) o relativa a su carpeta
                if any(x.lower() == parte.lower() for x in nombres) and z.read(next(x for x in nombres if x.lower() == parte.lower())) not in documentos.VACIOS.values():
                    hay.append("documento importado (altChunk)")
            if (b'TargetMode="External"' in rel or b"TargetMode='External'" in rel) and documentos.DESVIADO.encode() not in rel:  # lo desviado ya no sale fuera
                tipo = re.search(rb'Type="([^"]+)"', rel)
                tramo = tipo.group(1).rsplit(b"/", 1)[-1].decode(errors="replace").lower() if tipo else ""
                if tramo in EXTERNAS_ACTIVAS:
                    hay.append(f"externo: {tramo}")
    return sorted(set(hay))


def posixpath_nombre(n):
    return n.rsplit("/", 1)[-1]


def evaluar(zip_muestra, tipo):
    with pyzipper.AESZipFile(zip_muestra) as z:
        z.setpassword(CLAVE.encode())
        nombre = z.namelist()[0]
        original = z.read(nombre)
    antes = activo(original)
    fila = {"sha256": zip_muestra.stem, "tipo": tipo, "antes": antes}
    inicio = time.monotonic()
    with tempfile.TemporaryDirectory() as t:
        try:
            r = recomposicion.recomponer(zip_muestra, CLAVE, [], True, carpeta=Path(t))
        except recomposicion.ErrorRecomposicion as error:
            fila.update(estado="ERROR", detalle=str(error)[:300], resultado="error")
            return fila
        fila["estado"] = r["estado"]
        fila["motivo"] = r["componentes"][0]["motivo"][:400] if r["componentes"] else ""
        despues = None
        salidas = [Path(s) for s in r["salidas"] if s.endswith(".zip")]
        if salidas:
            with pyzipper.AESZipFile(salidas[0]) as z:  # SIN VERIFICAR sale cifrado con la clave de la entrada
                z.setpassword(CLAVE.encode())
                n = z.namelist()
                fila["nombre_despues"] = n[0] if n else None
                despues = activo(z.read(n[0])) if n else None
    fila["despues"] = despues
    if antes is None:
        fila["resultado"] = "sin tocar (no es un documento moderno)"
    elif despues is None:
        fila["resultado"] = "sin salida" if not salidas else "salida ilegible"
    elif not despues:
        fila["resultado"] = "limpio" if antes else "sin nada activo"
    elif despues == antes:
        fila["resultado"] = "sin tocar (queda: " + ", ".join(despues) + ")"
    else:
        fila["resultado"] = "con resto: " + ", ".join(despues)
    fila["segundos"] = round(time.monotonic() - inicio, 1)
    return fila


def main():
    p = argparse.ArgumentParser()
    p.add_argument("salida")
    p.add_argument("--documentos", default=r"C:\Users\rodri\remany-datos\pruebas\documentos")
    a = p.parse_args()
    carpeta = Path(a.documentos)
    muestras = json.loads((carpeta / "muestras.json").read_text(encoding="utf-8"))
    filas = []
    for m in muestras:
        fila = evaluar(carpeta / m["zip"], m["tipo"])
        filas.append(fila)
        print(f"{len(filas)}/{len(muestras)} {m['tipo']:<5} {fila['resultado'][:70]:<70} antes={fila['antes']}", flush=True)
    Path(a.salida).mkdir(parents=True, exist_ok=True)
    json.dump(filas, open(Path(a.salida) / "resultados.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    por_tipo = defaultdict(Counter)
    for f in filas:
        por_tipo[f["tipo"]][f["resultado"].split(" (")[0].split(":")[0]] += 1
    for tipo, c in por_tipo.items():
        print(f"{tipo:<5} {dict(c)}")
    resto = Counter(x for f in filas for x in (f.get("despues") or []))
    print("lo que queda tras recomponer:", dict(resto))


if __name__ == "__main__":
    main()
