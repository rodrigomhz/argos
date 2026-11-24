"""Banco de la recomposición de contenedores (ISO, IMG, 7z, RAR) con muestras reales de MalwareBazaar (pruebas\\contenedores, zips cifrados con «infected»).

Para cada contenedor: «remany recompone --abrir --solo-verificados» (sin red). Se mira si 7-Zip lo abrió, cuántos ficheros sacó, cuántos se quedan y, sobre
todo, que nada de lo que sale lleve evidencias de malware (lo que sale es solo lo verificado por su fabricante). Un contenedor de malware puro debe salir
NO RECUPERABLE; si lleva un programa legítimo firmado (el que carga la DLL maliciosa), ese sale VERIFICADO. Nada se escribe en claro salvo lo VERIFICADO, que
se lee y se borra en el acto.

  python -X utf8 evaluar_contenedores.py SALIDA [--contenedores DIR]
"""
import argparse
import json
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from remany import estatico, recomposicion  # noqa: E402

CLAVE = "infected"


def evaluar(zip_muestra, tipo):
    fila = {"sha256": zip_muestra.stem, "tipo": tipo}
    inicio = time.monotonic()
    with tempfile.TemporaryDirectory() as t:
        try:
            r = recomposicion.recomponer(zip_muestra, CLAVE, [], True, abrir=True, solo_verificados=True, carpeta=Path(t))
        except recomposicion.AbrirNoAplica as error:
            fila.update(estado="NO SE ABRE", detalle=error.corto, resultado="no lo abre 7-Zip")
            return fila
        except recomposicion.ContenedorCifrado as error:  # con su propia contraseña: la ventana la pediría (--clave-contenedor); el banco no la tiene
            fila.update(estado="CIFRADO", detalle=str(error)[:300], resultado="falta su contraseña")
            return fila
        except recomposicion.ErrorRecomposicion as error:
            fila.update(estado="ERROR", detalle=str(error)[:300], resultado="error")
            return fila
    fila["estado"] = r["estado"]
    envoltorio = r["componentes"][0]["motivo"] if r["componentes"] else ""
    fila["contenedor"] = envoltorio[envoltorio.find("contenedor"):][:120] if "contenedor" in envoltorio else envoltorio[:120]
    fila["ficheros"] = len(r["componentes"]) - 1
    quedan = [c for c in r["componentes"] if c["decision"] != "quitado"]
    fila["quedan"] = [(c["nombre"], c.get("programa"), (c["firma"] or {}).get("firmante", "").split(",")[0]) for c in quedan]
    fila["con_evidencias_dentro"] = sum(1 for c in r["componentes"][1:] if c["evidencias"])
    fila["sale_malware"] = any(c["evidencias"] for c in quedan)  # nunca: lo que sale tiene que ser lo verificado
    fila["resultado"] = ("MAL: sale algo con evidencias" if fila["sale_malware"] else "legítimo recuperado" if r["estado"] == "VERIFICADO"
                         else "nada que salvar" if r["estado"] == "NO RECUPERABLE" else r["estado"].lower())
    fila["segundos"] = round(time.monotonic() - inicio, 1)
    return fila


def main():
    p = argparse.ArgumentParser()
    p.add_argument("salida")
    p.add_argument("--contenedores", default=r"C:\Users\rodri\remany-datos\pruebas\contenedores")
    p.add_argument("--sin-puerta", action="store_true", help="solo en una máquina desechable: escribe la copia temporal aunque Windows pudiera enviarla")
    a = p.parse_args()
    if a.sin_puerta:
        estatico._puerta = lambda: None
    carpeta = Path(a.contenedores)
    muestras = json.loads((carpeta / "muestras.json").read_text(encoding="utf-8"))
    filas = []
    for m in muestras:
        fila = evaluar(carpeta / m["zip"], m["tipo"])
        filas.append(fila)
        print(f"{len(filas)}/{len(muestras)} {m['tipo']:<4} {fila['resultado']:<28} ficheros={fila.get('ficheros')} quedan={fila.get('quedan')} {fila.get('detalle', '')[:90]}", flush=True)
    Path(a.salida).mkdir(parents=True, exist_ok=True)
    json.dump(filas, open(Path(a.salida) / "resultados.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    por_tipo = {}
    for f in filas:
        por_tipo.setdefault(f["tipo"], Counter())[f["resultado"]] += 1
    for tipo, c in por_tipo.items():
        print(f"{tipo:<4} {dict(c)}")
    print("sale malware en alguno:", sum(f.get("sale_malware", False) for f in filas))


if __name__ == "__main__":
    main()
