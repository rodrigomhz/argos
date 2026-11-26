"""Banco de juegos (2026-11-25, Calvo: «probar el sistema con juegos, para que un usuario que se instala un juego de una web no tenga problemas viendo si hay
malware y quitándolo»): las muestras de MalwareBazaar con etiquetas de juegos (cracks, cheats, Roblox, Minecraft, Steam...; remany-datos\\pruebas\\juegos, zips
cifrados con «infected», con su muestras.json).

Para cada una, lo que haría quien se la baja:
1. Analizarla (el estático sin capa, que tarda minutos por ejecutable, y sin red): ¿remAny la da por maliciosa o sospechosa?
2. Proponer su recomposición con «Abrir el paquete» y aceptarla como la ventana (viene marcada), de las dos maneras: con «Solo lo verificado» (lo de serie: solo
   sale lo firmado por su fabricante) y sin él (lo que se haría con un juego, para conservar sus datos). Se mira el estado y si queda algo con evidencias o sin
   firma: todas son malware, así que lo que queda sin verificar es lo que el usuario se llevaría sin garantía.
Abrir un contenedor o un instalador escribe malware en claro: se corre en el Espacio aislado (--sin-puerta).

  python -X utf8 evaluar_juegos.py SALIDA [--juegos DIR] [--sin-puerta]
"""
import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from remany import analisis, estatico, recomposicion  # noqa: E402

CLAVE = "infected"
PARTES = tuple(p for p in analisis.PARTES_ESTATICAS if p != "capa")
NIVELES = ("sin indicios", "sospechoso", "malicioso")


def analizar(zip_muestra):
    try:
        informes = analisis.analizar(zip_muestra, CLAVE, sin_red=True, partes=PARTES)
    except analisis.ErrorAnalisis as error:
        return {"veredicto": "error", "detalle": str(error)[:200]}
    niveles = [i["veredicto"]["veredicto"] for i in informes]
    return {"veredicto": max(niveles, key=NIVELES.index) if niveles else "vacío", "ficheros": len(informes),
            "reglas": sorted({r["id"] for i in informes for r in i["veredicto"]["reglas"] if r["nivel"] in ("sospechoso", "malicioso")}),
            "defender": sorted({str(i["estatico"]["defender"].get("detalle")) for i in informes if (i["estatico"].get("defender") or {}).get("estado") == "DETECTADO"}),
            "yara": sorted({c[0] for i in informes for c in (i["estatico"].get("yara") or [])})}


def recomponer(zip_muestra, solo_verificados):
    """La propuesta, aceptada tal cual (lo que haría la ventana: viene marcada): propuesta() ya da lo que se quedaría y en qué estado, sin escribir la copia ni
    volver a medir (2026-11-26: un juego falso de 2.936 ficheros tardaba horas en cuatro pasadas). Si «Abrir el paquete» no aplica, sin abrir (como la ventana)."""
    for abrir in (True, False):
        try:
            r = recomposicion.propuesta(zip_muestra, CLAVE, True, abrir=abrir, solo_verificados=solo_verificados)
            break
        except recomposicion.AbrirNoAplica:
            continue
        except recomposicion.ErrorRecomposicion as error:
            return {"estado": "ERROR", "detalle": str(error)[:200]}
    quedan = [c for c in r["componentes"] if c["decision"] != "quitado"]
    # 2026-11-26: lo que se queda sin verificar, separado en código (lo que se ejecuta: tendría que ser 0 en un paquete con malware) y datos
    return {"estado": r["estado"], "abierto": abrir, "componentes": len(r["componentes"]), "quedan": len(quedan), "con_malware": bool(r.get("con_malware")),
            "quedan_con_evidencias": sum(bool(c["evidencias"]) for c in quedan), "quedan_sin_verificar": sum(not c["verificado"] for c in quedan),
            "quedan_codigo_sin_verificar": sum(not c["verificado"] and bool(c.get("codigo")) for c in quedan),
            "verificados": [(c["nombre"], c.get("programa"), ((c["firma"] or {}).get("firmante") or "").split(",")[0]) for c in quedan if c["verificado"]]}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("salida")
    p.add_argument("--juegos", default=r"C:\Users\rodri\remany-datos\pruebas\juegos")
    p.add_argument("--sin-puerta", action="store_true", help="solo en una máquina desechable: escribe la copia temporal aunque Windows pudiera enviarla")
    p.add_argument("--tipos", help="solo las muestras de estos tipos, separados por comas (jar,zip)")
    p.add_argument("--sin-recomponer", action="store_true", help="solo el análisis (para medir la detección; la recomposición de un jar grande tarda decenas de minutos)")
    a = p.parse_args()
    if a.sin_puerta:
        estatico._puerta = lambda: None
    carpeta = Path(a.juegos)
    muestras = [m for m in json.loads((carpeta / "muestras.json").read_text(encoding="utf-8")) if not a.tipos or m["tipo"] in a.tipos.split(",")]
    filas = []
    recompone = (lambda zip_muestra, solo_verificados: {}) if a.sin_recomponer else recomponer  # noqa: E731
    for m in muestras:
        inicio = time.monotonic()
        zip_muestra = carpeta / f"{m['sha256']}.zip"

        def fase(nombre, hacer):
            print(f"  {time.strftime('%H:%M:%S')} {m['sha256'][:12]} {nombre}...", flush=True)
            return hacer()
        fila = {"sha256": m["sha256"], "tipo": m["tipo"], "familia": m.get("familia"), "etiquetas": m.get("por"), "analisis": fase("análisis", lambda: analizar(zip_muestra)),
                "solo_verificados": fase("recomponer con «Solo lo verificado»", lambda: recompone(zip_muestra, True)),
                "juego": fase("recomponer sin él", lambda: recompone(zip_muestra, False))}
        fila["segundos"] = round(time.monotonic() - inicio, 1)
        filas.append(fila)
        print(f"{len(filas)}/{len(muestras)} {m['tipo']:<4} {fila['analisis']['veredicto']:<13} solo_verificados={fila['solo_verificados'].get('estado')} "
              f"juego={fila['juego'].get('estado')} (quedan sin verificar {fila['juego'].get('quedan_sin_verificar')}, código {fila['juego'].get('quedan_codigo_sin_verificar')}"
              f"{', con malware' if fila['juego'].get('con_malware') else ''}) {fila['segundos']} s", flush=True)
    Path(a.salida).mkdir(parents=True, exist_ok=True)
    json.dump(filas, open(Path(a.salida) / "resultados.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("análisis:", dict(Counter(f["analisis"]["veredicto"] for f in filas)))
    print("con «Solo lo verificado»:", dict(Counter(f["solo_verificados"].get("estado") for f in filas)))
    print("sin él (un juego):", dict(Counter(f["juego"].get("estado") for f in filas)))
    print("quedan con evidencias (tendría que ser 0):", sum(f["juego"].get("quedan_con_evidencias", 0) + f["solo_verificados"].get("quedan_con_evidencias", 0) for f in filas))
    print("queda código sin verificar (tendría que ser 0):", sum(f["juego"].get("quedan_codigo_sin_verificar", 0) for f in filas),
          "en", sum(1 for f in filas if f["juego"].get("quedan_codigo_sin_verificar")), "muestras; con «con_malware»:", sum(f["juego"].get("con_malware", False) for f in filas))


if __name__ == "__main__":
    main()
