"""Malware reciente en MalwareBazaar contra los umbrales de VirusTotal (hito 7).

Pide a MalwareBazaar las huellas de lo último recibido (get_recent, selector=100) y se queda solo con los ejecutables; no baja ningún fichero. Pregunta
a VirusTotal con el mismo código y la misma caché que calibrar_vt.py, y añade a calibracion-vt.json cuántos ejecutables recientes quedan por debajo de
VT_MALICIOSO (5) y de VT_SOSPECHOSO (2) motores. No cambia los umbrales: eso lo decide Calvo.
"""
import json
import os
import sys
import urllib.parse
from datetime import date

from remany import clave_de_api, enlinea

import calibrar_vt as base

URL = enlinea.URL_MALWAREBAZAAR
SELECTOR = 100


def recientes(clave):
    """Las huellas de los ejecutables de get_recent, sin repetir. Solo sale la huella: ni ficheros ni nombres."""
    codigo, datos = enlinea._pedir(URL, {"Auth-Key": clave}, urllib.parse.urlencode({"query": "get_recent", "selector": SELECTOR}).encode())
    if codigo != 200 or not isinstance(datos, dict) or datos.get("query_status") != "ok":
        que = datos.get("query_status") if isinstance(datos, dict) else None
        raise SystemExit(f"error: MalwareBazaar no devolvió get_recent (HTTP {codigo}{f', {que}' if que else ''})")
    vistos = {}
    for fila in datos.get("data") or []:
        if not isinstance(fila, dict) or fila.get("file_type", "").lower() != "exe":
            continue
        sha256 = fila.get("sha256_hash")
        if isinstance(sha256, str) and len(sha256) == 64:
            vistos.setdefault(sha256, {"sha256": sha256, "primera_vez": fila.get("first_seen")})
    return list(vistos.values())


def main():
    clave_mb = clave_de_api("REMANY_ABUSECH_KEY")
    if not clave_mb:
        sys.exit("error: falta REMANY_ABUSECH_KEY")
    clave_vt = clave_de_api("REMANY_VT_KEY")
    if not clave_vt:
        sys.exit("error: falta REMANY_VT_KEY")
    muestras = recientes(clave_mb)
    print(f"{len(muestras)} ejecutables recientes (selector={SELECTOR})", flush=True)
    cache = {}
    if os.path.isfile(base.CACHE):
        with open(base.CACHE, encoding="utf-8") as f:
            cache = json.load(f)
    pendientes = [m["sha256"] for m in muestras if m["sha256"] not in cache]
    print(f"{len(pendientes)} huellas por preguntar (~{len(pendientes) * base.ESPERA / 60:.0f} min)", flush=True)
    base.preguntar(list(dict.fromkeys(pendientes)), cache, clave_vt)
    filas = [{**m, "cuenta": base.detecciones(cache.get(m["sha256"]))} for m in muestras]
    con_datos = [f["cuenta"][0] for f in filas if f["cuenta"]]
    resumen = {
        "fecha": date.today().isoformat(),
        "fuente": "MalwareBazaar get_recent",
        "selector": SELECTOR,
        "filtro": "file_type == exe",
        "total": len(filas),
        "con_datos": len(con_datos),
        "sin_datos": len(filas) - len(con_datos),
        "por_debajo_de_5": sum(1 for d in con_datos if d < 5),
        "por_debajo_de_2": sum(1 for d in con_datos if d < 2),
        "minimo": min(con_datos, default=None),
        "mediana": sorted(con_datos)[len(con_datos) // 2] if con_datos else None,
        "tabla": [{"umbral": u, "detectado": sum(1 for d in con_datos if d >= u)} for u in base.UMBRALES],
        "muestras": filas,
    }
    with open(base.SALIDA, encoding="utf-8") as f:
        calibracion = json.load(f)
    calibracion["recientes"] = resumen
    with open(base.SALIDA, "w", encoding="utf-8", newline="\n") as f:
        json.dump(calibracion, f, indent=2, ensure_ascii=False)
    print(json.dumps({k: v for k, v in resumen.items() if k != "muestras"}, indent=2, ensure_ascii=False))
    print(f"escrito {base.SALIDA}")


if __name__ == "__main__":
    main()
