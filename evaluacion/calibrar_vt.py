"""Calibración de los umbrales de VirusTotal del veredicto (hito 7): VT-MALICIOSO (veredicto.VT_MALICIOSO motores o más) y VT-SOSPECHOSO (de VT_SOSPECHOSO a uno menos).

Pregunta a VirusTotal, con el mismo código que remAny (enlinea.virustotal: solo sale la huella), cuántos motores detectan cada una de las muestras de la
evaluación 7.3: las 100 de MalwareBazaar, los 100 .exe de System32 y los benignos variados de resultados-7.3-variados.json. Con eso cuenta, para cada umbral
de 1 a 15 motores, cuántos benignos se marcarían (falsas alarmas) y cuántas muestras de malware no.

La clave gratuita admite 4 consultas por minuto y 500 al día: va una cada ESPERA segundos y lo ya preguntado se guarda en CACHE (fuera del repositorio), así que
relanzarlo sigue por donde iba. Escribe calibracion-vt.json junto a sí: solo huellas y cuentas, sin rutas ni nombres de programas.
"""
import json
import os
import re
import sys
import time

from remany import DATOS, clave_de_api, enlinea, veredicto

CARPETA = os.path.join(DATOS, "evaluacion-7.3")
MUESTRAS = os.path.join(CARPETA, "muestras.json")
CACHE = os.path.join(CARPETA, "vt-cache.json")  # {sha256: {"estado", "detalle"}}
AQUI = os.path.dirname(os.path.abspath(__file__))
EVALUACION = os.path.join(AQUI, "resultados-7.3-variados.json")
SALIDA = os.path.join(AQUI, "calibracion-vt.json")
ESPERA = 15.5  # s entre consultas: 4 por minuto, con margen
REINTENTOS = 3  # tras un «límite» (HTTP 429), esperando un minuto cada vez
UMBRALES = range(1, 16)
MOTORES = re.compile(r"(\d+) de (\d+) motores")


def huellas():
    """{"malware": [...], "system32": [...], "variados": [...]}: las SHA-256 de cada grupo, en el orden de la evaluación."""
    import hashlib

    with open(MUESTRAS, encoding="utf-8") as f:
        malware = [m["sha256"] for m in json.load(f)["malware"]]
    with open(EVALUACION, encoding="utf-8") as f:
        evaluacion = json.load(f)
    system32 = []
    for fila in evaluacion["benignos"]:
        ruta = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", fila["nombre"])
        with open(ruta, "rb") as fichero:
            system32.append(hashlib.file_digest(fichero, "sha256").hexdigest())
    return {"malware": malware, "system32": system32, "variados": [fila["sha256"] for fila in evaluacion["benignos_variados"]]}


def preguntar(pendientes, cache, clave):
    """Pregunta a VirusTotal por cada huella pendiente, una cada ESPERA segundos, y guarda la caché tras cada respuesta."""
    for i, sha256 in enumerate(pendientes, 1):
        for intento in range(REINTENTOS + 1):
            try:
                respuesta = enlinea.virustotal(sha256, clave)
            except Exception as error:  # sin red, tiempo agotado...: como en enlinea._preguntar, nunca rompe la calibración
                respuesta = {"estado": "error", "detalle": enlinea._motivo(error)}
            if respuesta["estado"] not in ("límite", "error") or intento == REINTENTOS:
                break
            time.sleep(60)
        if respuesta["estado"] in ("límite", "error"):  # no se guarda: la siguiente vez se vuelve a preguntar
            print(f"  {i}/{len(pendientes)} {sha256[:12]}: {respuesta['estado']} ({respuesta['detalle']})", flush=True)
        else:
            cache[sha256] = respuesta
            with open(CACHE, "w", encoding="utf-8") as f:
                json.dump(cache, f)
            print(f"  {i}/{len(pendientes)} {sha256[:12]}: {respuesta['detalle']}", flush=True)
        time.sleep(ESPERA)


def detecciones(respuesta):
    """(los que lo detectan, los que lo analizaron), o None si VirusTotal no lo tiene o no dio cuentas."""
    cuadra = MOTORES.search(respuesta.get("detalle", "")) if respuesta else None
    return (int(cuadra[1]), int(cuadra[2])) if cuadra else None


def calcular(grupos, cache):
    filas = {grupo: [{"sha256": sha256, "cuenta": detecciones(cache.get(sha256))} for sha256 in lista] for grupo, lista in grupos.items()}
    con_datos = {grupo: [f["cuenta"][0] for f in lista if f["cuenta"]] for grupo, lista in filas.items()}
    benignos = con_datos["system32"] + con_datos["variados"]
    tabla = [{"umbral": u, "malware_detectado": sum(1 for d in con_datos["malware"] if d >= u), "benignos_marcados": sum(1 for d in benignos if d >= u),
              "system32_marcados": sum(1 for d in con_datos["system32"] if d >= u), "variados_marcados": sum(1 for d in con_datos["variados"] if d >= u)} for u in UMBRALES]
    return {
        "umbrales_actuales": {"VT_SOSPECHOSO": veredicto.VT_SOSPECHOSO, "VT_MALICIOSO": veredicto.VT_MALICIOSO},
        "con_datos": {grupo: len(lista) for grupo, lista in con_datos.items()},
        "sin_datos": {grupo: sum(1 for f in lista if not f["cuenta"]) for grupo, lista in filas.items()},
        "malware": {"minimo": min(con_datos["malware"], default=None), "mediana": sorted(con_datos["malware"])[len(con_datos["malware"]) // 2] if con_datos["malware"] else None},
        "benignos_maximo": max(benignos, default=None),
        "tabla": tabla,
        "muestras": filas,
    }


def main():
    clave = clave_de_api("REMANY_VT_KEY")
    if not clave:
        sys.exit("error: falta REMANY_VT_KEY")
    grupos = huellas()
    cache = {}
    if os.path.isfile(CACHE):
        with open(CACHE, encoding="utf-8") as f:
            cache = json.load(f)
    pendientes = [sha256 for lista in grupos.values() for sha256 in lista if sha256 not in cache]
    print(f"{sum(len(lista) for lista in grupos.values())} huellas; {len(pendientes)} por preguntar (~{len(pendientes) * ESPERA / 60:.0f} min)", flush=True)
    preguntar(list(dict.fromkeys(pendientes)), cache, clave)
    resultado = calcular(grupos, cache)
    with open(SALIDA, "w", encoding="utf-8") as f:
        json.dump(resultado, f, indent=2, ensure_ascii=False)
    print(json.dumps({k: v for k, v in resultado.items() if k != "muestras"}, indent=2, ensure_ascii=False))
    print(f"escrito {SALIDA}")


if __name__ == "__main__":
    main()
