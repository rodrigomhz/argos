"""Evaluación 7.3 de Argos, opción 1: muestras de MalwareBazaar y benignos del propio Windows, solo capas en memoria.

No usa Defender, capa ni DIE (necesitan el fichero en disco); mide listas locales, YARA, EMBER2024 y el veredicto.
Las muestras se bajan como zip cifrado de MalwareBazaar (contraseña infected) a argos-datos/evaluacion-7.3/malware/,
fuera de Nextcloud; no se extraen ni se ejecutan: las lee el motor de Argos en memoria.
"""
import argparse
import io
import json
import os
import sys
import urllib.parse
from datetime import date

import pyzipper

from argos import analisis, veredicto

CARPETA = os.path.join(os.path.expanduser("~"), "argos-datos", "evaluacion-7.3")
MALWARE = os.path.join(CARPETA, "malware")
MUESTRAS = os.path.join(CARPETA, "muestras.json")
SALIDA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resultados-7.3.json")
API = "https://mb-api.abuse.ch/api/v1/"
FAMILIAS = ("RedLineStealer", "AsyncRAT", "QuasarRAT", "Vidar")
POR_FAMILIA = 25
PARTES = ("pe", "yara", "ember")  # lo único que se puede medir sin escribir la muestra en disco


def _pedir(query, clave, **datos):
    from argos.actualiza import abrir

    datos = urllib.parse.urlencode({"query": query, **datos}).encode()
    with abrir(API, "POST", 60, {"Auth-Key": clave}, datos) as r:
        return r.read()


def _json(respuesta, que):
    try:
        return json.loads(respuesta)
    except ValueError:
        raise SystemExit(f"error: la API de MalwareBazaar no devolvió JSON al {que}")


def descargar(limite=100):
    clave = os.environ.get("ARGOS_ABUSECH_KEY", "").strip()
    if not clave:
        raise SystemExit("error: falta ARGOS_ABUSECH_KEY")
    os.makedirs(MALWARE, exist_ok=True)
    elegidas, vistos = [], set()
    for familia in FAMILIAS:
        respuesta = _json(_pedir("get_siginfo", clave, signature=familia, limit="100"), f"buscar {familia}")
        filas = respuesta.get("data") if isinstance(respuesta.get("data"), list) else []
        for fila in filas:
            if fila.get("file_type") != "exe" or fila.get("sha256_hash") in vistos:
                continue
            if len([x for x in elegidas if x["familia"] == familia]) >= POR_FAMILIA:
                break
            vistos.add(fila["sha256_hash"])
            elegidas.append({"sha256": fila["sha256_hash"], "familia": familia, "primera_vez": fila.get("first_seen")})
        print(f"{familia}: {sum(1 for x in elegidas if x['familia'] == familia)} muestras", flush=True)
        if len(elegidas) >= limite:
            break
    elegidas = elegidas[:limite]
    for i, muestra in enumerate(elegidas, 1):
        destino = os.path.join(MALWARE, muestra["sha256"] + ".zip")
        if not os.path.isfile(destino):
            datos = _pedir("get_file", clave, sha256_hash=muestra["sha256"])
            try:
                with pyzipper.AESZipFile(io.BytesIO(datos)) as z:
                    z.setpassword(b"infected")
                    z.namelist()
            except Exception as error:  # el servicio devolvió un error o algo que no es su zip cifrado
                print(f"  {muestra['sha256'][:12]}: no se pudo bajar ({type(error).__name__})", flush=True)
                muestra["error"] = f"descarga: {type(error).__name__}"
                continue
            with open(destino, "wb") as f:
                f.write(datos)
        muestra["zip"] = destino
        print(f"  {i}/{len(elegidas)} {muestra['sha256'][:12]} ({muestra['familia']})", flush=True)
    os.makedirs(CARPETA, exist_ok=True)
    with open(MUESTRAS, "w", encoding="utf-8") as f:
        json.dump({"fecha": date.today().isoformat(), "malware": [x for x in elegidas if "zip" in x]}, f, indent=2)
    print(f"guardadas {len([x for x in elegidas if 'zip' in x])} muestras en {MALWARE}")
    return [x for x in elegidas if "zip" in x]


def _fila(informe):
    e = informe["estatico"]
    mb = bool(informe["identificacion"]["malwarebazaar"] and informe["identificacion"]["malwarebazaar"][0])
    yara = bool(e["yara"])
    ember = e["ember"].get("estado") == "ok" and e["ember"].get("puntuacion", 0) >= veredicto.EMBER_UMBRAL
    return {
        "mb": mb,
        "yara": yara,
        "ember": ember,
        "alguno": mb or yara or ember,
        "veredicto": informe["veredicto"]["veredicto"],
        "reglas": [r["id"] for r in informe["veredicto"]["reglas"]],
    }


def evaluar():
    with open(MUESTRAS, encoding="utf-8") as f:
        muestras = json.load(f)["malware"]
    filas_malware = []
    for muestra in muestras:
        try:
            informes = analisis.analizar(muestra["zip"], "infected", sin_red=True, partes=PARTES)
        except Exception as error:
            muestra["error"] = f"análisis: {type(error).__name__}"
            continue
        if not informes or informes[0]["estatico"]["pe"] is None:
            muestra["error"] = "no es un PE"
            continue
        filas_malware.append({**muestra, **_fila(informes[0])})

    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    benignos, filas_benignos = [], []
    for nombre in sorted(os.listdir(system32)):
        if len(benignos) >= len(filas_malware) or not nombre.lower().endswith(".exe"):
            continue
        ruta = os.path.join(system32, nombre)
        try:
            informes = analisis.analizar(ruta, None, sin_red=True, partes=PARTES)
        except Exception:
            continue
        if not informes or informes[0]["estatico"]["pe"] is None:
            continue
        benignos.append(ruta)
        filas_benignos.append({"nombre": nombre, **_fila(informes[0])})

    def resumen(filas):
        if not filas:
            return {}
        return {
            "n": len(filas),
            **{c: {"aciertos": sum(1 for f in filas if f[c]), "tasa": round(sum(1 for f in filas if f[c]) / len(filas), 4)} for c in ("mb", "yara", "ember", "alguno")},
            "veredictos": {v: sum(1 for f in filas if f["veredicto"] == v) for v in ("malicioso", "sospechoso", "sin indicios")},
        }

    resultado = {
        "fecha": date.today().isoformat(),
        "opcion": 1,
        "partes": list(PARTES),
        "umbral_ember": veredicto.EMBER_UMBRAL,
        "resumen": {"malware": resumen(filas_malware), "benignos": resumen(filas_benignos)},
        "malware": filas_malware,
        "benignos": filas_benignos,
    }
    with open(SALIDA, "w", encoding="utf-8") as f:
        json.dump(resultado, f, indent=2, ensure_ascii=False)
    print(json.dumps(resultado["resumen"], indent=2, ensure_ascii=False))
    print(f"escrito {SALIDA}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluación 7.3 de Argos (opción 1: capas en memoria)")
    parser.add_argument("etapa", nargs="?", choices=("descargar", "evaluar", "todo"), default="todo")
    parser.add_argument("--limite", type=int, default=100, help="muestras de malware a descargar (100 por defecto)")
    args = parser.parse_args()
    if args.etapa in ("descargar", "todo"):
        descargar(args.limite)
    if args.etapa in ("evaluar", "todo"):
        evaluar()
