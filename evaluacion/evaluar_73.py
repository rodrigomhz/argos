"""Evaluación 7.3 de remAny, opción 1: muestras de MalwareBazaar, benignos del propio Windows (System32) y benignos variados (los programas instalados,
firmados por editores que no son Microsoft), solo capas en memoria.

No usa Defender, capa ni DIE (necesitan el fichero en disco); mide listas locales, YARA, EMBER2024 y el veredicto. Como las muestras salen de MalwareBazaar,
su lista no cuenta de verdad: «alguno_sin_mb» es la detección sin ella.
Las muestras se bajan como zip cifrado de MalwareBazaar (contraseña infected) a remany-datos/evaluacion-7.3/malware/,
fuera de Nextcloud; no se extraen ni se ejecutan: las lee el motor de remAny en memoria.
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import urllib.parse
from datetime import date

import pyzipper

from remany import DATOS, analisis, clave_de_api, estatico, veredicto

CARPETA = os.path.join(DATOS, "evaluacion-7.3")
MALWARE = os.path.join(CARPETA, "malware")
MUESTRAS = os.path.join(CARPETA, "muestras.json")
# resultados-7.3.json es el registro de la primera vez (24-10-2026, sin benignos variados): no se pisa
SALIDA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resultados-7.3-variados.json")
API = "https://mb-api.abuse.ch/api/v1/"
FAMILIAS = ("RedLineStealer", "AsyncRAT", "QuasarRAT", "Vidar")
POR_FAMILIA = 25
PARTES = ("pe", "yara", "ember")  # lo único que se puede medir sin escribir la muestra en disco
# Benignos variados (lo que pide el hito 7, no solo Microsoft): ejecutables de los programas instalados con firma Authenticode VÁLIDA de un editor que no sea
# Microsoft (los de Microsoft ya los cubre System32), como mucho POR_PROGRAMA de cada programa (la carpeta de primer nivel) para que ninguno pese más
PROGRAMAS = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"), os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")]
POR_PROGRAMA = 2
PRUEBAS_POR_PROGRAMA = 8  # ejecutables que se prueban como mucho en cada programa buscando firmados (cada firma es un PowerShell, ~1 s)
TOPE_TAMANO = 100 * 1024 * 1024  # bytes: los más grandes no se leen enteros en memoria
VARIADOS = os.path.join(CARPETA, "benignos-variados.json")  # con rutas y editores: fuera del repositorio, porque dice qué hay instalado en este equipo


def _pedir(query, clave, **datos):
    from remany.actualiza import abrir

    datos = urllib.parse.urlencode({"query": query, **datos}).encode()
    with abrir(API, "POST", 60, {"Auth-Key": clave}, datos) as r:
        return r.read()


def _json(respuesta, que):
    try:
        return json.loads(respuesta)
    except ValueError:
        raise SystemExit(f"error: la API de MalwareBazaar no devolvió JSON al {que}")


def descargar(limite=100):
    clave = clave_de_api("REMANY_ABUSECH_KEY")
    if not clave:
        raise SystemExit("error: falta REMANY_ABUSECH_KEY")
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
        "alguno_sin_mb": yara or ember,  # lo que mide de verdad con muestras sacadas de MalwareBazaar: su lista las conoce por eso
        "veredicto": informe["veredicto"]["veredicto"],
        "reglas": [r["id"] for r in informe["veredicto"]["reglas"]],
    }


def benignos_variados(limite):
    """Hasta `limite` ejecutables de programas instalados, firmados por editores que no son Microsoft: [{"ruta", "programa", "editor", "sha256"}], sin repetir
    huella, por orden de carpeta (reproducible en el mismo equipo). Solo lee: ni ejecuta ni cambia nada."""
    elegidos, huellas = [], set()
    for raiz in [r for r in PROGRAMAS if r and os.path.isdir(r)]:
        for programa in sorted(os.listdir(raiz), key=str.lower):
            carpeta = os.path.join(raiz, programa)
            if not os.path.isdir(carpeta):
                continue
            exes = sorted(os.path.join(d, n) for d, _, ficheros in os.walk(carpeta, onerror=lambda error: None) for n in ficheros if n.lower().endswith(".exe"))
            del_programa = 0
            for ruta in exes[:PRUEBAS_POR_PROGRAMA]:
                if len(elegidos) >= limite or del_programa >= POR_PROGRAMA:
                    break
                try:
                    if os.path.getsize(ruta) > TOPE_TAMANO:
                        continue
                    firma = estatico.verificar_firma(ruta)
                    with open(ruta, "rb") as f:
                        huella = hashlib.file_digest(f, "sha256").hexdigest()
                except (OSError, ValueError, subprocess.CalledProcessError):
                    continue
                editor = estatico.nombre_firmante(firma)
                if firma["estado"] != "válida" or not editor or "microsoft" in editor.lower() or huella in huellas:
                    continue
                huellas.add(huella)
                elegidos.append({"ruta": ruta, "programa": programa, "editor": editor, "sha256": huella})
                del_programa += 1
            if len(elegidos) >= limite:
                return elegidos
    return elegidos


def evaluar(variados=100):
    with open(MUESTRAS, encoding="utf-8") as f:
        muestras = json.load(f)["malware"]
    filas_malware = []
    for muestra in muestras:
        # Por la huella y no por la ruta guardada: la carpeta de datos se llamaba argos-datos hasta el 27-10 (con la ruta vieja no se encontraba ninguna).
        # Y sin la ruta en los resultados, que van al repositorio
        zip_muestra = os.path.join(MALWARE, muestra["sha256"] + ".zip")
        muestra = {clave: valor for clave, valor in muestra.items() if clave != "zip"}
        try:
            informes = analisis.analizar(zip_muestra, "infected", sin_red=True, partes=PARTES)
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

    filas_variados, detalle = [], []
    for elegido in benignos_variados(variados):
        try:
            informes = analisis.analizar(elegido["ruta"], None, sin_red=True, partes=PARTES)
        except Exception:
            continue
        if not informes or informes[0]["estatico"]["pe"] is None:
            continue
        fila = _fila(informes[0])
        filas_variados.append({"sha256": elegido["sha256"], **fila})  # sin ruta, programa ni editor: esto va al repositorio
        detalle.append({**elegido, **fila})
    with open(VARIADOS, "w", encoding="utf-8") as f:
        json.dump({"fecha": date.today().isoformat(), "benignos": detalle}, f, indent=2, ensure_ascii=False)

    def resumen(filas):
        if not filas:
            return {}
        return {
            "n": len(filas),
            **{c: {"aciertos": sum(1 for f in filas if f[c]), "tasa": round(sum(1 for f in filas if f[c]) / len(filas), 4)} for c in ("mb", "yara", "ember", "alguno", "alguno_sin_mb")},
            "veredictos": {v: sum(1 for f in filas if f["veredicto"] == v) for v in ("malicioso", "sospechoso", "sin indicios")},
        }

    resultado = {
        "fecha": date.today().isoformat(),
        "opcion": 1,
        "partes": list(PARTES),
        "umbral_ember": veredicto.EMBER_UMBRAL,
        "resumen": {"malware": resumen(filas_malware), "benignos": resumen(filas_benignos), "benignos_variados": {
            **resumen(filas_variados), "programas": len({d["programa"] for d in detalle}), "editores": len({d["editor"] for d in detalle})}},
        "malware": filas_malware,
        "benignos": filas_benignos,
        "benignos_variados": filas_variados,
    }
    with open(SALIDA, "w", encoding="utf-8") as f:
        json.dump(resultado, f, indent=2, ensure_ascii=False)
    print(json.dumps(resultado["resumen"], indent=2, ensure_ascii=False))
    print(f"escrito {SALIDA}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluación 7.3 de remAny (opción 1: capas en memoria)")
    parser.add_argument("etapa", nargs="?", choices=("descargar", "evaluar", "todo"), default="todo")
    parser.add_argument("--limite", type=int, default=100, help="muestras de malware a descargar (100 por defecto)")
    parser.add_argument("--variados", type=int, default=100, help="benignos variados de los programas instalados (100 por defecto)")
    args = parser.parse_args()
    if args.etapa in ("descargar", "todo"):
        descargar(args.limite)
    if args.etapa in ("evaluar", "todo"):
        evaluar(args.variados)
