"""Tasa de éxito de la rama B, «remany recompone --ejecutar»: droppers que solo sueltan el programa legítimo AL EJECUTARSE (la rama A no ve nada dentro).

Cada caso es un .cmd que lleva en base64 un programa legítimo firmado y una muestra de malware real y, al ejecutarse en la máquina aislada, los escribe en
%TEMP% (PowerShell parte el fichero y certutil decodifica cada trozo). Va en un zip cifrado, como las muestras; el malware nunca se escribe en claro en este
equipo: solo dentro de la máquina aislada, que se tira al acabar. Los controles llevan solo malware.

Éxito de un caso con legítimo: VERIFICADO, la salida lleva exactamente el legítimo, idéntico byte a byte, y nada del malware. Éxito de un control: no sale
nada verificado. Se lanza desde el anfitrión (necesita la VM o el Espacio aislado); con --maquinas vm sandbox corren dos casos a la vez, uno en cada una.

  python -X utf8 evaluar_ramab.py SALIDA --legitimos DIR --malware DIR [DIR...] [--casos N] [--controles N] [--maquinas vm sandbox]
"""
import argparse
import base64
import hashlib
import json
import queue
import random
import sys
import threading
import time
import traceback
import zipfile
from pathlib import Path

import pyzipper

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from remany import recomposicion  # noqa: E402

from evaluar_recomposicion import CLAVE, malware  # noqa: E402

TOPE_LEGITIMO = 8 * 1024 ** 2  # un .cmd de más se hace lento de partir en la máquina aislada


def _bloque(datos, marca):
    b = base64.b64encode(datos).decode()
    return f"-----BEGIN {marca}-----\r\n" + "\r\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + f"\r\n-----END {marca}-----\r\n"


def dropper(piezas):
    """El .cmd que, al ejecutarse, escribe cada (nombre, bytes) de `piezas` en %TEMP%\\instalador-N. Los nombres solo llevan letras, números, punto y guion."""
    marcas = [f"PIEZA{i}" for i in range(len(piezas))]
    lista = ",".join(f"'{m}'" for m in marcas)
    orden = ("@echo off\r\nset D=%TEMP%\\instalador-%RANDOM%\r\nmkdir \"%D%\"\r\n"
             "powershell -NoProfile -Command \"$t = Get-Content -Raw '%~f0'; foreach ($m in " + lista + ") { $i = $t.IndexOf('-----BEGIN ' + $m); "
             "$f = $t.IndexOf('-----END ' + $m); Set-Content -Encoding ascii -Path ($env:D + '\\' + $m + '.txt') -Value $t.Substring($i, $f - $i + 14 + $m.Length) }\"\r\n")
    for marca, (nombre, _) in zip(marcas, piezas):
        orden += f"certutil -f -decode \"%D%\\{marca}.txt\" \"%D%\\{nombre}\" > nul\r\n"
    orden += "del \"%D%\\*.txt\"\r\nexit /b 0\r\n"
    return (orden + "".join(_bloque(datos, marca) for marca, (_, datos) in zip(marcas, piezas))).encode("ascii")


def casos(legitimos, muestras, n_casos, n_controles, semilla=2026):
    azar = random.Random(semilla)
    salida = []
    for legit in azar.sample(legitimos, min(n_casos, len(legitimos))):
        sha, m = azar.choice(muestras)
        piezas = [(legit["nombre"], legit["datos"]), ("actualizador.exe", m)]
        azar.shuffle(piezas)
        salida.append({"tecnica": "dropper-cmd", "legitimo": legit, "malware": [sha], "piezas": piezas})
    for sha, m in azar.sample(muestras, min(n_controles, len(muestras))):
        salida.append({"tecnica": "control", "legitimo": None, "malware": [sha], "piezas": [("actualizador.exe", m)]})
    return salida


def clave(caso):
    return f"{caso['tecnica']}|{caso['legitimo'] and caso['legitimo']['sha256']}|{'|'.join(caso['malware'])}"


def evaluar(caso, carpeta, maquina):
    carpeta.mkdir(parents=True, exist_ok=True)
    entrada = carpeta / "dropper.zip"
    with pyzipper.AESZipFile(entrada, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(CLAVE.encode())
        z.writestr("dropper.cmd", dropper(caso["piezas"]))
    inicio = time.monotonic()
    fila = {"clave": clave(caso), "tecnica": caso["tecnica"], "legitimo": caso["legitimo"] and caso["legitimo"]["nombre"], "maquina": maquina}
    try:
        r = recomposicion.recomponer(entrada, CLAVE, [], True, ejecutar=maquina, solo_verificados=True, carpeta=carpeta)
        fila["estado"] = r["estado"]
        conservados = [c for c in r["componentes"] if c["decision"] != "quitado"]
        fila["conservados"] = [(c["nombre"], c["sha256_despues"]) for c in conservados]
        fila["soltados"] = sum(1 for c in r["componentes"] if c["nombre"].startswith("soltado-"))
        salidas = list(carpeta.glob("dropper-recompuesto.zip"))
        en_salida = []
        if salidas and r["estado"] == "VERIFICADO":  # lo VERIFICADO va sin cifrar: se lee y se borra
            with zipfile.ZipFile(salidas[0]) as z:
                en_salida = [hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist()]
        fila["sin_malware"] = not set(caso["malware"]) & {s for _, s in fila["conservados"]}
        if caso["legitimo"]:
            fila["exito"] = r["estado"] == "VERIFICADO" and en_salida == [caso["legitimo"]["sha256"]] and fila["sin_malware"]
        else:
            fila["exito"] = r["estado"] != "VERIFICADO" and fila["sin_malware"]
    except Exception:
        fila.update(estado="EXCEPCIÓN", exito=False, detalle=traceback.format_exc()[-1500:])
    finally:
        for f in carpeta.iterdir():  # ni el zip del caso ni las salidas se quedan: lo que importa va en la fila
            f.unlink()
    fila["segundos"] = round(time.monotonic() - inicio, 1)
    return fila


def main():
    p = argparse.ArgumentParser()
    p.add_argument("salida")
    p.add_argument("--legitimos", required=True)
    p.add_argument("--malware", nargs="+", required=True)
    p.add_argument("--casos", type=int, default=12)
    p.add_argument("--controles", type=int, default=4)
    p.add_argument("--maquinas", nargs="+", choices=("vm", "sandbox"), default=["vm"])
    a = p.parse_args()
    salida = Path(a.salida)
    salida.mkdir(parents=True, exist_ok=True)
    carpeta = Path(a.legitimos)
    legitimos = []
    for l in json.loads((carpeta / "legitimos.json").read_text(encoding="utf-8")):
        datos = (carpeta / l["fichero"]).read_bytes()
        if len(datos) <= TOPE_LEGITIMO and all(c.isalnum() or c in "._-" for c in l["nombre"]):
            legitimos.append({**l, "datos": datos})
    lista = casos(legitimos, malware(a.malware), a.casos, a.controles)
    diario = salida / "resultados.jsonl"
    hechos = {}
    if diario.is_file():
        for linea in diario.read_text(encoding="utf-8").splitlines():
            if linea.strip():
                fila = json.loads(linea)
                hechos[fila["clave"]] = fila
    pendientes = queue.Queue()
    for c in lista:
        if clave(c) not in hechos:
            pendientes.put(c)
    print(f"{len(legitimos)} legítimos, {len(lista)} casos; ya hechos {len(hechos)}, pendientes {pendientes.qsize()}; máquinas: {', '.join(a.maquinas)}", flush=True)
    cerrojo = threading.Lock()

    def trabajar(maquina):
        while True:
            try:
                caso = pendientes.get_nowait()
            except queue.Empty:
                return
            fila = evaluar(caso, salida / f"caso-{maquina}", maquina)
            with cerrojo:
                hechos[fila["clave"]] = fila
                with diario.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(fila, ensure_ascii=False) + "\n")
                print(f"{len(hechos)}/{len(lista)} {fila['tecnica']} {fila['legitimo'] or '-'} {'OK' if fila['exito'] else 'FALLO'} {fila['estado']} "
                      f"({maquina}, {fila['segundos']} s)", flush=True)

    hilos = [threading.Thread(target=trabajar, args=(m,)) for m in a.maquinas]
    for h in hilos:
        h.start()
    for h in hilos:
        h.join()
    filas = [hechos[clave(c)] for c in lista if clave(c) in hechos]
    for tecnica in ("dropper-cmd", "control"):
        de = [f for f in filas if f["tecnica"] == tecnica]
        print(f"{tecnica:<12} éxito {sum(f['exito'] for f in de):>3}/{len(de):>3}")
    print(f"TOTAL éxito {sum(f['exito'] for f in filas)}/{len(filas)}")
    for f in filas:
        if not f["exito"]:
            print(f"FALLO {f['tecnica']} {f['legitimo']} {f['estado']} {f.get('conservados')} {f.get('detalle', '')[-300:]}")
    json.dump(filas, open(salida / "resultados.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
