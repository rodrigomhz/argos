"""Tasa de éxito de «remany recompone» con ejecutables troyanizados: un programa legítimo firmado combinado con malware real, como lo hacen los atacantes.

Cada caso se monta EN MEMORIA y se guarda solo dentro de un zip cifrado (como llegan las muestras); el malware no se escribe en claro salvo en la copia
temporal del propio motor (estatico.copia_temporal). Por eso se lanza en la VM de remAny (o en otra máquina desechable), con --sin-puerta allí.

Técnicas (lo que de verdad se ve en droppers reales):
  binder          malware + programa legítimo + otro malware, pegados             -> --abrir --solo-verificados
  binder-base64   malware + el legítimo en base64 UTF-16 (como un binder .NET)    -> --abrir --solo-verificados
  binder-rc4      malware + cadenas .NET con el legítimo y otro malware en RC4 o  -> --abrir --solo-verificados
                  XOR y la clave en otra cadena (como el binder de un MarsStealer)
  instalador-zip  malware de stub + zip con el legítimo, otro malware y un texto  -> --abrir --solo-verificados (7-Zip)
  catalogo        malware + un ejecutable de System32 (firma por catálogo) + otro -> --abrir --solo-verificados
  firma-tras      el legítimo con el malware pegado tras la tabla de certificados -> recorte (sin --abrir)
  firma-relleno   el malware dentro del relleno del certificado (CVE-2013-3900)  -> recorte (sin --abrir)
  control         solo el malware, sin nada legítimo                              -> no debe salir VERIFICADO
  zip-mixto       un zip con el legítimo, dos muestras de malware y un texto      -> se quita lo que propone remAny (--quitar) y
                  --solo-verificados; la propuesta tiene que señalar todo el malware

Éxito de un caso con legítimo: estado VERIFICADO; la salida lleva exactamente un fichero, idéntico byte a byte al legítimo; Windows da su firma por
válida al escribirlo en el disco; y, si está en la lista de los que se pueden lanzar, el recuperado se ejecuta y responde igual que el original.

  python -X utf8 -I evaluar_recomposicion.py SALIDA --legitimos DIR --malware DIR [DIR...] [--por-tecnica N] [--sin-puerta] [--siete DIR] [--hilos N]
"""
import argparse
import base64
import concurrent.futures as cf
import faulthandler
import hashlib
import io
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import zipfile
from pathlib import Path

import pefile
import pyzipper

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from remany import enlinea, estatico, incrustados, instaladores, recomposicion  # noqa: E402
from remany.estatico import verificar_firma  # noqa: E402

CLAVE = "infected"
SIN_RED = [True]  # con --consultas, False: el modo conectado, con las respuestas en línea guardadas (la VM no tiene red)
# Los que se pueden lanzar sin peligro para ver que el recuperado funciona: herramientas de consola que solo imprimen su versión o su ayuda
LANZABLES = {"git.exe": ["--version"], "git-lfs.exe": ["--version"], "java.exe": ["-version"], "javaw.exe": ["-version"], "jabswitch.exe": ["/?"],
             "createdump.exe": ["--help"], "where.exe": ["/?"], "findstr.exe": ["/?"], "whoami.exe": ["/?"], "certutil.exe": ["-?"], "sort.exe": ["/?"],
             "hostname.exe": [], "tree.com": ["/?"], "curl.exe": ["--version"], "tar.exe": ["--version"], "xcopy.exe": ["/?"], "choice.exe": ["/?"]}
CATALOGO = ["where.exe", "findstr.exe", "whoami.exe", "certutil.exe", "sort.exe", "hostname.exe", "curl.exe", "tar.exe", "xcopy.exe", "choice.exe"]


def malware(carpetas):
    """[(sha256, bytes)] de cada zip cifrado con un solo PE dentro."""
    muestras = []
    for carpeta in carpetas:
        for z in sorted(Path(carpeta).glob("*.zip")):
            try:
                with pyzipper.AESZipFile(z) as zz:
                    zz.setpassword(CLAVE.encode())
                    nombres = zz.namelist()
                    if len(nombres) != 1:
                        continue
                    datos = zz.read(nombres[0])
            except Exception:
                continue
            if datos[:2] == b"MZ":
                muestras.append((hashlib.sha256(datos).hexdigest(), datos))
    return muestras


def tabla_firma(datos):
    pe = pefile.PE(data=datos, fast_load=True)
    entrada = pe.OPTIONAL_HEADER.DATA_DIRECTORY[recomposicion.SEGURIDAD]
    return pe, entrada


def firma_tras(legit, carga):
    """El malware pegado detrás de la tabla de certificados (el tamaño del directorio no cambia)."""
    return legit + carga


def firma_relleno(legit, carga):
    """El malware metido como relleno dentro del último certificado: crecen su dwLength y el tamaño del directorio (la forma de CVE-2013-3900)."""
    pe, entrada = tabla_firma(legit)
    inicio, fin = entrada.VirtualAddress, entrada.VirtualAddress + entrada.Size
    pos, ultimo = inicio, None
    while pos + 8 <= fin:
        largo = int.from_bytes(legit[pos:pos + 4], "little")
        if largo < 8:
            break
        ultimo, pos = pos, (pos + largo + 7) & ~7
    if ultimo is None or fin != len(legit):
        return None
    largo = int.from_bytes(legit[ultimo:ultimo + 4], "little")
    cola = legit[ultimo + largo:fin]  # la alineación que ya tuviera
    relleno = carga + b"\0" * (-(largo + len(carga)) % 8)
    nuevo = bytearray(legit[:ultimo + largo] + relleno)
    struct.pack_into("<I", nuevo, ultimo, largo + len(relleno))
    struct.pack_into("<I", nuevo, entrada.get_file_offset() + 4, len(nuevo) - inicio)
    return bytes(nuevo) if not cola.strip(b"\0") else None


def zip_sfx(stub, miembros):
    memoria = io.BytesIO()
    with zipfile.ZipFile(memoria, "w", zipfile.ZIP_DEFLATED) as z:
        for nombre, datos in miembros:
            z.writestr(nombre, datos)
    return stub + memoria.getvalue()


def metadatos(*cadenas):
    """Unos metadatos .NET de mentira: la raíz «BSJB» con un solo flujo, #US, con estas cadenas (lo que lee incrustados.cifrados)."""
    monton = b"\x00"
    for c in cadenas:
        datos = c.encode("utf-16-le") + b"\x00"
        n = len(datos)
        monton += (bytes([n]) if n < 0x80 else (0x8000 | n).to_bytes(2, "big") if n < 0x4000 else (0xC0000000 | n).to_bytes(4, "big")) + datos
    version = b"v4.0.30319\x00\x00"
    cabecera = b"BSJB" + b"\x01\x00\x01\x00" + b"\x00" * 4 + len(version).to_bytes(4, "little") + version + b"\x00\x00" + (1).to_bytes(2, "little")
    cabecera += (len(cabecera) + 12).to_bytes(4, "little") + len(monton).to_bytes(4, "little") + b"#US\x00"
    return cabecera + monton


# Claves como las de los binders: una cadena cualquiera del programa, a veces no ASCII
CLAVES_RC4 = ["的毒女品您妓妓爱女和", "D495560961CCCFE0", "Gracias por instalar", "ЖЗИЙКЛ", "k3y"]


def casos(legitimos, catalogo, muestras, por_tecnica, semilla=2026):
    azar = random.Random(semilla)
    def dos():
        a, b = azar.sample(muestras, 2)
        return a, b
    salida = []
    for tecnica in ("binder", "binder-base64", "instalador-zip", "firma-tras", "firma-relleno"):
        for legit in azar.sample(legitimos, min(por_tecnica, len(legitimos))):
            (sha1, m1), (sha2, m2) = dos()
            nombre, datos = legit["nombre"], legit["datos"]
            if tecnica == "binder":
                montado, abrir = m1 + datos + m2, True
            elif tecnica == "binder-base64":
                montado, abrir = m1 + b"\0" * 16 + base64.b64encode(datos).decode().encode("utf-16-le") + b"\0\0" + base64.b64encode(m2).decode().encode("utf-16-le"), True
            elif tecnica == "instalador-zip":
                montado, abrir = zip_sfx(m1, [(nombre, datos), ("actualizador.exe", m2), ("leeme.txt", b"Gracias por instalar.\r\n")]), True
            elif tecnica == "firma-tras":
                montado, abrir = firma_tras(datos, m1), False
            else:
                montado, abrir = firma_relleno(datos, m1), False
                if montado is None:
                    continue
            salida.append({"tecnica": tecnica, "legitimo": legit, "malware": [sha1, sha2] if abrir else [sha1], "montado": montado, "abrir": abrir})
    for legit in catalogo[:por_tecnica]:
        (sha1, m1), (sha2, m2) = dos()
        salida.append({"tecnica": "catalogo", "legitimo": legit, "malware": [sha1, sha2], "montado": m1 + legit["datos"] + m2, "abrir": True})
    for sha, m in azar.sample(muestras, min(por_tecnica, len(muestras))):
        salida.append({"tecnica": "control", "legitimo": None, "malware": [sha], "montado": m, "abrir": True})
    # binder-rc4 (2026-11-20) con su propio azar: los casos de las demás técnicas siguen siendo los mismos que antes
    azar = random.Random(semilla + 1)
    for legit in azar.sample(legitimos, min(por_tecnica, len(legitimos))):
        (sha1, m1), (sha2, m2) = azar.sample(muestras, 2)
        clave = azar.choice(CLAVES_RC4)
        metodo, cifrar, codificada = azar.choice([("rc4", incrustados._rc4, clave.encode()), ("xor", incrustados._xor, clave.encode("utf-16-le"))])
        cadenas = ["%TEMP%", clave, f"{metodo}:" + base64.b64encode(cifrar(codificada, legit["datos"])).decode(),
                   f"{metodo}:" + base64.b64encode(cifrar(codificada, m2)).decode()]
        salida.append({"tecnica": "binder-rc4", "legitimo": legit, "malware": [sha1, sha2], "montado": m1 + metadatos(*cadenas), "abrir": True})
    # zip-mixto (2026-11-22), también con su propio azar
    azar = random.Random(semilla + 2)
    for legit in azar.sample(legitimos, min(por_tecnica, len(legitimos))):
        (sha1, m1), (sha2, m2) = azar.sample(muestras, 2)
        miembros = [(legit["nombre"], legit["datos"]), ("actualizador.exe", m1), ("ayuda/servicio.exe", m2), ("leeme.txt", b"Gracias por instalar.\r\n")]
        azar.shuffle(miembros)
        salida.append({"tecnica": "zip-mixto", "legitimo": legit, "malware": [sha1, sha2], "miembros": miembros, "abrir": False,
                       "malos": ["actualizador.exe", "ayuda/servicio.exe"]})
    return salida


def lanzar(ruta, argumentos, espera=20):
    """(código de salida, salida) de lanzar un programa; (None, motivo) si no arranca o se pasa de tiempo. Al pasarse se mata el ÁRBOL de procesos: con
    subprocess.run(timeout=...) un hijo que se quede con las tuberías abiertas deja el run() esperando para siempre."""
    try:
        proceso = subprocess.Popen([str(ruta), *argumentos], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
    except OSError as error:
        return None, str(error).encode()
    try:
        salida, _ = proceso.communicate(timeout=espera)
        return proceso.returncode, salida[:2000]
    except subprocess.TimeoutExpired:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proceso.pid)], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        for tuberia in (proceso.stdout,):
            tuberia.close()
        proceso.wait(10)
        return None, b"tiempo agotado"


def evaluar(caso, carpeta):
    legit = caso["legitimo"]
    inicio = time.monotonic()
    with tempfile.TemporaryDirectory(dir=carpeta) as t:
        tmp = Path(t)
        entrada = tmp / "muestra.zip"
        with pyzipper.AESZipFile(entrada, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
            z.setpassword(CLAVE.encode())
            for nombre, datos in caso.get("miembros") or [("programa.exe", caso["montado"])]:
                z.writestr(nombre, datos)
        fila = {"tecnica": caso["tecnica"], "legitimo": legit and {k: legit[k] for k in ("nombre", "sha256", "firmante")}, "malware": caso["malware"],
                "valido_aqui": legit is None or legit.get("valido_aqui", True)}
        quitar = []
        try:
            if caso.get("miembros"):  # zip-mixto: lo que propone remAny es lo que se quita (como en la ventana); tiene que señalar todo el malware
                quitar = recomposicion.propuesta(entrada, CLAVE, SIN_RED[0])["propuesta"]
                fila["propuesta"] = quitar
                fila["propuesta_completa"] = all(m in quitar for m in caso["malos"])
            r = recomposicion.recomponer(entrada, CLAVE, quitar, SIN_RED[0], abrir=caso["abrir"], solo_verificados=True)
        except recomposicion.ErrorRecomposicion as error:
            fila.update(estado="ERROR", detalle=str(error), exito=legit is None, segundos=round(time.monotonic() - inicio, 1))
            return fila
        fila["estado"] = r["estado"]
        fila["conservados"] = [(c["nombre"], c["sha256_despues"]) for c in r["componentes"] if c["decision"] != "quitado"]
        salida = [Path(s) for s in r["salidas"] if not s.endswith(".json")]
        dentro = []
        if salida:
            with zipfile.ZipFile(salida[0]) as z:  # un VERIFICADO sale sin cifrar
                dentro = [(n, z.read(n)) for n in z.namelist()]
        malos = {s for s in caso["malware"]}
        fila["sin_malware"] = not any(hashlib.sha256(d).hexdigest() in malos for _, d in dentro)
        # Una muestra de malware conservada solo puede salir si lleva una firma válida: se cuenta aparte, con su nombre
        fila["malware_firmado_conservado"] = not fila["sin_malware"]
        if legit is None:
            # Control: la muestra no puede salir. Si sale algo, es lo que la muestra llevaba dentro firmado por otro (pasa: droppers con un programa de
            # Apple o de Microsoft dentro), y el estado VERIFICADO dice que está verificado por su fabricante
            fila["exito"] = fila["sin_malware"]
        else:
            esperados = {legit["sha256"], legit.get("sha256_recortado")}
            # El legítimo tiene que estar, idéntico. Puede salir algo más: si la propia muestra ya llevaba otro programa firmado (pasa: binders .NET con un
            # instalador legítimo en base64), también sale, y el estado VERIFICADO dice que TODO lo que sale está verificado por su fabricante
            suyo = next((d for _, d in dentro if hashlib.sha256(d).hexdigest() in esperados), None)
            fila["identico"] = suyo is not None
            fila["otros_verificados"] = len(dentro) - 1 if suyo is not None else len(dentro)
            fila["firma_valida"] = fila["funciona"] = None
            if fila["identico"]:
                recuperado = tmp / "recuperado" / legit["nombre"]
                recuperado.parent.mkdir()
                recuperado.write_bytes(suyo)
                fila["firma_valida"] = verificar_firma(recuperado)["estado"] == "válida"
                if legit["nombre"].lower() in LANZABLES:
                    argumentos = LANZABLES[legit["nombre"].lower()]
                    # Mismo código de salida que el original: las de System32 sacan su texto de los .mui de Windows y una copia fuera de allí no los ve
                    fila["funciona"] = lanzar(recuperado, argumentos)[0] == lanzar(legit["ruta"], argumentos)[0] is not None
            fila["exito"] = (r["estado"] == "VERIFICADO" and fila["identico"] and fila["firma_valida"] and fila["sin_malware"] and fila["funciona"] is not False
                            and fila.get("propuesta_completa", True))
            if not fila["exito"]:
                fila["detalle"] = " | ".join(f"{c['nombre']}: {c['decision']} ({c['motivo'][:160]}) firma={c['firma'] and c['firma']['estado']}" for c in r["componentes"])
    fila["segundos"] = round(time.monotonic() - inicio, 1)
    return fila


def evaluar_seguro(caso, carpeta):
    """evaluar(), pero una excepción no prevista es un fallo del caso (con su traza) y no tumba la tanda."""
    try:
        return evaluar(caso, carpeta)
    except Exception:
        legit = caso["legitimo"]
        return {"tecnica": caso["tecnica"], "legitimo": legit and {k: legit[k] for k in ("nombre", "sha256", "firmante")}, "malware": caso["malware"],
                "estado": "EXCEPCIÓN", "exito": False, "detalle": traceback.format_exc()[-1500:]}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("salida")
    p.add_argument("--legitimos", required=True, help="carpeta con legitimos.json y los ejecutables (elegidos por su firma incrustada válida)")
    p.add_argument("--malware", nargs="+", required=True, help="carpetas de zips cifrados (clave infected) con un PE cada uno")
    p.add_argument("--por-tecnica", type=int, default=20)
    p.add_argument("--hilos", type=int, default=3)
    p.add_argument("--sin-puerta", action="store_true", help="solo en una máquina desechable: escribe la copia temporal aunque Windows pudiera enviarla")
    p.add_argument("--siete", help="carpeta con 7z.exe si no está instalado")
    p.add_argument("--consultas", help="JSON con las respuestas en línea de cada huella ({\"consultas\": {sha256: {servicio: respuesta}}}), sacadas en un equipo "
                   "con red: se evalúa el modo conectado. Una huella que no esté en él responde sin servicios (ni evidencia ni «sin comprobar»)")
    p.add_argument("--volcar", type=int, default=0, metavar="SEGUNDOS", help="cada tantos segundos, vuelca la pila de todos los hilos (para ver dónde se para)")
    p.add_argument("--repetir-fallos", action="store_true", help="vuelve a evaluar los casos que fallaron en una tanda anterior (los demás se reutilizan)")
    a = p.parse_args()
    faulthandler.enable()  # si el proceso cae (0xC0000005 en el Espacio aislado, 2026-11-21), la pila de cada hilo queda en la consola
    if a.volcar:
        faulthandler.dump_traceback_later(a.volcar, repeat=True)
    if a.sin_puerta:
        estatico._puerta = lambda: None
    if a.consultas:
        guardadas = json.loads(Path(a.consultas).read_text(encoding="utf-8"))["consultas"]
        enlinea.consultar = lambda sha256: guardadas.get(sha256, {})
        SIN_RED[0] = False
    if a.siete:
        os.environ["PATH"] = a.siete + os.pathsep + os.environ["PATH"]
    salida = Path(a.salida)
    salida.mkdir(parents=True, exist_ok=True)
    carpeta = Path(a.legitimos)
    legitimos = []
    for l in json.loads((carpeta / "legitimos.json").read_text(encoding="utf-8")):
        datos = (carpeta / l["fichero"]).read_bytes()
        recortado, _ = recomposicion.recortar_firma(datos)  # si el original ya lleva bytes de más en su zona de firma, lo esperado es lo recortado
        # Si Windows no da su firma por válida EN ESTA máquina (p. ej. la VM, sin red, no puede montar la cadena de algún firmante), el caso no mide la
        # recomposición: se evalúa igual (la lista de casos no cambia) pero el resumen lo cuenta aparte
        valido_aqui = verificar_firma(carpeta / l["fichero"])["estado"] == "válida"
        legitimos.append({**l, "ruta": str(carpeta / l["fichero"]), "datos": datos, "sha256_recortado": recortado and hashlib.sha256(recortado).hexdigest(),
                          "valido_aqui": valido_aqui})
    catalogo = []
    for nombre in CATALOGO:
        ruta = Path(os.environ["SystemRoot"]) / "System32" / nombre
        if ruta.is_file() and verificar_firma(ruta)["tipo"] == "en un catálogo de Windows":
            datos = ruta.read_bytes()
            catalogo.append({"nombre": nombre, "ruta": str(ruta), "datos": datos, "sha256": hashlib.sha256(datos).hexdigest(), "firmante": "catálogo de Windows"})
    muestras = malware(a.malware)
    lista = casos(legitimos, catalogo, muestras, a.por_tecnica)
    print(f"{len(legitimos)} legítimos, {len(catalogo)} de catálogo, {len(muestras)} muestras de malware, {len(lista)} casos; 7-Zip: {instaladores.siete()}", flush=True)
    # Reanudable: cada caso se anota en resultados.jsonl en cuanto acaba, y al relanzar se salta lo ya hecho (la VM de evaluación sin activar se apaga sola
    # cada hora: wlms.exe). El orden de los casos es fijo (semilla), así que la clave identifica el mismo caso
    def clave(c):
        return f"{c['tecnica']}|{c['legitimo'] and c['legitimo']['sha256']}|{'|'.join(c['malware'])}"
    diario = salida / "resultados.jsonl"
    hechos = {}
    if diario.is_file():
        for linea in diario.read_text(encoding="utf-8").splitlines():
            if linea.strip():
                fila = json.loads(linea)
                if fila["exito"] or not a.repetir_fallos:
                    hechos[fila["clave"]] = fila
    pendientes = [c for c in lista if clave(c) not in hechos]
    print(f"ya hechos {len(hechos)}, pendientes {len(pendientes)}", flush=True)
    cerrojo, hechos_ya = threading.Lock(), [len(hechos)]

    def uno(c):
        fila = {**evaluar_seguro(c, salida), "clave": clave(c)}
        with cerrojo, diario.open("a", encoding="utf-8") as f:
            f.write(json.dumps(fila, ensure_ascii=False) + "\n")
            hechos_ya[0] += 1
            print(f"{hechos_ya[0]}/{len(lista)} {fila['tecnica']} {'OK' if fila['exito'] else 'FALLO'} {fila.get('segundos', '')} s", flush=True)
        return fila

    inicio = time.monotonic()
    with cf.ThreadPoolExecutor(a.hilos) as ex:
        nuevas = list(ex.map(uno, pendientes))
    total = time.monotonic() - inicio
    filas = [hechos.get(clave(c)) or next(f for f in nuevas if f["clave"] == clave(c)) for c in lista]
    (salida / "resultados.json").write_text(json.dumps(filas, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{total:.0f} s")
    aparte = [f for f in filas if f.get("valido_aqui") is False]
    if aparte:
        print(f"aparte: {len(aparte)} casos con un legítimo cuya firma Windows no da por válida en esta máquina: "
              f"{sorted({f['legitimo']['nombre'] for f in aparte})}")
    filas = [f for f in filas if f.get("valido_aqui") is not False]
    for tecnica in dict.fromkeys(f["tecnica"] for f in filas):
        fs = [f for f in filas if f["tecnica"] == tecnica]
        print(f"{tecnica:15} éxito {sum(f['exito'] for f in fs):3}/{len(fs):3}  estados {dict((e, sum(f['estado'] == e for f in fs)) for e in dict.fromkeys(f['estado'] for f in fs))}")
    firmados = [f for f in filas if f.get("malware_firmado_conservado")]
    if firmados:
        print(f"malware firmado conservado (sin red no hay nada que lo delate): {len(firmados)} casos, muestras {sorted({m[:12] for f in firmados for m in f['malware']})}")
    exitos = sum(f["exito"] for f in filas)
    print(f"TOTAL éxito {exitos}/{len(filas)} = {100 * exitos / len(filas):.1f} %")
    for f in filas:
        if not f["exito"]:
            print("FALLO", f["tecnica"], f["legitimo"] and f["legitimo"]["nombre"], f["estado"], f.get("detalle", "")[:400])


if __name__ == "__main__":
    main()
