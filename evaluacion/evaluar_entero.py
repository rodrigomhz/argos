"""Hito 7, opción 2: remAny entero sobre las muestras de evaluar_73.py (sus 100 de malware y los primeros .exe de System32).

    python evaluar_entero.py estatico [--n 100]       el estático entero en un Espacio aislado nuevo, sin red: cada muestra se saca del zip a su disco
                                                      (firma y DIE la necesitan en disco; capa, también). Ahí dentro no hay Defender: sale «no disponible»
    python evaluar_entero.py anfitrion [--n 100]      los .exe de System32 en este equipo (no son malware: aquí sí hay Defender)
    python evaluar_entero.py sinfirma [--n 100]       legítimos SIN firma de los programas instalados, en este equipo (benignos-sin-firma.json)
    python evaluar_entero.py dinamico [--por-familia 5] [--motor capesolo]  el dinámico en la VM («remany vm crear»), sin red, de N muestras de cada
                                                      familia; con CAPEsolo, a dinamico-capesolo\\ y con la rama hito-6-capesolo en PYTHONPATH
    python evaluar_entero.py evasivos [--n 136]       (2026-11-23) el estático entero, igual que «estatico», del malware EVASIVO: el de 2024-2026 de
                                                      ember-entreno que EMBER2024 no detecta (por debajo de 0,63, puntuado con sus features ya calculadas)
    python evaluar_entero.py calcular-evasivos        qué capas de remAny cogen ese malware, sin contar MalwareBazaar -> resultados-evasivos.json
    python evaluar_entero.py calcular                 tasas por regla y en conjunto -> resultados-7.3-entero.json (solo huellas, reglas y estados). El dinámico se
                                                      recalcula desde lo que trajo la VM, sin ejecutar nada: cada motor, los dos juntos («ambos») y las falsas
                                                      alarmas con los legítimos ya ejecutados (LEGITIMOS_DINAMICO)

Lo de cada fichero (el informe entero, con lo que escribió la muestra) va a remany-datos\\evaluacion-7.3\\entero\\, fuera del repositorio. Las etapas siguen
por donde iban: lo que ya tiene su JSON no se repite. Ejecutar muestras exige el permiso de Calvo para cada tanda.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import date, datetime
from pathlib import Path

# El código del repositorio, también dentro del Espacio aislado (C:\codigo, en solo lectura). Con PYTHONPATH, el de esa copia: «dinamico --motor capesolo» necesita
# la rama hito-6-capesolo (2026-11-12)
if not os.environ.get("PYTHONPATH"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pyzipper  # noqa: E402

from remany import DATOS, analisis, dinamico, estatico, listas, veredicto  # noqa: E402

CARPETA = Path(DATOS) / "evaluacion-7.3"
ENTERO = CARPETA / "entero"
NIVEL = {regla[0]: regla[1] for regla in veredicto.REGLAS}  # "MB" -> "malicioso"
RESULTADOS = Path(__file__).parent / "resultados-7.3-entero.json"
EVASIVOS = CARPETA / "evasivos.json"  # [{"sha256", "ember", "familia"}]: el malware que EMBER2024 no detecta; sus zips, en CARPETA / "evasivos"
RESULTADOS_EVASIVOS = Path(__file__).parent / "resultados-evasivos.json"
SIN_FIRMA = CARPETA / "benignos-sin-firma.json"  # con rutas y programas: fuera del repositorio, como benignos-variados.json (dice qué hay instalado)
# Estado Authenticode de muchos ficheros en un solo PowerShell (uno por fichero, como estatico.verificar_firma, serían ~1 s cada uno: 2139 .exe el 2026-11-12)
FIRMAS_PS = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-Content -LiteralPath '{lista}' -Encoding UTF8 | ForEach-Object {{ "
             "$s = Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue; '{{0}}|{{1}}' -f $s.Status, $_ }}")
OBRAS = 2  # procesos en el Espacio aislado (capa es lo lento y usa un núcleo). Eran 3 con 4 GB: el 2026-11-11, con tres muestras de Vidar (PE nativos de ~2 MB) a la vez, capa
# agotó la memoria (MemoryError) y el Espacio aislado se cayó sin dejar los fin-*.txt
MEMORIA = 6144  # MB del Espacio aislado: el portátil tiene 14 GB y con la VM apagada quedan ~5 GB libres
ESTATICO_MAXIMO = 10 * 3600  # s que se espera al Espacio aislado antes de pararlo
POR_FICHERO = 1200  # s por fichero; pasado esto se mata su proceso con sus hijos. El 2026-11-11 la tanda se quedó 4 h colgada con una Vidar y sin ningún error
# Lo que corre dentro: un proceso por obra, cada uno con su parte de la lista; el anfitrión espera a los fin-*.txt y lo para él
DENTRO = r"""@echo off
for /L %%i in (0,1,{ultima}) do start "" /min cmd /c "C:\remAny\python\python.exe -B C:\codigo\evaluacion\evaluar_entero.py dentro %%i {obras} {n} {n_system32} > C:\salida\dentro-%%i.log 2>&1 & echo fin > C:\salida\fin-%%i.txt"
"""


def _muestras():
    with open(CARPETA / "muestras.json", encoding="utf-8") as f:
        return json.load(f)["malware"]


def _guardar(ruta, datos):
    temporal = ruta.with_suffix(".tmp")
    temporal.write_text(json.dumps(datos, ensure_ascii=False, indent=1), encoding="utf-8")
    temporal.replace(ruta)  # entero o nada: una obra cortada a medias no deja un JSON roto que luego se salte


def _trabajos(eval_, n_malware, n_system32):
    """[(grupo, id)]: las n primeras muestras de malware de muestras.json y los n primeros .exe de System32. n_system32 < 0: las n primeras de evasivos.json."""
    if n_system32 < 0:
        return [("evasivo", e["sha256"]) for e in json.loads((eval_ / EVASIVOS.name).read_text(encoding="utf-8"))[:n_malware]]
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    trabajos = [("malware", m["sha256"]) for m in json.loads((eval_ / "muestras.json").read_text(encoding="utf-8"))["malware"][:n_malware]]
    # El mismo orden que evaluar_73 (sorted de os.listdir: mayúsculas primero, de ARP.EXE en adelante), para medir los mismos benignos
    return trabajos + [("system32", nombre) for nombre in sorted(os.listdir(system32)) if nombre.lower().endswith(".exe")][:n_system32]


def _uno(grupo, id_, eval_, salida):
    """El estático entero de UN fichero y su JSON. Lo lanza _vigilado en un proceso aparte. Una muestra se saca del zip a C:\\muestras (en el Espacio aislado)."""
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    inicio = time.monotonic()
    try:
        if grupo in ("malware", "evasivo"):
            with pyzipper.AESZipFile(eval_ / ("malware" if grupo == "malware" else "evasivos") / f"{id_}.zip") as z:
                z.setpassword(b"infected")
                nombre = z.namelist()[0]
                ruta = Path(r"C:\muestras") / id_ / estatico._nombre_seguro(nombre)  # el nombre lo pone el atacante: el mismo arreglo que copia_temporal
                ruta.parent.mkdir(parents=True, exist_ok=True)
                ruta.write_bytes(z.read(nombre))
        elif grupo == "sinfirma":
            ruta = Path(next(e["ruta"] for e in json.loads(SIN_FIRMA.read_text(encoding="utf-8")) if e["sha256"] == id_))
        else:
            ruta = system32 / id_
        datos = {"informe": analisis.analizar(str(ruta), None, sin_red=True)[0]}
    except Exception as error:  # una muestra rota no para la tanda
        datos = {"error": f"{type(error).__name__}: {error}"}
    donde = "espacio aislado" if os.environ.get("USERNAME") == "WDAGUtilityAccount" else "anfitrion"  # en el anfitrión sí hay Defender
    _guardar(salida / f"{grupo}-{id_}.json", {"grupo": grupo, "id": id_, "donde": donde, "segundos": round(time.monotonic() - inicio, 1), **datos})


def _vigilado(grupo, id_, eval_, salida):
    """_uno en un proceso aparte, con POR_FICHERO s como mucho: pasado eso se mata con sus hijos (capa sigue vivo si solo se mata a Python) y se apunta el error."""
    inicio = time.monotonic()
    hijo = subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "uno", grupo, id_, str(eval_), str(salida)])
    try:
        hijo.wait(timeout=POR_FICHERO)
        motivo = f"el análisis acabó sin informe (código {hijo.returncode})"
    except subprocess.TimeoutExpired:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(hijo.pid)], capture_output=True)
        hijo.wait()
        motivo = f"no acabó en {POR_FICHERO} s: se paró"
    if not (salida / f"{grupo}-{id_}.json").exists():
        _guardar(salida / f"{grupo}-{id_}.json", {"grupo": grupo, "id": id_, "segundos": round(time.monotonic() - inicio, 1), "error": motivo})


def dentro(parte, obras, n_malware, n_system32, eval_=Path(r"C:\eval"), salida=Path(r"C:\salida")):
    """En el Espacio aislado: el estático entero de su parte de la lista, un fichero cada vez y vigilado."""
    for grupo, id_ in _trabajos(eval_, n_malware, n_system32)[parte::obras]:
        if not (salida / f"{grupo}-{id_}.json").exists():
            _vigilado(grupo, id_, eval_, salida)


def _repartir(por_programa, n):
    """Hasta n de {programa: [rutas]}: el mismo tope para todos los programas, el más pequeño que llega a n (así ninguno pesa más de lo necesario), y en
    cada uno, repartidos a lo largo de su lista ordenada (no los primeros de una carpeta). Devuelve [(programa, ruta)]."""
    largos = [len(r) for r in por_programa.values()]
    tope = next((t for t in range(1, max(largos, default=0) + 1) if sum(min(l, t) for l in largos) >= n), max(largos, default=0))
    elegidos = []
    for programa, rutas in sorted(por_programa.items(), key=lambda x: x[0].lower()):
        elegidos += [(programa, r) for r in rutas[::max(1, len(rutas) // tope)][:tope]]
    return elegidos[:n]


def benignos_sin_firma(n):
    """Los .exe SIN firma Authenticode de los programas instalados (las carpetas de evaluar_73.PROGRAMAS), n como mucho, repartidos entre programas y sin
    repetir huella: lo que faltaba en la evaluación del 04-11, donde EMBER2024 más puede equivocarse. Se eligen una vez y se guardan en SIN_FIRMA (la tanda
    sigue con los mismos). Solo se leen. Limitación: son legítimos por su procedencia (instalados en este equipo), no por una fuente externa."""
    if SIN_FIRMA.exists():
        return json.loads(SIN_FIRMA.read_text(encoding="utf-8"))
    import hashlib
    import tempfile

    import evaluar_73  # aquí y no arriba: en el Espacio aislado solo se copia este script

    programa_de = {}
    for raiz in [r for r in evaluar_73.PROGRAMAS if r and os.path.isdir(r)]:
        for d, _, ficheros in os.walk(raiz, onerror=lambda error: None):
            for nombre in ficheros:
                ruta = os.path.join(d, nombre)
                if nombre.lower().endswith(".exe") and os.path.getsize(ruta) <= evaluar_73.TOPE_TAMANO:
                    programa_de[ruta] = os.path.relpath(ruta, raiz).split(os.sep)[0]
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as lista:
        lista.write("\n".join(sorted(programa_de)))
    try:
        salida = subprocess.run(["powershell", "-NoProfile", "-Command", FIRMAS_PS.format(lista=lista.name)], capture_output=True, encoding="utf-8",
                                errors="replace", check=True).stdout
    finally:
        os.unlink(lista.name)
    sin_firma = sorted(r for estado, _, r in (linea.partition("|") for linea in salida.splitlines()) if estado.strip("﻿") == "NotSigned" and r in programa_de)
    por_programa, huella_de = {}, {}
    for ruta in sin_firma:
        with open(ruta, "rb") as f:
            huella = hashlib.file_digest(f, "sha256").hexdigest()
        if huella not in huella_de.values():  # Git trae el mismo .exe en varias carpetas
            huella_de[ruta] = huella
            por_programa.setdefault(programa_de[ruta], []).append(ruta)
    elegidos = [{"programa": p, "ruta": r, "sha256": huella_de[r]} for p, r in _repartir(por_programa, n)]
    print(f"{datetime.now():%H:%M} {len(programa_de)} .exe, {len(sin_firma)} sin firma en {len(por_programa)} programas: {len(elegidos)} elegidos", flush=True)
    _guardar(SIN_FIRMA, elegidos)
    return elegidos


def en_anfitrion(trabajos, obras):
    """Ficheros que no son malware (los .exe de System32, los legítimos sin firma) en ESTE equipo: no hace falta el Espacio aislado. obras a la vez y cada
    uno vigilado. Aquí sí hay Defender."""
    from concurrent.futures import ThreadPoolExecutor

    salida = ENTERO / "estatico"
    pendientes = [t for t in trabajos if not (salida / f"{t[0]}-{t[1]}.json").exists()]
    print(f"{datetime.now():%H:%M} {len(pendientes)} en el anfitrión, {obras} a la vez", flush=True)
    with ThreadPoolExecutor(obras) as hilos:  # los hilos solo esperan: cada análisis es un proceso aparte
        for i, _ in enumerate(hilos.map(lambda t: _vigilado(t[0], t[1], CARPETA, salida), pendientes), 1):
            if i % 10 == 0:
                print(f"{datetime.now():%H:%M} {i} de {len(pendientes)}", flush=True)
    print(f"{datetime.now():%H:%M} hecho", flush=True)


def lanzar_estatico(n, n_system32, salida=ENTERO / "estatico"):
    """El estático entero en un Espacio aislado nuevo, como empaquetar.probar: paquete, código, muestras y datos en solo lectura, sin red. n_system32 = 0: solo el malware
    (los de System32 van mejor con en_anfitrion)."""
    import xml.etree.ElementTree as ET

    from empaquetar import SALIDA, wsb
    from remany import dinamico

    entrada = ENTERO / "entrada"
    salida.mkdir(parents=True, exist_ok=True)
    entrada.mkdir(parents=True, exist_ok=True)
    for viejo in salida.glob("fin-*.txt"):
        viejo.unlink()
    # El código, copiado fuera de Nextcloud: el Espacio aislado no puede listar una carpeta de Nextcloud (WinError 1784, medido el 2026-11-10)
    repo, codigo = Path(__file__).resolve().parents[1], ENTERO / "codigo"
    shutil.rmtree(codigo, ignore_errors=True)
    shutil.copytree(repo / "remany", codigo / "remany", ignore=shutil.ignore_patterns("__pycache__"))
    (codigo / "evaluacion").mkdir()
    shutil.copy2(__file__, codigo / "evaluacion")
    (entrada / "dentro.cmd").write_bytes(DENTRO.format(ultima=OBRAS - 1, obras=OBRAS, n=n, n_system32=n_system32).replace("\n", "\r\n").encode("ascii"))
    raiz = ET.Element("Configuration")
    for nombre, valor in (("VGpu", "Disable"), ("Networking", "Disable"), ("AudioInput", "Disable"), ("VideoInput", "Disable"), ("ProtectedClient", "Enable"),
                          ("PrinterRedirection", "Disable"), ("ClipboardRedirection", "Disable"), ("MemoryInMB", str(MEMORIA))):
        ET.SubElement(raiz, nombre).text = valor
    carpetas = ET.SubElement(raiz, "MappedFolders")
    datos = r"C:\Users\WDAGUtilityAccount\remany-datos"
    for anfitrion, invitado, solo_lectura in ((SALIDA / "remAny", r"C:\remAny", True), (codigo, r"C:\codigo", True),
                                              (CARPETA, r"C:\eval", True), (entrada, r"C:\entrada", True), (salida, r"C:\salida", False),
                                              *((Path(DATOS) / p, rf"{datos}\{p}", True) for p in ("reglas", "modelos", "herramientas", "listas"))):
        mapeada = ET.SubElement(carpetas, "MappedFolder")
        ET.SubElement(mapeada, "HostFolder").text = str(anfitrion)
        ET.SubElement(mapeada, "SandboxFolder").text = invitado
        ET.SubElement(mapeada, "ReadOnly").text = "true" if solo_lectura else "false"
    ET.SubElement(ET.SubElement(raiz, "LogonCommand"), "Command").text = r"cmd.exe /c C:\entrada\dentro.cmd"
    codigo, texto = wsb("start", "--raw", "-c", ET.tostring(raiz, encoding="unicode"))
    if codigo != 0:
        sys.exit(f"wsb start falló: {texto.strip()}")
    id_ = json.loads(texto)["Id"]
    try:
        wsb("connect", "--id", id_, "--raw", espera=60)  # sin conexión no hay inicio de sesión, y sin él no corre dentro.cmd
        print(f"{datetime.now():%H:%M} Espacio aislado {id_} en marcha, {OBRAS} obras, {n} + {n_system32} ficheros", flush=True)
        inicio, hechos = time.monotonic(), -1
        while len(list(salida.glob("fin-*.txt"))) < OBRAS:
            if time.monotonic() - inicio > ESTATICO_MAXIMO:
                print(f"no acabó en {ESTATICO_MAXIMO} s: se para", flush=True)
                break
            ahora = len(list(salida.glob("*.json")))
            if ahora != hechos:
                print(f"{datetime.now():%H:%M} {ahora} JSON", flush=True)
                hechos = ahora
            time.sleep(30)
    finally:
        wsb("stop", "--id", id_)
        dinamico._cerrar_ventana(id_)
    print(f"{datetime.now():%H:%M} hecho: {len(list(salida.glob('*.json')))} JSON en {salida}", flush=True)


def preparar_evasivos():
    """evasivos.json y sus zips (copiados tal cual, cifrados) desde evasivos-candidatos.json, que sale de puntuar con EMBER2024 las features ya calculadas de
    ember-entreno: ninguna muestra se abre para elegirlas."""
    candidatos = json.loads((CARPETA / "evasivos-candidatos.json").read_text(encoding="utf-8"))
    origen, destino = Path(DATOS) / "ember-entreno" / "malware", CARPETA / "evasivos"
    destino.mkdir(exist_ok=True)
    for c in candidatos:
        if not (destino / f"{c['sha256']}.zip").exists():
            shutil.copy2(origen / f"{c['sha256']}.zip", destino)
    _guardar(EVASIVOS, [{"sha256": c["sha256"], "ember": round(c["ember"], 4), "familia": c.get("familia") or None} for c in sorted(candidatos, key=lambda c: c["sha256"])])
    return len(candidatos)


def calcular_evasivos():
    """Qué capas cogen el malware que EMBER2024 no detecta, sin contar MalwareBazaar (las muestras salen de allí: MB las tiene todas)."""
    filas, errores = [], []
    for f in sorted((ENTERO / "evasivos").glob("evasivo-*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        if "error" in d:
            errores.append({"sha256": d["id"], "error": d["error"]})
            continue
        reglas = _reglas(d["informe"]["veredicto"])
        sin_mb = [r for r in reglas if r != "MB" and NIVEL.get(r) in ("malicioso", "sospechoso")]
        filas.append({"sha256": d["id"], "veredicto": d["informe"]["veredicto"]["veredicto"], "reglas": reglas, "alarma_sin_mb": bool(sin_mb),
                      "nivel_sin_mb": max((NIVEL[r] for r in sin_mb), key=("sospechoso", "malicioso").index, default="sin indicios"), "segundos": d["segundos"]})
    por_regla = Counter(r for fila in filas for r in fila["reglas"] if r != "MB")
    resumen = {"fecha": date.today().isoformat(), "muestras": len(filas) + len(errores), "con_informe": len(filas), "errores": len(errores),
               "veredicto_con_mb": dict(Counter(f["veredicto"] for f in filas)), "alarma_sin_mb": sum(f["alarma_sin_mb"] for f in filas),
               "nivel_sin_mb": dict(Counter(f["nivel_sin_mb"] for f in filas)), "por_regla_sin_mb": dict(por_regla.most_common()),
               "filas": filas, "errores_detalle": errores}
    RESULTADOS_EVASIVOS.write_text(json.dumps(resumen, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in resumen.items() if k not in ("filas", "errores_detalle")}, ensure_ascii=False, indent=1))


# Dónde escribe cada motor, en ENTERO. calcular() resume todas las carpetas dinamico* que haya (la clave de su fila, con «_»). CAPEsolo va sin red falsa
# (vm.analizar); sus 20 del 2026-11-12 se recalcularon desde su carpeta de la VM al arreglar la atribución de ETW (campo «recalculado»)
CARPETAS_DINAMICO = {"noriben": "dinamico", "capesolo": "dinamico-capesolo"}


def lanzar_dinamico(por_familia, motor="noriben"):
    """El dinámico en la VM de N muestras de cada familia (las primeras de muestras.json), una detrás de otra, con el motor dado (capesolo: con la rama
    hito-6-capesolo en PYTHONPATH y REMANY_CAPESOLO=acepto)."""
    from remany import dinamico, vm

    puede, motivo = vm.disponible()
    if not puede:
        sys.exit(f"VM: {motivo}")
    salida = ENTERO / CARPETAS_DINAMICO[motor]
    salida.mkdir(parents=True, exist_ok=True)
    cuenta, elegidas = Counter(), []
    for m in _muestras():
        if cuenta[m["familia"]] < por_familia:
            cuenta[m["familia"]] += 1
            elegidas.append(m)
    for i, m in enumerate(elegidas, 1):
        destino = salida / f"{m['sha256']}.json"
        if destino.exists():
            continue
        inicio = time.monotonic()
        try:
            r = vm.analizar(str(CARPETA / "malware" / f"{m['sha256']}.zip"), "infected", **({"motor": motor} if motor != "noriben" else {}))
            din = dinamico.informe(r["resultados"])
            ind = analisis.indicadores(din.get("hosts_muestra", []), True, din.get("urls_muestra", ())) if din else None
            datos = {"estado": r["estado"], "motivo": r.get("motivo"), "maquina": r.get("maquina"), "red_falsa": r.get("red_falsa"), "dinamico": din, "indicadores": ind,
                     "carpeta": str(r["resultados"]),  # lo de la VM en crudo: con ella se puede recalcular el informe si cambia dinamico.informe (2026-11-12)
                     **({"motor": motor, "firmas_capesolo": dinamico.firmas_capesolo(Path(r["resultados"]))} if motor == "capesolo" else {})}
        except Exception as error:
            datos = {"error": f"{type(error).__name__}: {error}"}
        segundos = round(time.monotonic() - inicio, 1)
        _guardar(destino, {"sha256": m["sha256"], "familia": m["familia"], "segundos": segundos, **datos})
        print(f"{datetime.now():%H:%M} {i}/{len(elegidas)} {m['familia']} {datos.get('estado', datos.get('error'))} {segundos} s", flush=True)


def _reglas(v):
    return [r["id"] for r in v["reglas"]]


# Las ejecuciones de programas legítimos en la VM con las que se miden las falsas alarmas del dinámico: (carpeta de remany-datos\experimentos, patrón de sus JSON). Se
# hicieron el 2026-11-12 con scripts sueltos que quedaron allí, junto a sus resultados: los 5 sencillos (los instaladores de Python y de VC++, notepad y whoami) con Noriben y
# con CAPEsolo sin FakeNet-NG, que es como va, y los sin firma que el estático marcaba, con CAPEsolo. Cada JSON guarda la carpeta de lo que trajo la VM.
# ponytail: se leen donde quedaron; una etapa que los ejecute de nuevo, cuando haya que repetirlos (si cambia la VM o el script del invitado)
LEGITIMOS_DINAMICO = (("benignos-dinamico", "*-noriben.json"), ("benignos-dinamico", "*-capesolo-sin-fakenet.json"), ("sin-firma-capesolo", "*.json"))


def _cruda(d):
    """La carpeta con lo que trajo la VM de un resultado ya grabado, o None: la que guardó o, en las tandas de antes del 2026-11-12 (no la guardaban), la que tiene su
    informe de Noriben."""
    if d.get("carpeta"):
        return Path(d["carpeta"])
    nombre = (d.get("dinamico") or {}).get("informe")
    return next((p.parent for p in dinamico.CARPETA.glob(f"*/{nombre}")), None) if nombre else None


def _recalculado(d):
    """(informe, indicadores, ¿desde la VM?) del dinámico de un resultado ya grabado, vueltos a sacar de lo que trajo la VM con el código y las listas locales de hoy y sin
    ejecutar nada: así, lo que cambie en dinamico.informe() o en una regla se mide con «calcular» (2026-11-13: las cifras de «ambos» y de los legítimos se sacaban a mano,
    y sus JSON guardaban el veredicto de cuando se ejecutaron). Si la carpeta ya no está, lo que guardó entonces."""
    cruda = _cruda(d)
    din = dinamico.informe(cruda) if cruda is not None and cruda.is_dir() else None
    if din is None:
        return d.get("dinamico"), d.get("indicadores"), False
    return din, analisis.indicadores(din.get("hosts_muestra", []), True, din.get("urls_muestra", ())), True


def _avisa(v):
    """¿Dice ese veredicto que el dinámico no llegó a ver bien a la muestra (no arrancó, se cerró con un fallo, acabó en error...)?"""
    return any(x.startswith("análisis dinámico") for x in v["no_comprobado"])


def legitimos_dinamico(base):
    """Las falsas alarmas del dinámico con los legítimos ya ejecutados en la VM (LEGITIMOS_DINAMICO, bajo `base`), recalculadas como las de las muestras. Cuentan las
    ejecuciones que acabaron «ok» y cuyo informe se puede volver a sacar; las demás son errores. Sin nombres ni huellas: dirían qué hay instalado."""
    hechas, alarmas, reglas, errores = Counter(), Counter(), Counter(), 0
    for carpeta, patron in LEGITIMOS_DINAMICO:
        for fichero in sorted((base / carpeta).glob(patron)):
            d = json.loads(fichero.read_text(encoding="utf-8"))
            din, ind, de_la_vm = _recalculado(d)
            if d.get("estado") != "ok" or not de_la_vm:
                errores += 1
                continue
            motor = d.get("motor", "capesolo")  # los sin firma solo se ejecutaron con CAPEsolo, y su JSON no lo dice
            dadas = sorted({r for r in _reglas(veredicto.decidir({}, din, ind, "ok", "vm", motor != "capesolo")) if NIVEL.get(r) in ("malicioso", "sospechoso")})
            hechas[motor] += 1
            alarmas[motor] += bool(dadas)
            reglas.update(dadas)
    n = sum(hechas.values())
    return {"n": n, "errores": errores, "falsas_alarmas": f"{sum(alarmas.values())} de {n}", "reglas": dict(reglas),
            "por_motor": {motor: f"{alarmas[motor]} de {hechas[motor]}" for motor in sorted(hechas)}}


def calcular():
    estaticos = {}
    for f in (ENTERO / "estatico").glob("*.json"):
        d = json.loads(f.read_text(encoding="utf-8"))
        estaticos[(d["grupo"], d["id"])] = d
    familias = {m["sha256"]: m["familia"] for m in _muestras()}
    dinamicos = sorted(p.name for p in ENTERO.glob("dinamico*") if p.is_dir())
    filas = {"malware": [], "system32": [], "sinfirma": []}
    for (grupo, id_), d in sorted(estaticos.items()):
        if "error" in d:
            filas[grupo].append({"id": id_ if grupo == "malware" else None, "error": d["error"]})
            continue
        inf = d["informe"]
        e = inf["estatico"]
        fila = {"veredicto": inf["veredicto"]["veredicto"], "reglas": _reglas(inf["veredicto"]), "segundos": d["segundos"],
                **{p: (e.get(p) or {}).get("estado") for p in ("defender", "die", "capa", "ember")},
                "capacidades": len((e.get("capa") or {}).get("capacidades") or []), "firma": (e.get("firma") or {}).get("estado")}
        if grupo == "malware":
            fila = {"sha256": id_, "familia": familias.get(id_), **fila}
            solos, juntos = [], []
            for carpeta in dinamicos:
                dinamico_ = ENTERO / carpeta / f"{id_}.json"
                if not dinamico_.exists():
                    continue
                dd, clave = json.loads(dinamico_.read_text(encoding="utf-8")), carpeta.replace("-", "_")
                if "error" in dd:
                    fila[clave] = {"error": dd["error"]}
                else:
                    din, ind, de_la_vm = _recalculado(dd)
                    extra = (din, ind, dd["estado"], dd["maquina"], dd["red_falsa"])
                    solo = veredicto.decidir({}, *extra)  # sin estático: solo lo que aporta el dinámico
                    junto = veredicto.decidir(inf, *extra)
                    solos.append(solo)
                    juntos.append(junto)
                    fila[clave] = {"estado": dd["estado"], "segundos": dd["segundos"], "recalculado": de_la_vm,
                                   "reglas": [r for r in _reglas(solo)], "veredicto_conjunto": junto["veredicto"], "reglas_conjunto": _reglas(junto),
                                   "avisa": _avisa(solo), "sin_procesos": ((din or {}).get("de_la_muestra") or {}).get("procesos") == 0, "fallos": (din or {}).get("fallos", 0)}
            if len(solos) == len(dinamicos) > 1:  # el motor «ambos» de la ventana: los veredictos de todos los motores, juntados como los junta ella
                ambos = veredicto.combinar(*solos)
                fila["dinamico_ambos"] = {"estado": "ok" if all(fila[c.replace("-", "_")]["estado"] == "ok" for c in dinamicos) else "incompleto",
                                          "reglas": _reglas(ambos), "veredicto_conjunto": veredicto.combinar(*juntos)["veredicto"], "avisa": _avisa(ambos)}
        filas[grupo].append(fila)

    def resumen(grupo):
        ok = [f for f in filas[grupo] if "error" not in f]
        if not ok:
            return {}
        reglas = Counter(r for f in ok for r in sorted(set(f["reglas"])))  # sorted: el orden de un set cambia de una ejecución a otra, y con él el del JSON
        sin_mb = [f for f in ok if any(NIVEL.get(r) in ("malicioso", "sospechoso") for r in f["reglas"] if r != "MB")]
        return {"n": len(ok), "errores": len(filas[grupo]) - len(ok), "veredictos": dict(Counter(f["veredicto"] for f in ok)),
                "reglas": {r: f"{c} de {len(ok)}" for r, c in reglas.most_common()},
                "alarma_sin_mb": f"{len(sin_mb)} de {len(ok)}",
                **{p: dict(Counter(f[p] for f in ok)) for p in ("defender", "die", "capa", "firma")},
                "capacidades_mediana": sorted(f["capacidades"] for f in ok)[len(ok) // 2],
                "segundos_mediana": sorted(f["segundos"] for f in ok)[len(ok) // 2]}

    def resumen_dinamico(clave):
        con_din = [f for f in filas["malware"] if clave in f and "error" not in f[clave]]
        if not con_din:
            return {}
        return {
            "n": len(con_din), "errores": sum(1 for f in filas["malware"] if "error" in f.get(clave, {})), "estados": dict(Counter(f[clave]["estado"] for f in con_din)),
            "reglas_solo_dinamico": dict(Counter(r for f in con_din for r in sorted(set(f[clave]["reglas"])))),
            "alarma_solo_dinamico": f"{sum(any(NIVEL.get(r) in ('malicioso', 'sospechoso') for r in f[clave]['reglas']) for f in con_din)} de {len(con_din)}",
            "veredicto_conjunto": dict(Counter(f[clave]["veredicto_conjunto"] for f in con_din)),
            "por_familia": {fam: dict(Counter(f[clave]["veredicto_conjunto"] for f in con_din if f["familia"] == fam)) for fam in sorted({f["familia"] for f in con_din})},
            # Cuántas veces el propio veredicto dice que no llegó a ver bien a la muestra y, de cada motor, por qué: sin ningún proceso suyo o cerrada con un fallo
            "avisa_de_que_no_la_vio": sum(f[clave]["avisa"] for f in con_din),
            **{nombre: sum(bool(f[clave][campo]) for f in con_din) for nombre, campo in (("sin_procesos", "sin_procesos"), ("con_fallo", "fallos")) if campo in con_din[0][clave]},
            **({"recalculadas_desde_la_vm": f"{sum(f[clave]['recalculado'] for f in con_din)} de {len(con_din)}"} if "recalculado" in con_din[0][clave] else {}),
        }

    # Los benignos, sin nombre ni huella: dirían qué hay instalado en este equipo (el detalle, en remany-datos)
    claves = [*(c.replace("-", "_") for c in dinamicos), "dinamico_ambos"]
    resultado = {"fecha": date.today().isoformat(),
                 "listas_locales": (listas.indicador("example.com") or ((), {}))[1],  # las que contrastan los hosts al recalcular el dinámico (RED-FICHADO, RED-LISTAS)
                 "resumen": {"malware": resumen("malware"), "system32": resumen("system32"), "sinfirma": resumen("sinfirma"),
                             **{c: resumen_dinamico(c) for c in claves}, "dinamico_legitimos": legitimos_dinamico(Path(DATOS) / "experimentos")},
                 "malware": filas["malware"], **{g: [{k: v for k, v in f.items() if k != "id"} for f in filas[g]] for g in ("system32", "sinfirma")}}
    RESULTADOS.write_text(json.dumps(resultado, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(resultado["resumen"], ensure_ascii=False, indent=1))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="etapa", required=True)
    e = s.add_parser("estatico")
    e.add_argument("--n", type=int, default=100)
    e.add_argument("--sin-system32", action="store_true", help="solo el malware; los de System32, con «anfitrion»")
    h = s.add_parser("anfitrion", help="los .exe de System32 en este equipo (no son malware), cada uno vigilado")
    h.add_argument("--n", type=int, default=100)
    h.add_argument("--obras", type=int, default=3)
    f = s.add_parser("sinfirma", help="legítimos sin firma de los programas instalados, en este equipo, cada uno vigilado")
    f.add_argument("--n", type=int, default=100)
    f.add_argument("--obras", type=int, default=3)
    dn = s.add_parser("dinamico")
    dn.add_argument("--por-familia", type=int, default=5)
    dn.add_argument("--motor", choices=tuple(CARPETAS_DINAMICO), default="noriben")
    s.add_parser("calcular")
    ev = s.add_parser("evasivos")
    ev.add_argument("--n", type=int, default=1000)
    s.add_parser("calcular-evasivos")
    d = s.add_parser("dentro")
    for nombre in ("parte", "obras", "n", "n_system32"):
        d.add_argument(nombre, type=int)
    u = s.add_parser("uno")  # lo lanza _vigilado: un fichero, en su propio proceso
    for nombre in ("grupo", "id", "eval_", "salida"):
        u.add_argument(nombre)
    a = p.parse_args()
    {"estatico": lambda: lanzar_estatico(a.n, 0 if a.sin_system32 else a.n), "anfitrion": lambda: en_anfitrion(_trabajos(CARPETA, 0, a.n), a.obras),
     "sinfirma": lambda: en_anfitrion([("sinfirma", e["sha256"]) for e in benignos_sin_firma(a.n)], a.obras),
     "dinamico": lambda: lanzar_dinamico(a.por_familia, a.motor), "calcular": calcular, "calcular-evasivos": calcular_evasivos,
     "evasivos": lambda: lanzar_estatico(min(a.n, preparar_evasivos()), -1, ENTERO / "evasivos"),
     "dentro": lambda: dentro(a.parte, a.obras, a.n, a.n_system32), "uno": lambda: _uno(a.grupo, a.id, Path(a.eval_), Path(a.salida))}[a.etapa]()
