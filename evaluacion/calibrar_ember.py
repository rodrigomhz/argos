"""Calibra el umbral de EMBER2024_PE con el test de EMBER2024 (remAny, hito 7, paso 7.2).

Uso (Windows, venv de remAny con thrember entero, que no va con remAny: pip install -e .[evaluacion]; -I porque lee datos descargados):
    %USERPROFILE%\\venvs\\argos\\Scripts\\python.exe -I calibrar.py [descargar|puntuar|calcular|todo]

Etapas, todas idempotentes (relanzar no repite lo ya hecho):
  descargar  thrember.download_dataset: test de Win32, Win64 y Dot_Net + challenge, en datos/ (solo caracteristicas, no hay ficheros PE)
  puntuar    vectoriza cada registro con PEFeatureExtractor.process_raw_features y puntua con el MISMO modelo y el MISMO modo que
             remany/ember.py (Booster.predict sobre float32; predict_sample hace feature_vector = process_raw_features(raw_features(bytes)))
  calcular   umbrales al 1 % y 0,1 % de FPR, TPR, AUC, challenge, deriva semanal -> calibracion.json

El script vive fuera de datos/ a proposito: nada de lo descargado se importa ni se ejecuta.
"""
import datetime as dt
import hashlib
import json
import multiprocessing as mp
import os
import platform
import shutil
import sys
import time
from pathlib import Path

import numpy as np

AQUI = Path(__file__).resolve().parent
DATOS = AQUI / "datos"  # jsonl descomprimidos del dataset
PARCIALES = AQUI / "parciales"  # una puntuacion por jsonl (.npz) + medidas.json
MEDIDAS = PARCIALES / "medidas.json"
SALIDA = AQUI / "calibracion.json"
MODELO = Path.home() / "remany-datos" / "modelos" / "EMBER2024_PE.model"
SHA256_MODELO = "4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99"  # el de remany/ember.py
TIPOS = ("Win32", "Win64", "Dot_Net")  # lo que cubre el modelo PE
INICIO = dt.date(2023, 9, 24)  # domingo de la semana 0 del dataset; el test son las semanas 52 a 63
OBJETIVOS = {"1%": 0.01, "0.1%": 0.001}
TABLA = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.63, 0.7, 0.8, 0.86, 0.9, 0.95, 0.96, 0.97, 0.99)
LOTE = 2000
BOOTSTRAP = 200


def _bytes(carpeta):
    return sum(f.stat().st_size for f in Path(carpeta).rglob("*") if f.is_file())


def _medidas():
    return json.loads(MEDIDAS.read_text()) if MEDIDAS.exists() else {}


def _guardar_medidas(m):
    PARCIALES.mkdir(exist_ok=True)
    MEDIDAS.write_text(json.dumps(m, indent=2))


# ---------------------------------------------------------------- descargar
def descargar():
    # la cache de HuggingFace dentro de la carpeta de trabajo: se puede medir y borrar, y no ensucia el HOME
    os.environ["HF_HOME"] = str(AQUI / "hf-cache")
    os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"
    import thrember

    DATOS.mkdir(exist_ok=True)
    m = _medidas()
    m.setdefault("descarga", {})
    for split, tipo, patron in [("test", t, f"*_{t}_test.jsonl") for t in TIPOS] + [("challenge", "all", "*_challenge_*.jsonl")]:
        clave = tipo if split == "test" else "challenge"
        if list(DATOS.glob(patron)):
            continue
        antes = _bytes(DATOS)
        libre0 = shutil.disk_usage(AQUI).free
        t0 = time.monotonic()
        # ojo: download_dataset hace os.chdir(DATOS) y extrae el zip ahi; con split="challenge" file_type no se usa
        thrember.download_dataset(DATOS, split=split, file_type=tipo)
        os.chdir(AQUI)
        seg = time.monotonic() - t0
        m["descarga"][clave] = {
            "segundos": round(seg, 1),
            "bytes_descomprimidos": _bytes(DATOS) - antes,
            "ficheros": len(list(DATOS.glob(patron))),
            "libre_antes_gb": round(libre0 / 1e9, 2),
            "libre_despues_gb": round(shutil.disk_usage(AQUI).free / 1e9, 2),
        }
        print(f"descargado {clave}: {seg:.0f} s, {(_bytes(DATOS) - antes) / 1e9:.2f} GB descomprimidos", flush=True)
        _guardar_medidas(m)


# ------------------------------------------------------------------ puntuar
_EXT = _MOD = None


def _iniciar():
    global _EXT, _MOD
    import lightgbm
    import thrember

    _EXT = thrember.PEFeatureExtractor()
    _MOD = lightgbm.Booster(model_file=str(MODELO))


def _puntuar_fichero(ruta):
    ruta = Path(ruta)
    t0 = time.monotonic()
    puntos, X, meta = [], [], []
    etiqueta, tipo, fecha, sha = [], [], [], []
    fallos = omitidos = 0

    def volcar():
        if X:
            puntos.extend(_MOD.predict(np.array(X, dtype=np.float32), num_threads=1))
            etiqueta.extend(e for e, _, _, _ in meta)
            tipo.extend(t for _, t, _, _ in meta)
            fecha.extend(f for _, _, f, _ in meta)
            sha.extend(h for _, _, _, h in meta)
            X.clear()
            meta.clear()

    with ruta.open("r", encoding="utf-8") as f:
        for linea in f:
            r = json.loads(linea)
            if r.get("file_type") not in TIPOS:  # el challenge trae PDF, ELF y APK: el modelo PE no los cubre
                omitidos += 1
                continue
            try:
                X.append(_EXT.process_raw_features(r))
            except Exception:  # se cuenta y se informa; con 0 fallos no oculta nada
                fallos += 1
                continue
            meta.append((r["label"] if r["label"] in (0, 1) else -1, TIPOS.index(r["file_type"]), r["first_submission_date"], r["sha256"]))
            if len(X) >= LOTE:
                volcar()
    volcar()
    tmp = PARCIALES / (ruta.stem + ".tmp.npz")
    np.savez(tmp, score=np.array(puntos, dtype=np.float64), label=np.array(etiqueta, dtype=np.int8),
             tipo=np.array(tipo, dtype=np.int8), fecha=np.array(fecha, dtype=np.int64), sha=np.array(sha, dtype="S64"),
             fallos=fallos, omitidos=omitidos)
    os.replace(tmp, PARCIALES / (ruta.stem + ".npz"))  # rename atomico: una interrupcion no deja un parcial a medias
    return ruta.name, len(puntos), time.monotonic() - t0, fallos, omitidos


def puntuar():
    PARCIALES.mkdir(exist_ok=True)
    pendientes = [f for f in DATOS.glob("*.jsonl") if not (PARCIALES / (f.stem + ".npz")).exists()]
    if not pendientes:
        return
    sha = hashlib.sha256(MODELO.read_bytes()).hexdigest()
    assert sha == SHA256_MODELO, f"el modelo no es el de remany/ember.py: {sha}"
    _iniciar()
    assert _MOD.num_feature() == _EXT.dim, (_MOD.num_feature(), _EXT.dim)
    pendientes.sort(key=lambda f: -f.stat().st_size)  # los grandes primero: el reparto entre procesos queda mas parejo
    n_proc = max(1, (os.cpu_count() or 2) - 2)  # deja 2 nucleos libres: el equipo sigue respondiendo mientras puntua
    t0 = time.monotonic()
    total = 0
    with mp.Pool(n_proc, initializer=_iniciar) as pool:
        for nombre, n, seg, fallos, omit in pool.imap_unordered(_puntuar_fichero, [str(f) for f in pendientes]):
            total += n
            print(f"{nombre}: {n} puntuadas en {seg:.0f} s (fallos {fallos}, omitidas {omit})", flush=True)
    seg = time.monotonic() - t0
    m = _medidas()
    m["puntuacion"] = {"segundos": round(seg, 1), "muestras": total, "muestras_por_s": round(total / seg, 1), "procesos": n_proc,
                       "ficheros": len(pendientes), "bytes_parciales": _bytes(PARCIALES)}
    _guardar_medidas(m)
    print(f"puntuadas {total} muestras en {seg:.0f} s con {n_proc} procesos", flush=True)


# ------------------------------------------------------------------ calcular
def _cargar():
    parte = {"test": [], "challenge": []}
    fallos = omitidos = 0
    for f in sorted(PARCIALES.glob("*.npz")):
        if f.name.endswith(".tmp.npz"):
            continue
        z = np.load(f)
        semana = (dt.date.fromisoformat(f.name[:10]) - INICIO).days // 7
        parte["challenge" if "_challenge_" in f.name else "test"].append({k: z[k] for k in ("score", "label", "tipo", "fecha", "sha")} | {"semana": np.full(len(z["score"]), semana, dtype=np.int16)})
        fallos += int(z["fallos"])
        omitidos += int(z["omitidos"]) if "_challenge_" in f.name else 0
    out = {k: {c: np.concatenate([p[c] for p in ps]) for c in ps[0]} for k, ps in parte.items()}
    dup = {}
    for k, c in out.items():
        out[k], dup[k] = _sin_duplicados(c)
    return out, fallos, omitidos, dup


def _sin_duplicados(c):
    """El test de EMBER2024 trae cada muestra dos veces (misma sha256; solo difieren caps/ttps/mbc, que el modelo no usa): se queda la primera."""
    orden = np.argsort(c["sha"], kind="stable")
    igual = c["sha"][orden][1:] == c["sha"][orden][:-1]
    antes, despues = orden[:-1][igual], orden[1:][igual]
    quitar = np.zeros(len(c["sha"]), bool)
    quitar[despues] = True
    info = {"lineas": int(len(quitar)), "unicas": int(len(quitar) - quitar.sum()), "eliminadas": int(quitar.sum()),
            "max_dif_puntuacion_entre_copias": float(np.abs(c["score"][antes] - c["score"][despues]).max()) if len(antes) else 0.0,
            "copias_con_etiqueta_distinta": int(np.sum(c["label"][antes] != c["label"][despues])),
            "copias_en_semana_distinta": int(np.sum(c["semana"][antes] != c["semana"][despues]))}
    return {col: v[~quitar] for col, v in c.items()}, info


def _umbral(ben, fpr):
    """Punto medio entre el k-esimo y el (k+1)-esimo benigno mas alto, con k = fpr * n: alerta si puntuacion >= umbral."""
    b = np.sort(ben)[::-1]
    k = int(fpr * len(b) + 1e-9)
    return float((b[k - 1] + b[k]) / 2)


def _en(t, ben, mal):
    fp, tp = int(np.sum(ben >= t)), int(np.sum(mal >= t))
    return {"umbral": t, "fpr": fp / len(ben), "falsos_positivos": fp, "benignos": len(ben),
            "tpr": tp / len(mal), "detectados": tp, "maliciosos": len(mal)}


def _ic(ben, mal, fpr, rng):
    # ponytail: bootstrap simple sobre muestras independientes; ignora la correlacion dentro de una semana y los duplicados del dataset,
    # asi que el intervalo es orientativo. Mejorar: bootstrap por bloques de semana si hiciera falta un IC formal.
    ts, tprs = [], []
    for _ in range(BOOTSTRAP):
        b, m = rng.choice(ben, len(ben)), rng.choice(mal, len(mal))
        t = _umbral(b, fpr)
        ts.append(t)
        tprs.append(float(np.mean(m >= t)))
    return {"umbral_ic95": np.percentile(ts, [2.5, 97.5]).tolist(), "tpr_ic95": np.percentile(tprs, [2.5, 97.5]).tolist()}


def _auc(y, s):
    from sklearn.metrics import roc_auc_score

    return float(roc_auc_score(y, s)) if len(set(y.tolist())) == 2 else None


def _donde(s, ben, mal):
    """Que significaria usar la puntuacion s como umbral: FPR, TPR y percentil que ocupa entre benignos y entre maliciosos."""
    return {"puntuacion": s, "fpr_si_umbral_fuera_s": float(np.mean(ben >= s)), "tpr_si_umbral_fuera_s": float(np.mean(mal >= s)),
            "pct_benignos_por_debajo": float(100 * np.mean(ben < s)), "pct_maliciosos_por_debajo": float(100 * np.mean(mal < s))}


def _redondea(x, n=6):
    if isinstance(x, dict):
        return {k: _redondea(v, n) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_redondea(v, n) for v in x]
    return round(x, n) if isinstance(x, float) else x


def calcular():
    d, fallos, omitidos, dup = _cargar()
    T, C = d["test"], d["challenge"]
    rng = np.random.default_rng(0)
    sub = {"PE": np.ones(len(T["score"]), bool)} | {t: T["tipo"] == i for i, t in enumerate(TIPOS)}
    ben = {k: T["score"][m & (T["label"] == 0)] for k, m in sub.items()}
    mal = {k: T["score"][m & (T["label"] == 1)] for k, m in sub.items()}
    res = {"duplicados": dup, "test": {"muestras": {k: {"benignos": len(ben[k]), "maliciosos": len(mal[k])} for k in sub},
                    "sin_etiqueta_binaria": int(np.sum(T["label"] < 0))}}

    # umbrales propios de cada subconjunto, y AUC
    res["test"]["umbrales"] = {k: {o: _en(_umbral(ben[k], f), ben[k], mal[k]) | _ic(ben[k], mal[k], f, rng) for o, f in OBJETIVOS.items()} for k in sub}
    res["test"]["umbrales"] = {k: v | {"0.5": _en(0.5, ben[k], mal[k])} for k, v in res["test"]["umbrales"].items()}
    res["test"]["auc"] = {k: _auc(T["label"][m & (T["label"] >= 0)], T["score"][m & (T["label"] >= 0)]) for k, m in sub.items()}

    # umbral unico del conjunto PE aplicado a cada tipo: lo que ve remAny, que tiene un solo umbral
    t_pe = {o: res["test"]["umbrales"]["PE"][o]["umbral"] for o in OBJETIVOS}
    res["test"]["umbral_pe_aplicado_a_cada_tipo"] = {o: {k: _en(t_pe[o], ben[k], mal[k]) for k in sub} for o in OBJETIVOS}

    # FPR/TPR en umbrales redondos, para poder elegir un valor concreto; el challenge (todo PE malicioso) va aparte
    res["test"]["tabla_umbrales"] = {f"{u:g}": {k: {"fpr": float(np.mean(ben[k] >= u)), "tpr": float(np.mean(mal[k] >= u))} for k in sub}
                                     | {"challenge_PE_detectado": float(np.mean(C["score"] >= u))} for u in TABLA}

    # deriva: umbral FIJO (el del test completo) semana a semana
    semanas = sorted(set(T["semana"].tolist()))
    der = {"semanas": semanas, "inicio_semana": [(INICIO + dt.timedelta(weeks=w)).isoformat() for w in semanas], "por_semana": {}}
    for k, m in sub.items():
        filas = []
        for w in semanas:
            mw = m & (T["semana"] == w)
            b, p = T["score"][mw & (T["label"] == 0)], T["score"][mw & (T["label"] == 1)]
            fila = {"benignos": len(b), "maliciosos": len(p), "mediana_maliciosos": float(np.median(p)), "mediana_benignos": float(np.median(b)),
                    "auc": _auc(T["label"][mw], T["score"][mw]), "umbral_1pct_de_esa_semana": _umbral(b, 0.01)}
            for o in OBJETIVOS:
                fila[f"fpr_{o}"], fila[f"tpr_{o}"] = float(np.mean(b >= t_pe[o])), float(np.mean(p >= t_pe[o]))
            filas.append(fila)
        der["por_semana"][k] = filas
    der["resumen"] = {}
    for k in sub:
        for o in OBJETIVOS:
            tpr = np.array([f[f"tpr_{o}"] for f in der["por_semana"][k]])
            fpr = np.array([f[f"fpr_{o}"] for f in der["por_semana"][k]])
            x = np.arange(len(semanas))
            der["resumen"][f"{k} umbral PE {o}"] = {
                "tpr_primera": float(tpr[0]), "tpr_ultima": float(tpr[-1]), "tpr_pendiente_pp_por_semana": float(100 * np.polyfit(x, tpr, 1)[0]),
                "fpr_primera": float(fpr[0]), "fpr_ultima": float(fpr[-1]), "fpr_pendiente_pp_por_semana": float(100 * np.polyfit(x, fpr, 1)[0])}
    res["deriva"] = der

    # challenge: malware evasivo, todo malicioso; "detectado" = puntuacion >= umbral
    csub = {"PE": np.ones(len(C["score"]), bool)} | {t: C["tipo"] == i for i, t in enumerate(TIPOS)}
    ch = {"muestras_PE": int(len(C["score"])), "omitidas_no_PE": omitidos, "etiquetas_no_maliciosas": int(np.sum(C["label"] != 1)), "por_subconjunto": {}}
    for k, m in csub.items():
        s = C["score"][m]
        e = {"n": int(len(s)), "cuantiles_5_25_50_75_95": np.percentile(s, [5, 25, 50, 75, 95]).tolist(), "media": float(s.mean())}
        for o in OBJETIVOS:
            for nombre, t in (("umbral_PE", t_pe[o]), ("umbral_propio", res["test"]["umbrales"][k][o]["umbral"])):
                e[f"detectado_{o}_{nombre}"] = float(np.mean(s >= t))
                e[f"evade_{o}_{nombre}"] = float(np.mean(s < t))
        e["detectado_0.5"] = float(np.mean(s >= 0.5))
        ch["por_subconjunto"][k] = e
    # el challenge cubre las semanas 0 a 63: las 52 del periodo de entrenamiento y las 12 del test
    ch["por_periodo_PE"] = {}
    for nombre, m in (("semanas_0_a_51 (periodo de entrenamiento)", C["semana"] < 52), ("semanas_52_a_63 (periodo del test)", C["semana"] >= 52)):
        s = C["score"][m]
        ch["por_periodo_PE"][nombre] = {"n": int(len(s))} | {f"detectado_{o}": float(np.mean(s >= t_pe[o])) for o in OBJETIVOS}
    res["challenge"] = ch

    # las dos puntuaciones medidas con remAny (redondeadas a 2 decimales: se da tambien el margen +-0,005)
    res["puntuaciones_argos"] = {}
    for nombre, s in (("notepad.exe", 0.03), ("AZORult", 0.93)):
        res["puntuaciones_argos"][nombre] = {
            "frente_a_umbral_PE": {o: ("alerta" if s >= t_pe[o] else "no alerta") for o in OBJETIVOS},
            "por_subconjunto": {k: {"exacta": _donde(s, ben[k], mal[k]), "margen_menos": _donde(s - 0.005, ben[k], mal[k]),
                                    "margen_mas": _donde(s + 0.005, ben[k], mal[k])} for k in sub}}

    # lo que define el entorno y lo medido
    m = _medidas()
    res["meta"] = {"fecha": dt.date.today().isoformat(), "modelo": MODELO.name, "modelo_sha256": SHA256_MODELO, "dataset": "joyce8/EMBER2024",
                   "regla": "alerta si puntuacion >= umbral; umbral = punto medio entre el k-esimo y el (k+1)-esimo benigno mas alto, k = floor(FPR*n)",
                   "bootstrap": BOOTSTRAP, "fallos_de_vectorizacion": fallos, "python": platform.python_version(), "numpy": np.__version__,
                   "ficheros_puntuados": len(list(PARCIALES.glob("*.npz"))), "bytes_datos": _bytes(DATOS), "bytes_parciales": _bytes(PARCIALES)}
    res["medidas"] = m
    SALIDA.write_text(json.dumps(_redondea(res), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"escrito {SALIDA}")


if __name__ == "__main__":
    etapa = sys.argv[1] if len(sys.argv) > 1 else "todo"
    if etapa in ("descargar", "todo"):
        descargar()
    if etapa in ("puntuar", "todo"):
        puntuar()
    if etapa in ("calcular", "todo"):
        calcular()
