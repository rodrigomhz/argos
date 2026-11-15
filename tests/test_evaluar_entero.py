# Se lanza con: python tests/test_evaluar_entero.py (no lee el equipo: los programas y sus rutas son inventados)
# El reparto de los legítimos sin firma entre programas (evaluacion/evaluar_entero.py, 2026-11-12): el tope más pequeño que llega a n, el mismo para todos,
# y en cada programa, repartidos a lo largo de su lista
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluacion"))
import evaluar_entero  # noqa: E402

por_programa = {"git": [f"g{i}" for i in range(10)], "Bonsai": ["b0", "b1"], "c": ["c0"]}
assert evaluar_entero._repartir(por_programa, 7) == [("Bonsai", "b0"), ("Bonsai", "b1"), ("c", "c0"), ("git", "g0"), ("git", "g2"), ("git", "g4"), ("git", "g6")], \
    "tope 4: los 2 de Bonsai, el de c y 4 de git, uno de cada dos"
assert evaluar_entero._repartir(por_programa, 4) == [("Bonsai", "b0"), ("Bonsai", "b1"), ("c", "c0"), ("git", "g0")], "tope 2, y se corta en n"
assert evaluar_entero._repartir({"a": ["a0", "a1"]}, 5) == [("a", "a0"), ("a", "a1")], "si no llega a n, todos"
assert evaluar_entero._repartir({}, 5) == []

# El dinámico de «calcular» se recalcula desde lo que trajo la VM (2026-11-13): de un resultado ya grabado cuenta lo que diga el código de hoy de su carpeta, no lo que
# guardó entonces; sin la carpeta, lo guardado. Y las falsas alarmas de los legítimos salen igual, de los JSON de LEGITIMOS_DINAMICO: cuentan los «ok» con carpeta
import json  # noqa: E402
import tempfile  # noqa: E402

with tempfile.TemporaryDirectory() as temporal:
    base = Path(temporal)

    def cruda(nombre, escribe):
        """Una carpeta como la que trae la VM con Noriben: la muestra arranca y escribe ese fichero."""
        carpeta = base / "crudo" / nombre
        carpeta.mkdir(parents=True)
        datos = {"processes": [{"timestamp": "19:39:09,5", "process": "cmd.exe", "pid": "6056", "cmdline": r'"C:\remany-trabajo\muestra\x.exe"', "child_pid": "5460"}],
                 "files": [{"timestamp": "19:39:10,1", "operation": "CreateFile", "process": "x.exe", "pid": "5460", "path": escribe}],
                 "registry": [], "network": [], "unique_hosts": []}
        (carpeta / "Noriben_t.json").write_text(json.dumps(datos), encoding="utf-8")
        return str(carpeta)

    suelta, inocente, guardado = cruda("suelta", r"%AppData%\a.exe"), cruda("inocente", r"%AppData%\notas.txt"), {"hosts_muestra": ["de-entonces.example"]}
    din, ind, de_la_vm = evaluar_entero._recalculado({"carpeta": suelta, "dinamico": guardado, "indicadores": None})
    assert de_la_vm and din["ficheros"][0]["ruta"] == r"%AppData%\a.exe" and ind == {"hosts": [], "recortado": False}, (de_la_vm, din, ind)
    assert evaluar_entero._recalculado({"carpeta": str(base / "no-esta"), "dinamico": guardado, "indicadores": None}) == (guardado, None, False)
    legitimos = base / "experimentos"
    for carpeta, nombre, resultado in (
        ("benignos-dinamico", "a-noriben.json", {"estado": "ok", "motor": "noriben", "carpeta": inocente, "veredicto": "sospechoso"}),  # el veredicto que guardó no cuenta
        ("benignos-dinamico", "a-capesolo-sin-fakenet.json", {"estado": "ok", "motor": "capesolo", "carpeta": suelta, "veredicto": "sin indicios"}),
        ("benignos-dinamico", "a-capesolo.json", {"estado": "ok", "motor": "capesolo", "carpeta": suelta}),  # una repetición que no es de LEGITIMOS_DINAMICO
        ("sin-firma-capesolo", "0123.json", {"estado": "error", "carpeta": inocente}),
        ("sin-firma-capesolo", "4567.json", {"estado": "ok", "carpeta": str(base / "no-esta")}),
        ("sin-firma-capesolo", "89ab.json", {"error": "ErrorVM: no arrancó"}),
    ):
        (legitimos / carpeta).mkdir(parents=True, exist_ok=True)
        (legitimos / carpeta / nombre).write_text(json.dumps(resultado), encoding="utf-8")
    medido = evaluar_entero.legitimos_dinamico(legitimos)
    assert medido == {"n": 2, "errores": 3, "falsas_alarmas": "1 de 2", "reglas": {"SUELTA-EJECUTABLE": 1}, "por_motor": {"capesolo": "1 de 1", "noriben": "0 de 1"}}, medido
print("OK")
