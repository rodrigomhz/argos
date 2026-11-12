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
print("OK")
