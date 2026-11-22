# Se lanza con: python tests/test_comparar.py (no ejecuta nada: la máquina aislada, el informe del dinámico y los indicadores son de mentira)
from unittest import mock

from remany import comparar, dinamico, vm


def regla(id_, nivel="sospechoso"):
    return {"id": id_, "nivel": nivel, "que": id_, "prueba": f"prueba de {id_}"}


# 1. La diferencia: qué desaparece, qué sigue y qué aparece (las notas no cuentan), y la conclusión
ok = lambda *reglas: {"estado": "ok", "motivo": "", "reglas": list(reglas), "no_comprobado": []}
original = ok(regla("PERSISTENCIA"), regla("SUELTA-EJECUTABLE"), regla("RED-INTENTOS", "nota"))
d = comparar.diferencia(original, ok(regla("RED-INTENTOS", "nota")))
assert d["desaparece"] == ["PERSISTENCIA", "SUELTA-EJECUTABLE"] and d["sigue"] == d["aparece"] == [], d
assert d["conclusion"].startswith("en esta ejecución, la reconstrucción no hizo nada de lo que delató al original (2 reglas)") and "no limpia" in d["conclusion"], d
d = comparar.diferencia(original, ok(regla("PERSISTENCIA"), regla("INYECCION")))
assert d["desaparece"] == ["SUELTA-EJECUTABLE"] and d["sigue"] == ["PERSISTENCIA"] and d["aparece"] == ["INYECCION"] and "no vale" in d["conclusion"], d
assert comparar.diferencia(ok(), ok())["conclusion"].startswith("no comparable: el original no hizo nada")
assert comparar.diferencia(original, {**ok(), "estado": "tiempo agotado"})["conclusion"].startswith("no comparable: alguna de las dos")

# 2. Comparar: el original y la candidata, cada una con su clave y en la máquina pedida; el veredicto, sin estático
lanzadas = []


def analizar_de_mentira(fichero, clave, tiempo, aviso=None):
    lanzadas.append((fichero, clave, tiempo))
    if aviso:
        aviso("ejecutando")
    return {"resultados": fichero, "estado": "ok", "motivo": "", "maquina": "sandbox", "red_falsa": False}


informes = {"original.zip": {"hosts_muestra": [], "urls_muestra": [], "persiste": True}, "candidata.exe": {"hosts_muestra": [], "urls_muestra": [], "persiste": False}}


def decidir_de_mentira(informe, din, indicadores, estado, maquina, red_falsa):
    assert informe == {}  # sin estático
    return {"veredicto": "x", "reglas": [regla("PERSISTENCIA")] if din["persiste"] else [], "no_comprobado": []}


avisos = []
with mock.patch.object(dinamico, "analizar", analizar_de_mentira), mock.patch.object(dinamico, "informe", lambda carpeta: informes[carpeta]), \
        mock.patch.object(comparar.analisis, "indicadores", lambda hosts, sin_red, urls=(): {}), mock.patch.object(comparar.veredicto, "decidir", decidir_de_mentira):
    c = comparar.comparar("original.zip", "candidata.exe", "infected", None, "sandbox", 90, True, avisos.append)
assert lanzadas == [("original.zip", "infected", 90), ("candidata.exe", None, 90)], lanzadas
assert c["desaparece"] == ["PERSISTENCIA"] and c["nota"] == comparar.NOTA and avisos == ["original: ejecutando", "candidata: ejecutando"], c

# 3. En la VM va vm.analizar; si no se puede ejecutar, ErrorComparar con el motivo
with mock.patch.object(vm, "analizar", side_effect=vm.ErrorVM("no hay VM de análisis")):
    try:
        comparar.comparar("a.zip", "b.zip", "infected", "infected", "vm")
        raise AssertionError("tenía que fallar")
    except comparar.ErrorComparar as error:
        assert str(error) == "no hay VM de análisis", error
print("OK")
