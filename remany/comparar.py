"""Rama B: probar una reconstrucción en la máquina aislada («remany compara»). Se ejecutan el original y la candidata, cada una desde limpio (un Espacio aislado
nuevo, o la VM vuelta a su instantánea), y se comparan las reglas del veredicto que saltan con lo que hizo cada una: qué comportamiento desaparece, cuál sigue y
cuál aparece. No dice «limpio»: dice qué dejó de verse en esa ejecución, en esa máquina y en ese tiempo. Una reconstrucción sigue siendo SIN VERIFICAR.

Sin estático (veredicto.decidir con el informe vacío), todas las reglas que pueden saltar son las del dinámico y las de sus indicadores de red.
"""
from remany import analisis, dinamico, veredicto, vm

NOTA = "Comparar en la máquina aislada no demuestra que la reconstrucción esté limpia: solo qué dejó de hacer en esta ejecución. Sigue siendo SIN VERIFICAR."


class ErrorComparar(Exception):
    """No se pudo ejecutar alguna de las dos: el mensaje sale tal cual."""


def ejecutar(fichero, clave, maquina, tiempo=dinamico.TIEMPO, sin_red=True, aviso=None):
    """Ejecuta `fichero` en la máquina aislada («sandbox» o «vm») y devuelve {"estado", "motivo", "reglas": [{"id", "nivel", "que", "prueba"}], "no_comprobado"}."""
    lanzar = dinamico.analizar if maquina == "sandbox" else vm.analizar
    try:
        r = lanzar(str(fichero), clave, tiempo, aviso=aviso)
    except (dinamico.ErrorDinamico, vm.ErrorVM) as error:
        raise ErrorComparar(str(error)) from None
    informe = dinamico.informe(r["resultados"])
    indicadores = analisis.indicadores(informe.get("hosts_muestra", []), sin_red, informe.get("urls_muestra", ())) if informe is not None else None
    decidido = veredicto.decidir({}, informe, indicadores, r["estado"], r.get("maquina"), r.get("red_falsa"))
    return {"estado": r["estado"], "motivo": r.get("motivo") or "", "reglas": decidido["reglas"], "no_comprobado": decidido["no_comprobado"]}


def diferencia(original, candidata):
    """{"desaparece", "sigue", "aparece"}: las reglas de cada ejecución (solo las que no son notas), por su id, en el orden del veredicto; y la conclusión."""
    def ids(ejecucion):
        return [r["id"] for r in ejecucion["reglas"] if r["nivel"] != "nota"]

    antes, despues = ids(original), ids(candidata)
    resultado = {"desaparece": [i for i in antes if i not in despues], "sigue": [i for i in antes if i in despues], "aparece": [i for i in despues if i not in antes]}
    if candidata["estado"] != "ok" or original["estado"] != "ok":
        conclusion = "no comparable: alguna de las dos ejecuciones no terminó bien (mira su estado)"
    elif not antes:
        conclusion = "no comparable: el original no hizo nada que delatara a remAny en esta ejecución, así que no hay con qué comparar"
    elif resultado["sigue"] or resultado["aparece"]:
        conclusion = "la reconstrucción sigue haciendo algo de lo que hace el malware (o algo nuevo): no vale"
    else:
        conclusion = f"en esta ejecución, la reconstrucción no hizo nada de lo que delató al original ({len(antes)} {'regla' if len(antes) == 1 else 'reglas'}): candidata a revisar a mano, no limpia"
    return {**resultado, "conclusion": conclusion}


def comparar(original, candidata, clave, clave_candidata, maquina, tiempo=dinamico.TIEMPO, sin_red=True, aviso=None):
    """Las dos ejecuciones y su diferencia: {"original", "candidata", "desaparece", "sigue", "aparece", "conclusion", "nota"}. ErrorComparar si no se pudo ejecutar."""
    hecho_original = ejecutar(original, clave, maquina, tiempo, sin_red, (lambda fase: aviso(f"original: {fase}")) if aviso else None)
    hecho_candidata = ejecutar(candidata, clave_candidata, maquina, tiempo, sin_red, (lambda fase: aviso(f"candidata: {fase}")) if aviso else None)
    return {"original": hecho_original, "candidata": hecho_candidata, **diferencia(hecho_original, hecho_candidata), "nota": NOTA}
