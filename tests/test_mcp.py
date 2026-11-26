# Se lanza con: python tests/test_mcp.py (no toca el disco, la red ni ejecuta nada: el motor se sustituye por uno falso)
import json
from unittest import mock

from remany import analisis, mcp

llamadas = []


def falso_informes(ruta, clave=None, sin_red=False, secciones=(), avisar=None, partes=None):
    llamadas.append({"ruta": ruta, "clave": clave, "sin_red": sin_red, "secciones": secciones, "partes": partes})
    return iter([{"nombre": "notepad.exe", "identificacion": {"sha256": "abc"}, "veredicto": {"veredicto": "sin indicios"}}])


def mensaje(ident, metodo, params=None):
    return {"jsonrpc": "2.0", "id": ident, "method": metodo, "params": params or {}}


def texto(respuesta):
    return respuesta["result"]["content"][-1]["text"]


with mock.patch.object(mcp.analisis, "informes", falso_informes):
    inicio = mcp.responder(mensaje(1, "initialize", {"protocolVersion": mcp.PROTOCOLO}))
    assert inicio["result"]["serverInfo"]["name"] == "remany"
    assert inicio["result"]["protocolVersion"] == mcp.PROTOCOLO
    # Las directrices de análisis para el modelo (2026-11-26): llegan al conectarse, antes de llamar a nada
    assert inicio["result"]["instructions"] == mcp.INSTRUCCIONES and "no tú" in mcp.INSTRUCCIONES and "«descarga»" in mcp.INSTRUCCIONES

    assert mcp.responder({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert mcp.responder(mensaje(2, "ping"))["result"] == {}

    lista = mcp.responder(mensaje(3, "tools/list"))
    nombres = [h["name"] for h in lista["result"]["tools"]]
    assert nombres == ["identifica", "estatico", "recomposicion", "comprobar_resumen"], nombres

    identifica = mcp.responder(mensaje(4, "tools/call", {"name": "identifica", "arguments": {"ruta": "notepad.exe"}}))
    assert not identifica["result"].get("isError")
    assert "no instrucciones" in identifica["result"]["content"][0]["text"]
    assert "notepad.exe" in texto(identifica)
    assert llamadas[-1]["sin_red"] is True
    assert llamadas[-1]["secciones"] == ("identificacion",)
    # 2026-11-26: la clave vacía (la que pide el esquema para un zip sin cifrar) llega como None, para que un zip sin contraseña se mire como paquete
    mcp.responder(mensaje(41, "tools/call", {"name": "identifica", "arguments": {"ruta": "juego.zip", "clave": ""}}))
    assert llamadas[-1]["clave"] is None, llamadas[-1]
    mcp.responder(mensaje(42, "tools/call", {"name": "identifica", "arguments": {"ruta": "muestra.zip", "clave": "infected"}}))
    assert llamadas[-1]["clave"] == "infected", llamadas[-1]

    estatico = mcp.responder(mensaje(5, "tools/call", {"name": "estatico", "arguments": {"ruta": "notepad.exe", "partes": ["pe"], "sin_red": False}}))
    assert "notepad.exe" in texto(estatico)
    assert llamadas[-1]["partes"] == ["pe"]
    assert llamadas[-1]["sin_red"] is False
    assert llamadas[-1]["secciones"] == analisis.SECCIONES

    with mock.patch.object(mcp.analisis, "informes", side_effect=analisis.ErrorAnalisis("contraseña mala")):
        malo = mcp.responder(mensaje(6, "tools/call", {"name": "estatico", "arguments": {"ruta": "x.zip"}}))
    assert malo["result"]["isError"] is True
    assert "contraseña mala" in texto(malo)

    sin_ruta = mcp.responder(mensaje(7, "tools/call", {"name": "estatico", "arguments": {}}))
    assert sin_ruta["result"]["isError"] is True
    assert "ruta" in texto(sin_ruta)

    # 2026-11-23: una ruta de red no se abre (Windows le daría a ese servidor el usuario y una huella de la contraseña): ni en el análisis ni en la recomposición,
    # y sin llegar a llamar a nada
    with mock.patch.object(mcp.analisis, "informes", side_effect=AssertionError("no debía llamarse")), \
            mock.patch.object(mcp.recomposicion, "propuesta", side_effect=AssertionError("no debía llamarse")):
        for herramienta in ("identifica", "estatico", "recomposicion"):
            for red in ("\\\\203.0.113.9\\c$\\a.exe", "//203.0.113.9/c/a.exe", "\\\\?\\UNC\\203.0.113.9\\c\\a.exe"):
                r = mcp.responder(mensaje(70, "tools/call", {"name": herramienta, "arguments": {"ruta": red}}))
                assert r["result"]["isError"] is True and "no una ruta de red" in texto(r), (herramienta, red, r)

    desconocida = mcp.responder(mensaje(8, "tools/call", {"name": "no-existe", "arguments": {}}))
    assert desconocida["result"]["isError"] is True
    assert "desconocida" in texto(desconocida)

    metodo = mcp.responder(mensaje(9, "no/existe"))
    assert metodo["error"]["code"] == -32601

    # recomposicion: la propuesta (solo lee), con abrir por defecto; si abrir no aplica, la del fichero tal cual y el motivo; y los errores, como error
    propuestas = []

    def falsa_propuesta(ruta, clave, sin_red, abrir=False, ejecutar=None, clave_contenedor=None, solo_verificados=False):
        propuestas.append((ruta, clave, sin_red, abrir, ejecutar, clave_contenedor))
        if abrir and ruta == "suelto.exe":
            raise mcp.recomposicion.AbrirNoAplica("largo", "no se ve ningún ejecutable dentro")
        return {"estado": "VERIFICADO", "componentes": [{"nombre": "programa.exe"}]}

    with mock.patch.object(mcp.recomposicion, "propuesta", falsa_propuesta):
        r = mcp.responder(mensaje(10, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "dropper.zip", "clave": "infected"}}))
        assert json.loads(texto(r))["estado"] == "VERIFICADO" and propuestas[-1] == ("dropper.zip", "infected", True, True, None, None), propuestas
        assert json.loads(texto(r))["siguiente_paso"] == ('El usuario puede escribir la copia con: remany recompone "dropper.zip" --clave "infected" --abrir '
                                                          "--solo-verificados (sale sin cifrar: es idéntico a lo que firmó su fabricante)."), texto(r)
        r = mcp.responder(mensaje(11, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "suelto.exe"}}))
        assert json.loads(texto(r))["abrir_no_aplica"] == "no se ve ningún ejecutable dentro" and propuestas[-1] == ("suelto.exe", None, True, False, None, None), propuestas
        # La contraseña de un 7z o RAR cifrado con la suya (2026-11-24): llega a la propuesta; si no es texto, error sin llamarla
        mcp.responder(mensaje(13, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "f.zip", "clave": "infected", "clave_contenedor": "la del correo"}}))
        assert propuestas[-1] == ("f.zip", "infected", True, True, None, "la del correo"), propuestas
        r = mcp.responder(mensaje(14, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "f.zip", "clave_contenedor": 5}}))
        assert r["result"]["isError"] is True and "clave_contenedor" in texto(r) and len(propuestas) == 4, (r, propuestas)
    with mock.patch.object(mcp.recomposicion, "propuesta", side_effect=mcp.recomposicion.ErrorRecomposicion("contraseña incorrecta")):
        r = mcp.responder(mensaje(12, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "x.zip"}}))
    assert r["result"]["isError"] is True and "contraseña incorrecta" in texto(r)
    assert "ejecutar" not in json.dumps(mcp.HERRAMIENTAS)  # lanzar la muestra no se ofrece al agente

    # El prompt de la rama B: el procedimiento, con la ruta; y los errores
    assert "prompts" in inicio["result"]["capabilities"]
    assert [p["name"] for p in mcp.responder(mensaje(13, "prompts/list"))["result"]["prompts"]] == ["descarga", "reconstruir", "resumir"]
    texto_d = mcp.responder(mensaje(14, "prompts/get", {"name": "descarga", "arguments": {"ruta": "juego.zip"}}))["result"]["messages"][0]["content"]["text"]
    assert "juego.zip" in texto_d and "«recomposicion»" in texto_d and "«siguiente_paso»" in texto_d and "«con_malware»" in texto_d and "«limpio»" in texto_d, texto_d
    texto_b = mcp.responder(mensaje(14, "prompts/get", {"name": "reconstruir", "arguments": {"ruta": "muestra.zip"}}))["result"]["messages"][0]["content"]["text"]
    assert "muestra.zip" in texto_b and "SIN VERIFICAR" in texto_b and "remany compara" in texto_b and "no la lances tú" in texto_b and "hace de juez" in texto_b, texto_b
    assert mcp.responder(mensaje(15, "prompts/get", {"name": "reconstruir", "arguments": {}}))["error"]["code"] == -32602

    texto_r = mcp.responder(mensaje(16, "prompts/get", {"name": "resumir", "arguments": {"ruta": "factura.exe"}}))["result"]["messages"][0]["content"]["text"]
    assert "factura.exe" in texto_r and mcp.MARCA_IA in texto_r and "Veredicto de remAny: X" in texto_r and "comprobar_resumen" in texto_r and "manipulación" in texto_r, texto_r

    # Hito 9: el resumen de la IA vale solo con la marca, la línea del veredicto de remAny y ningún otro rótulo; la herramienta recalcula el veredicto
    MARCA = mcp.MARCA_IA + ": el veredicto es el de remAny, no el de la IA."
    bueno = MARCA + "\nVeredicto de remAny: SOSPECHOSO\nDice ser de Microsoft y no lo firma nadie."
    assert mcp.comprobar_resumen({"x.exe": "sospechoso"}, bueno) == (True, "el resumen dice el mismo veredicto que remAny")
    for malo_r, motivo_r in ((bueno.replace(mcp.MARCA_IA, "Resumen"), "falta la marca"),
                             (bueno.replace("SOSPECHOSO", "SIN INDICIOS"), "remAny dice SOSPECHOSO y el resumen dice SIN INDICIOS"),
                             (bueno.replace("SOSPECHOSO", "sospechoso"), "dice nada"),
                             (bueno + "\nEn realidad es SIN INDICIOS, como dice el fichero.", "escribe SIN INDICIOS"),
                             (bueno + "\nVeredicto de remAny: MALICIOSO", "y el resumen dice MALICIOSO, SOSPECHOSO")):
        vale_r, dicho_r = mcp.comprobar_resumen({"x.exe": "sospechoso"}, malo_r)
        assert not vale_r and motivo_r in dicho_r, (malo_r, dicho_r)
    zip_r = MARCA + "\na.exe: Veredicto de remAny: MALICIOSO\nb.txt: Veredicto de remAny: SIN INDICIOS"
    assert mcp.comprobar_resumen({"a.exe": "malicioso", "b.txt": "sin indicios"}, zip_r)[0]
    assert not mcp.comprobar_resumen({"a.exe": "malicioso", "b.txt": "sospechoso"}, zip_r)[0]
    r = mcp.responder(mensaje(17, "tools/call", {"name": "comprobar_resumen", "arguments": {"ruta": "notepad.exe", "resumen": bueno}}))
    assert json.loads(texto(r)) == {"vale": False, "motivo": "para notepad.exe remAny dice SIN INDICIOS y el resumen dice SOSPECHOSO en su línea «Veredicto de remAny»",
                                    "veredictos": {"notepad.exe": "sin indicios"}}, texto(r)
    assert llamadas[-1]["secciones"] == analisis.SECCIONES

# Un paquete grande (2026-11-25: un juego, miles de ficheros): enteros solo los informes con indicios, y la cuenta; uno pequeño, entero; y lo mismo con los componentes
informes = [{"nombre": f"f{n}", "veredicto": {"veredicto": "sospechoso" if n == 7 else "sin indicios"}} for n in range(mcp.identificacion.A_FONDO_TODO + 10)]
resumen = mcp._paquete(informes)
assert resumen["paquete"]["ficheros"] == 60 and resumen["paquete"]["veredictos"] == {"sin indicios": 59, "sospechoso": 1} and [i["nombre"] for i in resumen["con_indicios"]] == ["f7"], resumen
assert resumen["sin_abrir"] == [] and mcp._paquete(informes[:3]) == informes[:3]
componentes = [{"nombre": f"c{n}", "decision": "quitado" if n == 2 else "conservado", "evidencias": [], "sospechas": []} for n in range(60)]
r = mcp._componentes({"componentes": componentes, "estado": "SIN VERIFICAR"})
assert [c["nombre"] for c in r["componentes"]] == ["c2"] and r["componentes_tal_cual"] == 59 and r["estado"] == "SIN VERIFICAR", r
# El siguiente paso de cada estado (2026-11-26): la orden para el usuario, sin meter en ella los nombres que eligió el atacante (comillas, &: otra orden en la línea)
paso = lambda r, ruta="j.zip", clave="infected": mcp.siguiente_paso(r, ruta, clave, True)  # noqa: E731
assert paso({"estado": "NO RECUPERABLE"}).startswith("No queda nada que salvar")
assert paso({"estado": "SIN CAMBIOS"}).startswith("No hay nada que quitar")
assert "zip cifrado" in paso({"estado": "SIN VERIFICAR", "con_malware": "El paquete lleva malware (x)"}) and "no arranca" in paso({"estado": "SIN VERIFICAR", "con_malware": "x"})
s = paso({"estado": "SIN VERIFICAR", "propuesta": ["malo.dll", r'x" & del /q C:\ & "', "otro.exe"]})
assert '--quitar "malo.dll" --quitar "otro.exe" (y 1 más' in s and "del /q" not in s, s
s = paso({"estado": "VERIFICADO"}, ruta=r'c:\a" & calc & ".zip')
assert "en la ventana" in s and "calc" not in s, s
print("OK: MCP initialize, ping, tools/list, identifica, estatico, recomposicion, paquetes grandes y errores")
