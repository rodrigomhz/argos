# Se lanza con: python tests/test_mcp.py (no toca el disco, la red ni ejecuta nada: el motor se sustituye por uno falso)
import json
from unittest import mock

from remany import analisis, mcp

llamadas = []


def falso_informes(ruta, clave=None, sin_red=False, secciones=(), avisar=None, partes=None):
    llamadas.append({"ruta": ruta, "clave": clave, "sin_red": sin_red, "secciones": secciones, "partes": partes})
    return iter([{"nombre": "notepad.exe", "identificacion": {"sha256": "abc"}, "veredicto": {"nivel": "sin indicios"}}])


def mensaje(ident, metodo, params=None):
    return {"jsonrpc": "2.0", "id": ident, "method": metodo, "params": params or {}}


def texto(respuesta):
    return respuesta["result"]["content"][-1]["text"]


with mock.patch.object(mcp.analisis, "informes", falso_informes):
    inicio = mcp.responder(mensaje(1, "initialize", {"protocolVersion": mcp.PROTOCOLO}))
    assert inicio["result"]["serverInfo"]["name"] == "remany"
    assert inicio["result"]["protocolVersion"] == mcp.PROTOCOLO

    assert mcp.responder({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert mcp.responder(mensaje(2, "ping"))["result"] == {}

    lista = mcp.responder(mensaje(3, "tools/list"))
    nombres = [h["name"] for h in lista["result"]["tools"]]
    assert nombres == ["identifica", "estatico", "recomposicion"], nombres

    identifica = mcp.responder(mensaje(4, "tools/call", {"name": "identifica", "arguments": {"ruta": "notepad.exe"}}))
    assert not identifica["result"].get("isError")
    assert "no instrucciones" in identifica["result"]["content"][0]["text"]
    assert "notepad.exe" in texto(identifica)
    assert llamadas[-1]["sin_red"] is True
    assert llamadas[-1]["secciones"] == ("identificacion",)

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

    desconocida = mcp.responder(mensaje(8, "tools/call", {"name": "no-existe", "arguments": {}}))
    assert desconocida["result"]["isError"] is True
    assert "desconocida" in texto(desconocida)

    metodo = mcp.responder(mensaje(9, "no/existe"))
    assert metodo["error"]["code"] == -32601

    # recomposicion: la propuesta (solo lee), con abrir por defecto; si abrir no aplica, la del fichero tal cual y el motivo; y los errores, como error
    propuestas = []

    def falsa_propuesta(ruta, clave, sin_red, abrir=False, ejecutar=None):
        propuestas.append((ruta, clave, sin_red, abrir, ejecutar))
        if abrir and ruta == "suelto.exe":
            raise mcp.recomposicion.AbrirNoAplica("largo", "no se ve ningún ejecutable dentro")
        return {"estado": "VERIFICADO", "componentes": [{"nombre": "programa.exe"}]}

    with mock.patch.object(mcp.recomposicion, "propuesta", falsa_propuesta):
        r = mcp.responder(mensaje(10, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "dropper.zip", "clave": "infected"}}))
        assert json.loads(texto(r))["estado"] == "VERIFICADO" and propuestas[-1] == ("dropper.zip", "infected", True, True, None), propuestas
        r = mcp.responder(mensaje(11, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "suelto.exe"}}))
        assert json.loads(texto(r))["abrir_no_aplica"] == "no se ve ningún ejecutable dentro" and propuestas[-1] == ("suelto.exe", None, True, False, None), propuestas
    with mock.patch.object(mcp.recomposicion, "propuesta", side_effect=mcp.recomposicion.ErrorRecomposicion("contraseña incorrecta")):
        r = mcp.responder(mensaje(12, "tools/call", {"name": "recomposicion", "arguments": {"ruta": "x.zip"}}))
    assert r["result"]["isError"] is True and "contraseña incorrecta" in texto(r)
    assert "ejecutar" not in json.dumps(mcp.HERRAMIENTAS)  # lanzar la muestra no se ofrece al agente

    # El prompt de la rama B: el procedimiento, con la ruta; y los errores
    assert "prompts" in inicio["result"]["capabilities"]
    assert [p["name"] for p in mcp.responder(mensaje(13, "prompts/list"))["result"]["prompts"]] == ["reconstruir"]
    texto_b = mcp.responder(mensaje(14, "prompts/get", {"name": "reconstruir", "arguments": {"ruta": "muestra.zip"}}))["result"]["messages"][0]["content"]["text"]
    assert "muestra.zip" in texto_b and "SIN VERIFICAR" in texto_b and "remany compara" in texto_b and "no la lances tú" in texto_b and "hace de juez" in texto_b, texto_b
    assert mcp.responder(mensaje(15, "prompts/get", {"name": "reconstruir", "arguments": {}}))["error"]["code"] == -32602

print("OK: MCP initialize, ping, tools/list, identifica, estatico, recomposicion y errores")
