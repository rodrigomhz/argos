"""Prueba del MCP como lo usa Claude Code (2026-11-26, Calvo: «que remAny dé directrices de análisis al modelo»): arranca «python -m remany mcp» por stdio y hace,
mensaje a mensaje, lo que haría el modelo con el prompt «descarga»: conectarse (y recibir las directrices), pedir el prompt y llamar a identifica, estatico y
recomposicion. Escribe la conversación en evaluacion/mcp-descarga.txt (lo que el modelo recibe, legible) y comprueba lo que tiene que llevar.

Por defecto, con el binder de prueba de la demo (sin malware: un lanzador sin firma con git-bash.exe en base64 dentro).

  python -X utf8 evaluacion/prueba_mcp_descarga.py [RUTA] [--clave CLAVE]
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

AQUI = Path(__file__).resolve().parent
DEMO = Path.home() / "remany-datos" / "demo" / "binder-demo.zip"


class Servidor:
    """«python -m remany mcp» como proceso aparte: una petición JSON-RPC por línea en su entrada y una respuesta por línea en su salida."""

    def __init__(self):
        self.proceso = subprocess.Popen([sys.executable, "-X", "utf8", "-m", "remany", "mcp"], cwd=AQUI.parent, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True, encoding="utf-8")
        self.numero = 0

    def pedir(self, metodo, params=None):
        self.numero += 1
        self.proceso.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.numero, "method": metodo, "params": params or {}}, ensure_ascii=False) + "\n")
        self.proceso.stdin.flush()
        respuesta = json.loads(self.proceso.stdout.readline())
        assert respuesta["id"] == self.numero and "error" not in respuesta, respuesta
        return respuesta["result"]

    def herramienta(self, nombre, argumentos):
        r = self.pedir("tools/call", {"name": nombre, "arguments": argumentos})
        assert not r.get("isError"), r
        return json.loads(r["content"][-1]["text"])

    def cerrar(self):
        self.proceso.stdin.close()
        self.proceso.wait(timeout=30)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("ruta", nargs="?", default=str(DEMO))
    p.add_argument("--clave", default="infected")
    a = p.parse_args()
    texto, servidor = [], Servidor()
    try:
        inicio = servidor.pedir("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "prueba", "version": "1"}})
        texto += ["== Al conectarse, el modelo recibe las directrices de remAny (instructions):", inicio["instructions"], ""]
        prompts = [x["name"] for x in servidor.pedir("prompts/list")["prompts"]]
        guion = servidor.pedir("prompts/get", {"name": "descarga", "arguments": {"ruta": a.ruta}})["messages"][0]["content"]["text"]
        texto += [f"== Prompts que ofrece: {', '.join(prompts)}. El de «descarga», con la ruta:", guion, ""]
        argumentos = {"ruta": a.ruta, "clave": a.clave}
        identifica = servidor.herramienta("identifica", argumentos)
        estatico = servidor.herramienta("estatico", {**argumentos, "partes": ["pe", "firma", "defender", "yara", "ember"]})  # sin capa: tarda minutos
        veredictos = [(i["nombre"], i["veredicto"]["veredicto"], [r["id"] for r in i["veredicto"]["reglas"] if r["nivel"] != "sin indicios"]) for i in estatico]
        texto += ["== Paso 1-2: identifica y estatico", f"huella: {identifica[0]['identificacion']['sha256']}",
                  *[f"{nombre}: veredicto de remAny {v.upper()} (reglas: {', '.join(reglas) or 'ninguna'})" for nombre, v, reglas in veredictos], ""]
        r = servidor.herramienta("recomposicion", {**argumentos, "abrir": True})
        texto += ["== Paso 3-5: recomposicion", f"estado: {r['estado']}", f"con_malware: {r.get('con_malware')}", f"aviso: {r.get('aviso')}",
                  *[f"  {c['nombre']}: {c['decision']}{' (verificado: ' + (c['firma'] or {}).get('firmante', '').split(',')[0] + ')' if c['verificado'] else ''}"
                    for c in r["componentes"]],
                  f"siguiente_paso: {r['siguiente_paso']}"]
    finally:
        servidor.cerrar()
    salida = AQUI / "mcp-descarga.txt"
    salida.write_text("\n".join(texto) + "\n", encoding="utf-8")
    print("\n".join(texto))
    # Lo que tiene que llevar: las directrices, el prompt, y una propuesta con su orden para el usuario
    assert "no tú" in inicio["instructions"] and prompts[0] == "descarga" and a.ruta in guion
    assert r["siguiente_paso"].startswith(("El usuario puede escribir", "Queda algo", "La copia", "No queda", "No hay")), r["siguiente_paso"]
    if Path(a.ruta) == DEMO:
        assert r["estado"] == "VERIFICADO" and "--solo-verificados" in r["siguiente_paso"], r
    print(f"\nOK: escrito {salida}")


if __name__ == "__main__":
    main()
