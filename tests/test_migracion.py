# Se lanza con: python tests/test_migracion.py (no toca tu carpeta de datos: todo va en una carpeta temporal, con DATOS y DATOS_ANTES sustituidas, o en procesos aparte con otro USERPROFILE)
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

import remany
from remany import __main__ as principal
from remany import mcp, ventana

tmp = Path(tempfile.mkdtemp(prefix="remany-test-migracion-"))
abiertos = []  # ficheros que se dejan abiertos a propósito: Windows no renombra una carpeta que tiene dentro un fichero abierto


def preparar(nombre, vieja=True, nueva=False):
    """Una carpeta de trabajo con DATOS_ANTES (dos ficheros y una subcarpeta) y/o DATOS; devuelve (carpeta de trabajo, DATOS, DATOS_ANTES).
    Como la carpeta de trabajo hace de «home», en un proceso aparte con USERPROFILE puesto a ella Path.home() da estas mismas rutas."""
    base = tmp / nombre
    datos, antes = base / "remany-datos", base / "argos-datos"
    if vieja:
        (antes / "listas").mkdir(parents=True)
        (antes / "listas" / "uno.bin").write_bytes(b"\x00\x01" * 1000)
        (antes / "ultima-comprobacion").write_bytes(b"")
    if nueva:
        datos.mkdir(parents=True)
        (datos / "propio.txt").write_text("ya estaba", encoding="utf-8")
    base.mkdir(parents=True, exist_ok=True)
    return base, datos, antes


def contenido(carpeta):
    """{ruta relativa: bytes} de todo lo que hay dentro."""
    return {str(p.relative_to(carpeta)): p.read_bytes() for p in sorted(carpeta.rglob("*")) if p.is_file()}


@contextlib.contextmanager
def en(datos, antes):
    """remany.DATOS y remany.DATOS_ANTES apuntando a estas rutas mientras dura el with (migrar_datos las lee al llamarse)."""
    with mock.patch.object(remany, "DATOS", datos), mock.patch.object(remany, "DATOS_ANTES", antes):
        yield


def abrir_dentro(antes):
    """Deja abierto un fichero de la carpeta vieja: como un proceso que la esté usando."""
    abiertos.append(open(antes / "listas" / "uno.bin", "rb"))


try:
    # 1. Solo existe la vieja: se renombra entera (mismos ficheros, mismos bytes) y deja de existir; repetirlo no hace nada
    base, datos, antes = preparar("renombra")
    esperado = contenido(antes)
    assert len(esperado) == 2, esperado
    with en(datos, antes):
        assert remany.migrar_datos() is None
        assert not antes.exists() and datos.is_dir() and contenido(datos) == esperado, (antes.exists(), datos.exists())
        assert remany.migrar_datos() is None and contenido(datos) == esperado  # ya está hecho: no hace nada

    # 2. Si ya existe la nueva no toca nada, ni la una ni la otra: no se mezcla ni se pisa
    base, datos, antes = preparar("ya-hecho", nueva=True)
    de_antes, de_ahora = contenido(antes), contenido(datos)
    with en(datos, antes):
        assert remany.migrar_datos() is None
    assert antes.is_dir() and contenido(antes) == de_antes and contenido(datos) == de_ahora and set(de_ahora) == {"propio.txt"}

    # 3. Si no hay nada que migrar no hace nada: tampoco crea la nueva (eso lo hace quien escribe datos, cuando los baja)
    base, datos, antes = preparar("nada", vieja=False)
    with en(datos, antes):
        assert remany.migrar_datos() is None
    assert not datos.exists() and not antes.exists()

    # 4. Si el renombrado falla (un fichero de dentro abierto) lanza OSError con el motivo y NO deja la nueva vacía: la vieja sigue entera y se puede reintentar
    base, datos, antes = preparar("falla")
    esperado = contenido(antes)
    abrir_dentro(antes)
    with en(datos, antes):
        try:
            remany.migrar_datos()
            raise AssertionError("debía fallar con un fichero de dentro abierto")
        except OSError as error:
            assert str(antes) in str(error) and str(datos) in str(error) and "abierto" in str(error), error
        assert not datos.exists(), "no puede quedar una carpeta nueva vacía: la próxima vez ya no migraría y habría que bajarlo todo otra vez"
        assert antes.is_dir() and contenido(antes) == esperado
        abiertos.pop().close()  # quien lo tenía abierto lo cierra: el mismo intento sale bien
        assert remany.migrar_datos() is None and not antes.exists() and contenido(datos) == esperado

    # 5. Los tres puntos de entrada la llaman lo primero y, si falla, no siguen. La terminal: --version sale siempre, así que si migró es porque lo hizo antes del parser
    def terminal():
        sys.argv = ["remany", "--version"]
        salida = io.StringIO()
        try:
            with contextlib.redirect_stdout(salida):
                principal.main()
        except SystemExit as error:
            return error.code, salida.getvalue()
        raise AssertionError("--version siempre sale")

    base, datos, antes = preparar("terminal")
    esperado = contenido(antes)
    with en(datos, antes):
        assert terminal() == (0, f"remany {remany.__version__}\n") and not antes.exists() and contenido(datos) == esperado
    base, datos, antes = preparar("terminal-falla")
    abrir_dentro(antes)
    with en(datos, antes):
        codigo, salida = terminal()
        assert isinstance(codigo, str) and codigo.startswith("error: no se pudo renombrar") and salida == "", (codigo, salida)  # sys.exit(texto): stderr y código 1
        assert not datos.exists() and antes.is_dir()
    abiertos.pop().close()

    # La ventana: si falla, el cuadro nativo y no se abre ni se configura el registro (que crearía la carpeta vacía); si va bien, ya está migrada cuando se crea la ventana
    base, datos, antes = preparar("ventana-falla")
    abrir_dentro(antes)
    with en(datos, antes), mock.patch.object(ventana, "REGISTRO", datos / "remany-ventana.log"), mock.patch.object(ventana, "aviso_nativo") as aviso, \
            mock.patch.object(ventana, "configurar_registro", side_effect=AssertionError("el registro crearía la carpeta de datos vacía")), \
            mock.patch.object(ventana.webview, "create_window", side_effect=AssertionError("la ventana no se abre")) as crear:
        assert ventana.main() is None
        [(titulo, texto)] = [llamada.args for llamada in aviso.call_args_list]
        assert titulo == ventana.TITULO == "remAny" and str(antes) in texto and str(datos) in texto, (titulo, texto)
        crear.assert_not_called()
    assert not datos.exists() and antes.is_dir()
    abiertos.pop().close()

    class Sentinela(Exception):
        """Lo que lanza la ventana falsa para que main() no siga."""

    base, datos, antes = preparar("ventana")
    esperado = contenido(antes)
    migrada = []

    def crear_ventana(*args, **kwargs):
        migrada.append(datos.is_dir() and not antes.exists())
        raise Sentinela

    with en(datos, antes), mock.patch.object(ventana, "configurar_registro"), mock.patch.object(ventana.webview, "create_window", crear_ventana):
        try:
            ventana.main()
            raise AssertionError("la ventana falsa debía cortar main()")
        except Sentinela:
            pass
    assert migrada == [True] and contenido(datos) == esperado, migrada

    # El servidor MCP: servir() lee de stdin, y aquí no hay nada que leer
    class Entrada:
        def reconfigure(self, **opciones):
            pass

        def __iter__(self):
            return iter(())

    class Salida(io.StringIO):
        def reconfigure(self, **opciones):
            pass

    class EntradaProhibida:
        def reconfigure(self, **opciones):
            raise AssertionError("con la migración fallida no se llega a leer la entrada")

    base, datos, antes = preparar("mcp")
    esperado = contenido(antes)
    with en(datos, antes), mock.patch.object(sys, "stdin", Entrada()), mock.patch.object(sys, "stdout", Salida()):
        assert mcp.servir() is None
    assert not antes.exists() and contenido(datos) == esperado
    base, datos, antes = preparar("mcp-falla")
    abrir_dentro(antes)
    with en(datos, antes), mock.patch.object(sys, "stdin", EntradaProhibida()):
        try:
            mcp.servir()
            raise AssertionError("debía salir con error")
        except SystemExit as error:
            assert isinstance(error.code, str) and error.code.startswith("error: no se pudo renombrar"), error.code
    assert not datos.exists() and antes.is_dir()
    abiertos.pop().close()

    # 6. En procesos aparte, con otro USERPROFILE (Path.home() sale de ahí), como lo vive el usuario: importar NO mueve nada; la terminal migra; y con un fichero abierto sale con error y código ≠ 0
    def aparte(home, *argumentos):
        entorno = {**os.environ, "USERPROFILE": str(home), "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run([sys.executable, *argumentos], env=entorno, capture_output=True, text=True, timeout=180, cwd=Path(__file__).resolve().parent.parent)

    base, datos, antes = preparar("importa")
    esperado = contenido(antes)
    modulos = ("remany", "remany.__main__", "remany.ventana", "remany.mcp", "remany.listas", "remany.estatico", "remany.ember", "remany.herramientas", "remany.dinamico",
               "remany.actualiza", "remany.enlinea")
    r = aparte(base, "-c", "import " + ", ".join(modulos))
    assert r.returncode == 0, r.stderr[-2000:]
    assert antes.is_dir() and not datos.exists() and contenido(antes) == esperado, "importar no puede mover la carpeta de datos"
    r = aparte(base, "-m", "remany", "--version")
    assert r.returncode == 0 and r.stdout.strip() == f"remany {remany.__version__}", (r.returncode, r.stdout, r.stderr[-2000:])
    assert not antes.exists() and contenido(datos) == esperado, "la orden de la terminal tenía que migrar"

    base, datos, antes = preparar("terminal-real-falla")
    abrir_dentro(antes)
    r = aparte(base, "-m", "remany", "--version")
    assert r.returncode != 0 and "error: no se pudo renombrar" in r.stderr and r.stdout == "", (r.returncode, r.stdout, r.stderr[-2000:])
    assert not datos.exists() and antes.is_dir(), "con la migración fallida no puede quedar una carpeta nueva vacía"
    abiertos.pop().close()
finally:
    for f in abiertos:
        f.close()
    shutil.rmtree(tmp, ignore_errors=True)

print("OK")
