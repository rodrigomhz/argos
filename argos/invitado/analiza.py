"""Corre DENTRO del Espacio aislado de Windows (o de una VM): descomprime la muestra (o, sin contraseña, la copia tal cual), la ejecuta con Noriben y Process Monitor
y deja en la carpeta de resultados los registros de Noriben y un fin.json con el estado.

Uso: python analiza.py <carpeta de entrada> <carpeta de resultados>

Lo lanza argos/dinamico.py desde el anfitrión, pero no depende de él ni de ningún otro módulo de Argos: solo la biblioteca estándar y
pyzipper, que viene en la carpeta de herramientas. Por eso vale igual para el Espacio aislado que para la VM de VMware (otro lanzador,
mismo script). La carpeta de entrada lleva config.json y el zip CIFRADO (solo lectura); la de resultados es lo único que sale hacia fuera.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

# Lo único que se copia a resultados: los registros de texto de Noriben. Nunca el .pml (el binario de Procmon), ni la muestra, ni nada que ella suelte
# ponytail: el CSV de Procmon pesó 6,6 MB en 50 s de una máquina sin hacer nada; con una muestra ruidosa serán cientos. Sin tope: mejorar con uno de tamaño al copiar
REGISTROS = ("Noriben_*.txt", "Noriben_*.csv", "Noriben_*.json", "Noriben_*.log")
ARRANQUE_PROCMON = 20  # s que se suman a la cuenta de Noriben: Procmon tarda en empezar a grabar (medido ~6 s en el Espacio aislado)
MARGEN_NORIBEN = 240  # s por encima de esa cuenta: pararlo, convertir el PML a CSV y analizarlo
# Lo que se hace con cada clave de config.json (si falta o no es de ese tipo, se dice antes de empezar y no a mitad de la ejecución).
# clave puede ser null: la muestra no es un zip con contraseña y se copia tal cual en vez de descomprimirse
CLAVES = {"muestra": str, "clave": (str, type(None)), "tiempo": int, "herramientas": str, "trabajo": str, "desechable": bool}


class Fallo(Exception):
    """Algo que se sabe explicar: el texto va tal cual a fin.json."""


def leer_config(entrada):
    config = json.loads((entrada / "config.json").read_text(encoding="utf-8"))
    for clave, tipos in CLAVES.items():
        if clave not in config or not isinstance(config[clave], tipos):  # config.get daría None a una clave que falta, y «clave» admite None
            nombres = " o ".join(t.__name__ for t in (tipos if isinstance(tipos, tuple) else (tipos,)))
            raise Fallo(f"config.json: falta «{clave}» o no es de tipo {nombres}")
    return config


def aceptar_eula():
    """Process Monitor no arranca sin aceptar la licencia de Sysinternals (Noriben no pasa /AcceptEula): se anota en el registro de ESTA máquina."""
    import winreg  # solo en Windows

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Sysinternals\Process Monitor") as clave:
        winreg.SetValueEx(clave, "EulaAccepted", 0, winreg.REG_DWORD, 1)


def descomprimir(zip_cifrado, clave, destino):
    """Extrae el zip de la muestra (AES o ZipCrypto) a destino y devuelve la ruta de su único fichero."""
    import pyzipper

    try:
        with pyzipper.AESZipFile(zip_cifrado) as z:
            z.extractall(destino, pwd=clave.encode())  # extractall quita las rutas con «..» o unidad: un nombre del atacante no sale de destino
    except RuntimeError:  # pyzipper lo lanza con la contraseña mala o vacía
        raise Fallo("contraseña incorrecta") from None
    except pyzipper.BadZipFile:  # ojo: no es zipfile.BadZipFile, pyzipper lleva su propia copia
        raise Fallo("el fichero no es un zip válido o está roto") from None
    # ponytail: un zip de un solo fichero. Con varios (exe + dll) habría que elegir cuál se ejecuta; llegará con el análisis de los resultados
    ficheros = [f for f in destino.rglob("*") if f.is_file()]
    if len(ficheros) != 1:
        raise Fallo(f"el zip debe llevar un solo fichero y trae {len(ficheros)}")
    return ficheros[0]


def copiar_muestra(fichero, destino):
    """Sin contraseña la muestra no es un zip cifrado, sino el fichero suelto: se copia tal cual a destino y devuelve su ruta."""
    destino.mkdir(parents=True, exist_ok=True)
    return Path(shutil.copyfile(fichero, destino / fichero.name))  # con su nombre: su extensión decide cómo la abre Windows


def escribir_lanzador(trabajo, procmon, muestra):
    """Un .cmd que espera a que Process Monitor esté grabando y solo entonces lanza la muestra; es lo que se le da a Noriben en --cmd."""
    # Noriben lanza la muestra 3 s después de arrancar Procmon, y Procmon tarda más en empezar a grabar (medido en el Espacio aislado: ~6 s): una muestra
    # corta, como un .cmd que escribe un fichero, terminaba antes de que hubiera nada grabando y el informe salía sin ella. «procmon /WaitForIdle» espera
    # a la otra instancia, la que lanzó Noriben. De paso, el .cmd entrecomilla la ruta de la muestra, que --cmd de Noriben no admite con espacios
    ruta = trabajo / "lanza-muestra.cmd"
    # chcp 65001: cmd lee el .cmd en la página de códigos OEM y un nombre con tildes (UTF-8 aquí) saldría roto; % se duplica porque cmd lo expande
    ruta.write_bytes(f'@echo off\r\nchcp 65001 > nul\r\n"{procmon}" /WaitForIdle\r\nstart "" /wait "{str(muestra).replace("%", "%%")}"\r\n'.encode("utf-8"))
    # ponytail: Noriben parte --cmd con shlex sin comillas, así que la ruta de ESTE .cmd no puede llevar espacios (en el invitado es C:\argos-trabajo\...)
    if " " in str(ruta):
        raise Fallo(f"la carpeta de trabajo lleva espacios y Noriben no los admite: {trabajo}")
    return ruta


def ejecutar_noriben(herramientas, muestra, tiempo, trabajo, salida):
    """Noriben lanza la muestra y deja a Process Monitor grabando; escribe sus informes en salida. Devuelve su código de salida."""
    noriben = next((herramientas / "noriben").rglob("Noriben.py"), None)
    procmon = next((herramientas / "procmon").rglob("Procmon.exe"), None)
    if noriben is None or procmon is None:
        raise Fallo("faltan Noriben o Process Monitor en la carpeta de herramientas")
    salida.mkdir()  # Noriben solo crea una carpeta de profundidad: la padre (trabajo) ya existe
    lanzador = escribir_lanzador(trabajo, procmon, muestra)
    # La cuenta de Noriben empieza antes de que Procmon grabe: se le suma ARRANQUE_PROCMON para que la muestra tenga sus `tiempo` segundos
    espera = tiempo + ARRANQUE_PROCMON
    # Noriben busca Procmon.exe en el PATH y junto a sí mismo; -X utf8 (y no PYTHONUTF8, que -I ignora) para que imprimir el nombre de la muestra no lo tumbe
    entorno = {**os.environ, "PATH": str(procmon.parent) + os.pathsep + os.environ.get("PATH", "")}
    orden = [sys.executable, "-I", "-X", "utf8", str(noriben), "--cmd", str(lanzador), "--timeout", str(espera), "--output", str(salida), "--headless", "--json"]
    with (trabajo / "consola.txt").open("wb") as consola:
        try:
            return subprocess.run(orden, cwd=trabajo, env=entorno, stdout=consola, stderr=subprocess.STDOUT, timeout=espera + MARGEN_NORIBEN).returncode
        except subprocess.TimeoutExpired:
            raise Fallo(f"Noriben no terminó en {espera + MARGEN_NORIBEN} s") from None


def analizar(config, entrada, resultados):
    herramientas, trabajo = Path(config["herramientas"]), Path(config["trabajo"])
    sys.path.insert(0, str(herramientas / "python" / "Lib" / "site-packages"))  # pyzipper y Cryptodome, copiados ahí por «argos actualiza»
    if config["desechable"]:
        aceptar_eula()
    trabajo.mkdir(parents=True, exist_ok=True)
    if config["clave"] is None:
        muestra = copiar_muestra(entrada / config["muestra"], trabajo / "muestra")
    else:
        muestra = descomprimir(entrada / config["muestra"], config["clave"], trabajo / "muestra")
    salida = trabajo / "salida"
    try:
        codigo = ejecutar_noriben(herramientas, muestra, config["tiempo"], trabajo, salida)
    finally:  # también si Noriben falla o se cuelga: lo que haya llegado a escribir ayuda a ver qué pasó
        copiar_registros(salida, trabajo / "consola.txt", resultados)
    if codigo != 0:
        ultima = " ".join((trabajo / "consola.txt").read_text(encoding="utf-8", errors="replace").strip().splitlines()[-1:])
        raise Fallo(f"Noriben terminó con código {codigo}: {ultima}")
    if not list(resultados.glob("Noriben_*.txt")):
        raise Fallo("Noriben terminó sin dejar su informe de texto")


def copiar_registros(salida, consola, resultados):
    """Copia a resultados los informes de Noriben (REGISTROS) y su salida por consola; solo ficheros normales, y por nombre."""
    if consola.is_file():
        shutil.copyfile(consola, resultados / consola.name)
    for patron in REGISTROS:
        for fichero in salida.glob(patron):
            if fichero.is_file():
                shutil.copyfile(fichero, resultados / fichero.name)


def escribir_fin(resultados, estado, motivo):
    """fin.json es lo último que se escribe: el anfitrión espera a que exista. Se escribe aparte y se renombra para que no lo lea a medias."""
    temporal = resultados / "fin.json.tmp"
    temporal.write_text(json.dumps({"estado": estado, "motivo": motivo}), encoding="utf-8")
    os.replace(temporal, resultados / "fin.json")


def apagar():
    subprocess.run(["shutdown", "/s", "/t", "0"], check=False)


def main(entrada, resultados):
    entrada, resultados = Path(entrada), Path(resultados)
    desechable = False
    try:
        config = leer_config(entrada)
        desechable = config["desechable"]
        analizar(config, entrada, resultados)
        estado, motivo = "ok", ""
    except Fallo as error:
        estado, motivo = "error", str(error)
    except Exception as error:  # lo no previsto también se cuenta: el anfitrión lo lee en fin.json en vez de esperar al tiempo máximo
        estado, motivo = "error", f"{type(error).__name__}: {error}"
    escribir_fin(resultados, estado, motivo)
    # Solo se apaga una máquina que el lanzador declaró desechable: ejecutado a mano en el anfitrión, esto no lo apaga
    if desechable:
        apagar()
    return 0 if estado == "ok" else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("uso: analiza.py <carpeta de entrada> <carpeta de resultados>")
    sys.exit(main(*sys.argv[1:]))
