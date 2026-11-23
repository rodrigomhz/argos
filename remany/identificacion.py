import hashlib
from pathlib import Path

import pyzipper
from magika import Magika

from remany import listas

# Topes de un zip de muestras (2026-11-23), los mismos que documentos.TOPE_BYTES: todo va a memoria, y una bomba zip (pocos KB que se descomprimen en GB, un truco para
# tumbar escáneres) colgaba la ventana. Se mira lo que declara cada fichero antes de leer nada; zipfile no da más bytes de los declarados (y comprueba el CRC)
TOPE_ZIP_BYTES = 1024 ** 3
TOPE_ZIP_FICHEROS = 500


class ZipDemasiadoGrande(ValueError):
    """El zip pasa de TOPE_ZIP_BYTES descomprimido o de TOPE_ZIP_FICHEROS: no se abre. El mensaje es para el usuario."""


def _bloques(f):
    while bloque := f.read(1024 * 1024):
        yield bloque


def _huellas(bloques):
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    # Un solo recorrido para las dos huellas
    for bloque in bloques:
        sha256.update(bloque)
        sha1.update(bloque)
    return sha256.hexdigest(), sha1.hexdigest()


# Extensiones que para Windows son lo mismo. Magika da una sola («DOS batch file» → ["bat"]) y un .cmd saldría como «extensión que engaña» (medido con argos-prueba.cmd).
# ponytail: solo el caso medido; otro par (p. ej. jpg/jpeg) se mide y se añade aquí cuando salga
EQUIVALENTES = {"bat": "cmd", "cmd": "bat"}


def _extensiones_esperadas(tipo):
    """Las extensiones de Magika para este tipo y sus equivalentes (sin repetir)."""
    return tipo.extensions + [EQUIVALENTES[e] for e in tipo.extensions if e in EQUIVALENTES and EQUIVALENTES[e] not in tipo.extensions]


def _ficha(huella256, huella1, tamano, tipo, nombre):
    """Lo igual para un fichero del disco y para unos bytes: tipo, aviso de extensión y listas."""
    extension = Path(nombre).suffix.lower().lstrip(".")
    esperadas = _extensiones_esperadas(tipo)
    return {
        "sha256": huella256,
        "sha1": huella1,
        "bytes": tamano,
        "tipo": f"{tipo.description} ({tipo.group})",
        "extension_engana": bool(esperadas) and extension not in esperadas,
        "extensiones_esperadas": esperadas,
        "malwarebazaar": listas.en_malwarebazaar(huella256),
        "circl": listas.en_circl(huella1),
    }


def identificar(ruta):
    ruta = Path(ruta)
    with ruta.open("rb") as f:
        huella256, huella1 = _huellas(_bloques(f))
    tipo = Magika().identify_path(ruta).output
    return _ficha(huella256, huella1, ruta.stat().st_size, tipo, ruta.name)


def miembros_zip(ruta_zip, clave):
    """(nombre dentro del zip, bytes) de cada fichero del zip. Todo en memoria: nada se escribe al disco. ZipDemasiadoGrande, antes de leer nada, si pasa de los topes."""
    with pyzipper.AESZipFile(ruta_zip) as z:
        z.setpassword(clave.encode())
        ficheros = [info for info in z.infolist() if not info.is_dir()]
        total = sum(info.file_size for info in ficheros)
        if len(ficheros) > TOPE_ZIP_FICHEROS or total > TOPE_ZIP_BYTES:
            cuantos = f"{len(ficheros)} {'fichero' if len(ficheros) == 1 else 'ficheros'}"
            raise ZipDemasiadoGrande(f"el zip diría que lleva {cuantos} y {total / 1024 ** 2:.0f} MB descomprimido, más del tope ({TOPE_ZIP_FICHEROS} ficheros "
                                     f"y {TOPE_ZIP_BYTES // 1024 ** 2} MB): puede ser una bomba zip, y no se abre")
        for info in ficheros:
            yield info.filename, z.read(info)


def identificar_datos(datos, nombre, magika):
    """La misma ficha que identificar(), para unos bytes que ya están en memoria."""
    huella256, huella1 = _huellas([datos])
    tipo = magika.identify_bytes(datos).output
    return _ficha(huella256, huella1, len(datos), tipo, nombre)


def identificar_zip(ruta_zip, clave):
    """[(nombre dentro del zip, ficha)] de cada fichero del zip."""
    magika = Magika()
    return [(nombre, identificar_datos(datos, nombre, magika)) for nombre, datos in miembros_zip(ruta_zip, clave)]
