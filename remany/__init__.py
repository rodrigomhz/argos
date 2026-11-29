__version__ = "1.0.1"

import os
from pathlib import Path

# La carpeta de datos (reglas, listas, modelos, herramientas, resultados del dinámico y el registro de la ventana): se define aquí y en ningún otro sitio.
# DATOS_ANTES es la de cuando la app se llamaba Argos: solo la mira migrar_datos()
DATOS = Path.home() / "remany-datos"
DATOS_ANTES = Path.home() / "argos-datos"


def migrar_datos():
    """Pasa los datos de cuando la app se llamaba Argos a la carpeta de remAny: si existe DATOS_ANTES y no DATOS, la renombra. En la misma unidad es instantáneo;
    copiarla volvería a ocupar (y a bajar) decenas de GB. Si ya está hecho o no hay nada que pasar, no hace nada.

    Si no puede renombrarla (un fichero de dentro abierto) lanza OSError con el motivo, y quien llama NO debe seguir: lo primero que escribiera crearía DATOS vacía,
    y desde entonces no se volvería a migrar y habría que bajarlo todo otra vez. Se llama al principio de cada punto de entrada, nunca al importar: importar no mueve nada.
    """
    if DATOS.exists() or not DATOS_ANTES.exists():  # ponytail: con las dos carpetas no mezcla ni avisa, y la vieja se queda donde está. Mejorar: avisar de que sobra
        return
    try:
        os.rename(DATOS_ANTES, DATOS)  # rename y no replace: si DATOS apareciera justo ahora, falla en vez de pisarla
    except OSError as error:
        raise OSError(f"no se pudo renombrar {DATOS_ANTES} a {DATOS} ({error.strerror or 'error del sistema'}): cierra lo que tenga abierto algún fichero de esa carpeta y repite") from error


def nombres_de_clave(variable):
    """Los nombres con los que puede estar puesta la clave de API de `variable` (REMANY_...): ese y el de cuando la app se llamaba Argos (ARGOS_...)."""
    return variable, "ARGOS_" + variable.removeprefix("REMANY_")


def clave_de_api(variable):
    """La clave de API de `variable` (REMANY_ABUSECH_KEY, REMANY_VT_KEY), sin espacios en los extremos; si esa no está, la ARGOS_ equivalente: quien la puso con setx cuando
    la app se llamaba Argos no tiene que ponerla otra vez. Una cadena vacía si no hay ninguna."""
    for nombre in nombres_de_clave(variable):
        clave = (os.environ.get(nombre) or "").strip()
        if clave:
            return clave
    return ""
