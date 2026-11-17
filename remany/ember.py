import contextlib
import functools
import io
import threading
import warnings

from remany import DATOS

CARPETA = DATOS / "modelos"
MODELO = "EMBER2024_PE.model"  # el modelo de PE (Joyce et al., KDD 2025; Apache-2.0): un solo fichero que cubre Win32, Win64 y .NET
# Fijada a una revisión de joyce8/EMBER2024-benchmark-models en HuggingFace y no a «main»: el modelo que remAny puntúa no cambia solo.
# La huella es la que publica HuggingFace para ese fichero (cabecera X-Linked-ETag) y coincide con la de la copia descargada.
# Como la URL es fija, saber si la copia está al día no necesita la red: basta comparar su SHA-256 con esta (actualiza.pendiente_modelo)
URL = "https://huggingface.co/joyce8/EMBER2024-benchmark-models/resolve/e5b945dd90e1a1a1ec0cc07b3a17b52e9ba2d0c2/EMBER2024_PE.model"
TAMANO = 3756042
_CERROJO = threading.Lock()  # ver _en_silencio
SHA256 = "4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99"


@contextlib.contextmanager
def _en_silencio():
    """Lo que el extractor de EMBER2024 y LightGBM dicen por su cuenta no sale: el informe de remAny no debe llevar líneas que no sean suyas."""
    # El extractor (ember2024/features.py) hace print("WARN: Unknown pefile warning: ...") por stdout cuando pefile avisa de algo que su lista no trae;
    # LightGBM manda sus mensajes nativos a print y los de Python a warnings.warn: las dos vías quedan cubiertas
    # redirect_stdout y catch_warnings son estado global del proceso, no de un hilo: con dos hilos a la vez, uno guardaba como «original» el StringIO del
    # otro y sys.stdout se quedaba tragándose todo para siempre (visto con evaluar_recomposicion.py --hilos 2). El cerrojo hace que nunca se crucen
    # ponytail: mientras uno puntúa, lo que imprima otro hilo se pierde; mejorar con logging propio (lightgbm.register_logger)
    with _CERROJO, warnings.catch_warnings(), contextlib.redirect_stdout(io.StringIO()):
        warnings.simplefilter("ignore")
        yield


@functools.cache  # el modelo se lee una sola vez por ejecución, aunque haya muchos ficheros (un zip); por ruta, para no guardar nunca un «falta»
def _cargar(ruta):
    import lightgbm  # perezoso, por lo mismo que el extractor en puntuar

    return lightgbm.Booster(model_file=str(ruta))


def precargar():
    """Lo que el primer puntuar() pagaría en frío, hecho antes: importar el extractor de EMBER2024 y leer el modelo. Lo llama la ventana en segundo
    plano al abrirse, y no frena su hilo principal (con thrember entero, la parada más larga medida fue de 57 ms). No puntúa nada ni cambia ningún
    resultado: es el mismo import y la misma caché de _cargar; si algo falla aquí, puntuar() lo dirá cuando toque."""
    from remany import ember2024  # noqa: F401

    ruta = CARPETA / MODELO
    if ruta.is_file():
        _cargar(ruta)


def _rasgos(datos):
    """Los ~2.500 rasgos de EMBER2024 de unos bytes, con el extractor copiado en remany/ember2024 (el de thrember, sin cambios)."""
    # Imports aquí y no arriba: numpy, pefile, signify y scikit-learn (su FeatureHasher) solo hacen falta al puntuar, y «remany actualiza», «remany
    # identifica» y el aviso de antes de analizar no los necesitan
    import numpy as np

    from remany.ember2024 import PEFeatureExtractor, features

    if not isinstance(features.re, _ReRapido):
        features.re = _ReRapido(features.re)
    return np.array(PEFeatureExtractor().feature_vector(datos), dtype=np.float32)


class _ReRapido:
    """El módulo re para el extractor de EMBER2024, con search(patrón ya compilado, texto) llamado directamente: patrón.search(texto).

    El extractor hace re.search(r, s) con cada uno de sus ~40 patrones compilados y cada cadena del fichero (12 millones de llamadas con un ejecutable de
    7 MB), y cada una pasaba por la caché de re: un 32 % del tiempo de EMBER2024 (medido el 2026-11-17, de 20,4 s a 13,8 s con 14 ejecutables). Mismo
    resultado por definición, y los vectores salen idénticos. Se cambia aquí y no en remany/ember2024, que es copia exacta del original (test_ember.py).
    """

    def __init__(self, modulo):
        self._re = modulo

    def __getattr__(self, nombre):
        return getattr(self._re, nombre)

    def search(self, patron, texto, flags=0):
        if isinstance(patron, self._re.Pattern) and not flags:
            return patron.search(texto)
        return self._re.search(patron, texto, flags)


def puntuar(datos):
    """{"estado": "ok", "puntuacion": de 0 (parece legítimo) a 1 (parece malware)} o {"estado": "no disponible" | "error", "detalle": ...}.

    Trabaja con los bytes en memoria y no escribe nada en el disco: vale igual para un fichero suelto que para un miembro de un zip.
    """
    ruta = CARPETA / MODELO
    if not ruta.is_file():
        return {"estado": "no disponible", "detalle": f"falta {ruta}"}
    try:
        with _en_silencio():
            return {"estado": "ok", "puntuacion": float(_cargar(ruta).predict([_rasgos(datos)])[0])}  # lo mismo que hacía thrember.predict_sample
    except Exception as error:
        # Aquí sí se captura Exception: el extractor saca ~2.500 características con pefile, signify y expresiones regulares de bytes que controla
        # quien hizo la muestra y no documenta qué lanza (medido: IndexError con un fichero vacío; pefile puede dar AttributeError con
        # cabeceras rotas), y una muestra malformada no puede tumbar el informe entero. También cubre una instalación rota (ImportError)
        # o un modelo corrupto (LightGBMError): salen como «error» con su motivo, no como traza
        return {"estado": "error", "detalle": f"{type(error).__name__}: {error}"}
