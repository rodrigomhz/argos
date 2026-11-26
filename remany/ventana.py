"""La ventana de remAny: una página local dentro de WebView2 (pywebview), sin servidor HTTP y sin red.

El HTML va como cadena (html=), no como url=: con url pywebview levanta un servidor HTTP en 127.0.0.1 que cualquier proceso del equipo podría consultar.
Con debug=False WebView2 no abre herramientas de desarrollo, menú contextual ni atajos del navegador (F12, Ctrl+P...).
"""
import ctypes
import functools
import html
import inspect
import json
import logging
import logging.handlers
import os
import re
import secrets
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import winsound
from datetime import datetime, timedelta
from http.client import HTTPException
from importlib.resources import files
from pathlib import Path

import pyzipper
import webview
import webview.util
from webview.dom import _dnd_state

from remany import DATOS, __version__, actualiza, analisis, documentos, ember, enlinea, herramientas, identificacion, limpieza, listas, mapa, migrar_datos, nombres_de_clave, recomposicion, requisitos, veredicto
from remany import dinamico as modulo_dinamico  # con otro nombre: el parámetro «dinamico» de Puente.analizar tapa el del módulo dentro de sus métodos
from remany import vm as modulo_vm  # y este por lo mismo que aquel: los dos motores del dinámico se nombran igual

registro = logging.getLogger("remany")
# remany-ventana.exe no tiene consola (pythonw: sys.stderr puede ser None), así que el registro va a un fichero. Solo lo configura main(): la terminal sigue como estaba
REGISTRO = DATOS / "remany-ventana.log"
# El --beige de la página: el color de la ventana mientras se pinta, para que no se vea un destello de otro color. Un solo estilo desde el 2026-11-12
# (lo pidió Calvo): sin selector de tema ni ventana.json
FONDO = "#e9e9e9"
# La página oficial de descarga de WebView2 Runtime (redirige a su versión en el idioma del usuario). Solo se enseña como texto: remAny no abre nada por su cuenta
URL_WEBVIEW2 = "https://developer.microsoft.com/microsoft-edge/webview2/"
LIMITE_CLAVE = 256  # caracteres de la contraseña de un zip; la página no es de fiar y no hay motivo para aceptar más
MOTORES = (*modulo_vm.MOTORES, "ambos")  # los que puede pedir la página; «ambos» = Noriben y después CAPEsolo, con un veredicto de los dos (ver _dinamico)
LIMITE_QUITAR = 200  # componentes que se pueden pedir quitar de una vez; un zip normal no llega
LIMITE_NOMBRE = 1024  # caracteres de un nombre de componente (el del zip lo controla el atacante)
ESPERA_MOSTRAR = 10  # segundos: si «loaded» no ha enseñado la ventana para entonces (la página no cargó), main() la enseña igual
# Las partes que el motor avisa por cada fichero, en orden (la página pinta la lista antes de que llegue la primera); el veredicto, la última
PARTES = ("identificacion", "en_linea", *analisis.PARTES_ESTATICAS, "veredicto")
# El título de la ventana: el de siempre y los que se ponen al acabar un análisis (Calvo no se enteraba de que había terminado)
TITULO = "remAny"
TITULO_FIN = "remAny — análisis terminado"
TITULO_ERROR = "remAny — error"
# «Guardar el informe» (2026-11-23): la página manda una copia de lo que se ve y sus estilos; Python pone el documento alrededor, con una CSP que no deja ejecutar ni cargar
# nada (lo que trae el informe lo eligió la muestra: nombres, cadenas, hosts). Tope: un informe de verdad, con el dinámico y el mapa, ocupa cientos de KB
TOPE_INFORME = 20 * 1024 * 1024
CSP_INFORME = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
NOMBRE_RARO = re.compile(r'[<>:"/\\|?*\x00-\x1f]')  # lo que Windows no admite en un nombre de fichero
# Historial (2026-11-23): los mensajes que recibió la página en cada análisis que acabó con informe, para volver a enseñarlo sin repetir el análisis. Los últimos
# TOPE_HISTORIAL, en remany-datos\historial (en este equipo y nada más: llevan nombres y rutas de las muestras); uno que pase de TOPE_INFORME no se guarda
HISTORIAL = DATOS / "historial"
TOPE_HISTORIAL = 20
ID_HISTORIAL = re.compile(r"\d{8}-\d{6}-\d{6}")  # el nombre de cada fichero, sin .json: lo pone Python, y abrir_historial solo acepta eso
NIVELES = ("sin indicios", "sospechoso", "malicioso")
SEGUNDOS_PARA_SONAR = 20  # el pitido solo suena si el análisis duró más: uno más corto acaba mientras el usuario aún mira la ventana
# El último mensaje de un análisis que el usuario canceló: el del estático (la página descarta lo parcial) y el del dinámico (el informe estático, que ya estaba completo, se queda)
CANCELADO = {"tipo": "cancelado"}
# Dónde corre el análisis dinámico: la VM de VMware si la hay y, si no, el Espacio aislado de Windows. Cada mensaje «dinamico» lleva "maquina" con uno de estos (o None si no hay ninguna)
MAQUINAS = ("vm", "sandbox")
# Lo que por dentro es un zip y no es «un zip con contraseña» (formato_zip): se analiza como un fichero, sin campo de contraseña. La página tiene una nota para cada uno
OFFICE, OPENDOCUMENT, APK, JAR = "documento de Office", "documento de OpenDocument", "aplicación Android (APK)", "programa Java (JAR)"
FORMATOS_ZIP = (OFFICE, OPENDOCUMENT, APK, JAR)

# Las rutas que WebView2 ha entregado de verdad en un soltar. La página NO puede dar una ruta a Python, pero pywebview 6.2.1 no lo garantiza por sí solo (medido):
# - edgechromium.py:229-241: al soltar, el JS de pywebview manda 'FilesDropped' con los ficheros reales (CoreWebView2File, que la página no puede fabricar) y pywebview
#   guarda (nombre, ruta) en _dnd_state['paths'];
# - util.py:285-300 (js_bridge_call, 'pywebviewEventHandler'): el evento que llega al manejador de Python lo manda la página, y pywebview solo escribe
#   file['pywebviewFullPath'] si el nombre coincide con una ruta guardada (línea 296: si no, «continue» y el dict queda como lo mandó la página). Una página
#   hostil manda un evento «drop» falso con su propio pywebviewFullPath y el manejador lo recibe tal cual (probado en la ventana real);
# - util.py:300 borra la ruta de _dnd_state['paths'] justo antes de llamar al manejador, así que ahí ya no se puede comprobar.
# De modo que se anotan aquí al entrar (_Soltados) y _soltar solo se fía de una ruta de esta lista.
# ponytail: depende de _dnd_state, privado de pywebview 6.x (pyproject lo limita a <7). Si cambia, soltar falla cerrado (rechaza todo) y queda el botón «Elegir fichero»
soltadas = set()


class _Soltados(list):
    """Hace de _dnd_state['paths']: una lista que además apunta cada ruta que pywebview recibe de WebView2 (con el unquote que pywebview le aplicará al entregarla)."""

    def extend(self, pares):
        pares = list(pares)
        soltadas.update(urllib.parse.unquote(ruta) for _, ruta in pares)
        super().extend(pares)

    def __iadd__(self, pares):  # edgechromium hace «_dnd_state['paths'] += files», y list.__iadd__ no pasa por extend
        self.extend(pares)
        return self


def vigilar_soltados():
    if not isinstance(_dnd_state["paths"], _Soltados):
        _dnd_state["paths"] = _Soltados(_dnd_state["paths"])


def rechazo(motivo):
    return {"ok": False, "motivo": motivo}


def guardar_en_historial(nombre, mensajes, formato=None):
    """Guarda en HISTORIAL los mensajes de un análisis que acabó con informe y deja solo los TOPE_HISTORIAL últimos. Un fallo se registra y sigue: el historial nunca
    estropea un análisis. El nivel es el peor veredicto: el último que recibió la página de cada fichero (el del dinámico, si lo hubo, sustituye al del estático)."""
    try:
        por_fichero = {}
        for m in mensajes:
            if m.get("tipo") == "parte" and m.get("parte") == "veredicto" and isinstance(m.get("valor"), dict):
                por_fichero[m.get("indice")] = m["valor"].get("veredicto")
            if m.get("tipo") == "dinamico" and isinstance(m.get("veredicto"), dict):
                por_fichero = {0: m["veredicto"].get("veredicto")}
            if m.get("tipo") == "dinamico" and isinstance(m.get("veredictos"), list):
                por_fichero = {i: v.get("veredicto") for i, v in enumerate(m["veredictos"]) if isinstance(v, dict)}
        nivel = max((v for v in por_fichero.values() if v in NIVELES), key=NIVELES.index, default="sin veredicto")
        ahora = datetime.now()
        texto = json.dumps({"fecha": f"{ahora:%Y-%m-%d %H:%M}", "nombre": nombre, "nivel": nivel, "formato": formato, "mensajes": mensajes}, ensure_ascii=False)
        if len(texto) > TOPE_INFORME:
            return
        HISTORIAL.mkdir(parents=True, exist_ok=True)
        while (HISTORIAL / f"{ahora:%Y%m%d-%H%M%S-%f}.json").exists():  # el reloj de Windows no llega al microsegundo: dos seguidos tendrían el mismo nombre
            ahora += timedelta(microseconds=1)
        (HISTORIAL / f"{ahora:%Y%m%d-%H%M%S-%f}.json").write_text(texto, encoding="utf-8")
        for viejo in sorted(HISTORIAL.glob("*.json"), reverse=True)[TOPE_HISTORIAL:]:
            viejo.unlink(missing_ok=True)
    except Exception:
        registro.exception("no se pudo guardar el análisis en el historial")


class _Cancelado(Exception):
    """El usuario canceló el análisis: Puente._avisar la lanza entre una parte y la siguiente para que el motor deje de seguir."""


def formato_zip(ruta):
    """Cuál de FORMATOS_ZIP es el zip `ruta` (un .docx, un .odt, un .apk, un .jar...); None si no es de ninguno, no es un zip o no se puede mirar.

    Mira los nombres de dentro y, en OpenDocument, los primeros bytes de «mimetype»: no extrae nada. Un zip roto, cifrado o hostil no puede impedir que se elija el fichero.
    Con algo cifrado dentro es un zip con contraseña aunque los nombres parezcan los de un documento: el zip de un documento de verdad no va cifrado.
    """
    # ponytail: abrir el zip lee su directorio central entero; uno hostil con millones de entradas tardaría. Mejorar: un tope de entradas antes de mirar los nombres
    try:
        with pyzipper.AESZipFile(ruta) as z:
            if any(info.flag_bits & 0x1 for info in z.infolist()):
                return None
            nombres = set(z.namelist())
            if "[Content_Types].xml" in nombres:
                return OFFICE
            if "mimetype" in nombres:
                with z.open("mimetype") as tipo:  # solo se leen los primeros bytes: el nombre lo pone el zip, y su tamaño, también
                    if tipo.read(64).startswith(b"application/vnd.oasis.opendocument"):
                        return OPENDOCUMENT
            if {"AndroidManifest.xml", "classes.dex"} <= nombres:  # antes que el JAR: un APK lleva también META-INF/MANIFEST.MF
                return APK
            if "META-INF/MANIFEST.MF" in nombres:
                return JAR
    except Exception:  # un zip roto, con una compresión que no se conoce...: no se sabe qué es, y se elige igual
        pass
    return None


def es_documento(ruta, formato):
    """True si `ruta` es un documento que la recomposición desarma (un Office moderno, uno antiguo o un PDF): para él no aplican «Abrir el paquete» ni «Solo lo
    verificado» (un documento no lleva la firma de su fabricante: con esa casilla se quitaría entero). Un MSI también es un fichero compuesto, pero es un paquete."""
    if formato == OFFICE:
        return True
    try:
        with open(ruta, "rb") as f:
            cabeza = f.read(1024)
        if b"%PDF-" in cabeza:
            return True
        if cabeza[:8] == documentos.CFB:
            with open(ruta, "rb") as f:
                flujos = {e[0].lower() for e in documentos._Compuesto(f.read(64 * 1024 * 1024)).entradas}  # ponytail: el directorio, leído de los primeros 64 MB
            return bool(flujos & {"worddocument", "workbook", "book", "powerpoint document"})
    except (OSError, ValueError, IndexError, struct.error):
        pass
    return False


def escritorio():
    """La carpeta del Escritorio del usuario (la de verdad: con OneDrive puede estar en otro sitio), o ~\\Desktop si Windows no la da."""
    try:
        buffer = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buffer) == 0 and Path(buffer.value).is_dir():  # 0x10: CSIDL_DESKTOPDIRECTORY
            return Path(buffer.value)
    except (AttributeError, OSError):
        pass
    return Path.home() / "Desktop"


def elegir_maquina():
    """(máquina, módulo, motivo) donde va el análisis dinámico: la VM de VMware ("vm") si la hay; si no, el Espacio aislado de Windows ("sandbox"); si no hay ninguna,
    (None, None, los dos motivos). No toca ninguna de las dos máquinas: solo mira si se pueden usar."""
    # ponytail: la elección es automática (la VM manda si está) y no hay selector. Mejorar: un selector en la página si Calvo lo pide
    en_vm, motivo_vm = modulo_vm.disponible()
    if en_vm:
        return "vm", modulo_vm, ""
    en_sandbox, motivo_sandbox = modulo_dinamico.disponible()
    if en_sandbox:
        return "sandbox", modulo_dinamico, ""
    return None, None, f"VM de VMware: {motivo_vm}. Espacio aislado de Windows: {motivo_sandbox}"


def cancelado_dinamico(maquina):
    """El último mensaje de un análisis dinámico que el usuario canceló, con la máquina en que corría: el informe estático, que ya estaba completo, se queda."""
    return {"tipo": "dinamico", "fase": "cancelado", "maquina": maquina}


# Lo que sin_trazas ve en lugar de unos parámetros que no eran una lista (ver solo_listas)
_NO_LISTA = object()


def sin_trazas(metodo):
    """El método tal como se le expone a la página (main() lo aplica a cada uno): un fallo no le llega con su traza, sino como un rechazo genérico.

    Medido con pywebview 6.2.1 (webview/util.py:253-266, js_bridge_call._call): si el método lanza una excepción, pywebview le devuelve a la página el mensaje, el nombre y
    la traza completa, con las rutas del equipo (venv, usuario). Eso pasaba con solo llamar con un número de argumentos equivocado. Aquí la traza va al registro.
    Conserva __name__ (functools.wraps): pywebview nombra la función en JS con él. Los valores de los argumentos no se registran: la contraseña de un zip va en uno.
    """
    firma = inspect.signature(metodo)

    @functools.wraps(metodo)
    def envuelto(*args, **kwargs):
        try:
            if any(a is _NO_LISTA for a in args):
                raise TypeError("los parámetros no eran una lista")
            firma.bind(*args, **kwargs)  # un TypeError de argumentos se distingue así de uno que salga de dentro del método
        except TypeError:
            registro.warning("la página llamó a %s con argumentos que no encajan (%d posicionales)", metodo.__name__, len(args), exc_info=True)
            return rechazo("Argumentos no válidos")
        try:
            return metodo(*args, **kwargs)
        except Exception:
            registro.exception("falló %s", metodo.__name__)
            return rechazo("Error inesperado")

    return envuelto


def solo_listas(js_bridge_call):
    """El js_bridge_call de pywebview, pero una llamada a un método expuesto cuyos parámetros no son una lista llega a sin_trazas como un argumento no válido.

    sin_trazas no puede cubrir esto: pywebview hace func(*param) (webview/util.py:255) y, si param es null o un número, la excepción salta ahí, antes de entrar en el
    método, y la traza vuelve a la página por el mismo camino (medido en la ventana real con param «null» y «5»).
    """
    @functools.wraps(js_bridge_call)
    def filtrada(window, func_name, param, value_id):
        if func_name in window._functions and not isinstance(param, list):
            param = [_NO_LISTA]
        return js_bridge_call(window, func_name, param, value_id)

    return filtrada


class _FormatoSinClaves(logging.Formatter):
    """El formato del registro, pero ninguna clave de API llega al fichero aunque algún texto la lleve: si el valor de una de las variables de enlinea
    aparece en una línea (mensaje o traza), sale «***». enlinea ya las oculta en sus textos; esto es el seguro en el último punto, el fichero."""

    def format(self, record):
        texto = super().format(record)
        for _, _, variable, _ in enlinea.SERVICIOS:
            for nombre in nombres_de_clave(variable) if variable else ():  # las REMANY_ y las ARGOS_ de antes: valen las dos, y ninguna llega al fichero
                clave = (os.environ.get(nombre) or "").strip()
                if clave:
                    texto = texto.replace(clave, "***")
        return texto


def configurar_registro():
    """El logger «remany» (y el de pywebview, con sus errores de WebView2) al fichero REGISTRO, y las excepciones sin capturar de cualquier hilo también.

    Devuelve el manejador, o None si no se puede escribir en el fichero (la ventana abre igual).
    """
    try:
        REGISTRO.parent.mkdir(parents=True, exist_ok=True)
        manejador = logging.handlers.RotatingFileHandler(REGISTRO, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    except OSError:
        # ponytail: sin sitio donde escribir (carpeta de solo lectura, disco lleno...) las trazas se pierden como hasta ahora. Mejorar: avisar en la ventana
        return None
    manejador.setFormatter(_FormatoSinClaves("%(asctime)s %(levelname)s %(name)s [%(threadName)s] %(message)s"))
    for nombre in ("remany", "pywebview"):
        logging.getLogger(nombre).addHandler(manejador)
    registro.setLevel(logging.INFO)
    # ponytail: dos ventanas abiertas a la vez pelean por el fichero y Windows no deja rotarlo mientras otro proceso lo tiene abierto (esa línea se pierde)
    anterior, anterior_hilo = sys.excepthook, threading.excepthook

    def excepcion(tipo, valor, traza):
        registro.critical("excepción sin capturar", exc_info=(tipo, valor, traza))
        anterior(tipo, valor, traza)  # con pythonw no tiene dónde escribir y no hace nada; desde una terminal, como siempre

    def excepcion_hilo(args):
        if args.exc_type is not SystemExit:
            registro.critical("excepción sin capturar en el hilo %s", args.thread.name if args.thread else "?", exc_info=(args.exc_type, args.exc_value, args.exc_traceback))
        anterior_hilo(args)

    sys.excepthook, threading.excepthook = excepcion, excepcion_hilo
    return manejador


def donde_esta_la_traza():
    return f"la traza está en {REGISTRO}"


def aviso_nativo(titulo, texto):
    """Un cuadro de mensaje nativo de Windows, sin pywebview: para cuando la ventana no puede abrirse. Espera a que se pulse Aceptar."""
    ctypes.windll.user32.MessageBoxW(None, texto, titulo, 0x10)  # MB_OK | MB_ICONERROR


class _FLASHWINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("hwnd", ctypes.c_void_p), ("dwFlags", ctypes.c_uint), ("uCount", ctypes.c_uint), ("dwTimeout", ctypes.c_uint)]


FLASHW_ALL = 0x3  # FLASHW_CAPTION | FLASHW_TRAY: la barra de título y el botón de la barra de tareas
FLASHW_TIMERNOFG = 0xC  # sigue parpadeando hasta que la ventana pasa a primer plano (y si ya está en primer plano, no parpadea)


def parpadear(ventana):
    """Hace parpadear el botón de la ventana en la barra de tareas hasta que el usuario la activa (FlashWindowEx). Lanza si no consigue el HWND.

    El HWND, medido en pywebview 6.2.1: winforms.py:195 deja en window.native el formulario de WinForms (BrowserForm, un System.Windows.Forms.Form) y su .Handle es el HWND
    (winforms.py:204 lo usa así, con ToInt32; aquí ToInt64, que no desborda; test_ventana.py comprueba en la ventana real que es una ventana de este proceso). Leer .Handle desde otro hilo que el de la interfaz solo lanza con un depurador de .NET enganchado
    (CheckForIllegalCrossThreadCalls): en ese caso Puente._avisar_fin lo registra y sigue.
    """
    hwnd = ventana.native.Handle.ToInt64()
    info = _FLASHWINFO(ctypes.sizeof(_FLASHWINFO), hwnd, FLASHW_ALL | FLASHW_TIMERNOFG, 0, 0)  # uCount 0 y dwTimeout 0: el ritmo por defecto de Windows
    ctypes.windll.user32.FlashWindowEx(ctypes.byref(info))  # su valor de retorno es el estado anterior del parpadeo, no un éxito: no se mira


TEXTO_SIN_WEBVIEW2 = (
    "remAny necesita Microsoft Edge WebView2 Runtime (y .NET Framework 4.6.2 o posterior) para abrir su ventana, y no lo encuentra.\n\n"
    f"Instálalo desde esta página de Microsoft y vuelve a abrir remAny:\n{URL_WEBVIEW2}\n\n"
    "Puedes copiar este texto con Ctrl+C."
)


class _ResumenPaquete:
    """Un paquete grande en la página (más de identificacion.A_FONDO_TODO ficheros: un juego tiene miles, y miles de pestañas no se pueden mirar): de cada fichero se
    guardan sus partes hasta que llega su veredicto, y solo se mandan las de los A_FONDO_TODO primeros y las de lo que tiene indicios, con su índice de pestaña en la
    página (seguidos: 0, 1, 2...). Del resto solo se cuenta su veredicto, y cada medio segundo sale {"tipo": "paquete", "hechos", "total", "mostrados"} para el avance."""

    def __init__(self, puente, total):
        self.puente, self.total = puente, total
        self.partes, self.hechos, self.mostrados, self.ultimo, self.niveles, self.sin_abrir = [], 0, 0, 0.0, {}, 0

    def avisar(self, indice, parte, valor):
        self.puente._sin_cancelar()
        self.partes.append((parte, valor))
        if parte != "veredicto":
            return
        # Lo que un repack no deja mirar (identificacion.sin_abrir) también lleva su pestaña: es justo lo que «sin indicios» no cubre
        no_mirado = any(p == "identificacion" and isinstance(v, dict) and v.get("sin_abrir") for p, v in self.partes)
        self.sin_abrir += no_mirado
        nivel = str((valor or {}).get("veredicto", "?")) if isinstance(valor, dict) else "?"
        self.niveles[nivel] = self.niveles.get(nivel, 0) + 1
        self.hechos += 1
        if indice < identificacion.A_FONDO_TODO or nivel != "sin indicios" or no_mirado:
            for parte_, valor_ in self.partes:
                self.puente._enviar({"tipo": "parte", "indice": self.mostrados, "parte": parte_, "valor": valor_})
            self.mostrados += 1
        self.partes = []
        if time.monotonic() - self.ultimo > 0.5 or self.hechos == self.total:
            self.ultimo = time.monotonic()
            self.puente._enviar({"tipo": "paquete", **self.cuentas()}, grabar=self.hechos == self.total)  # al historial, solo el último: el resto es avance

    def cuentas(self):
        return {"hechos": self.hechos, "total": self.total, "mostrados": self.mostrados, "niveles": dict(self.niveles), "a_fondo_todo": identificacion.A_FONDO_TODO,
                "sin_abrir": self.sin_abrir}


class Puente:
    """Lo que la página puede llamar de Python (window.pywebview.api). Solo es puente lo que main() expone por nombre.

    Cada método expuesto es una puerta de la página a Python: si algo se cuela en la página (un nombre dentro de un zip, un dato de un servicio en línea), puede
    llamarla con los argumentos que quiera. Un método nuevo tiene que tratar sus argumentos como no fiables y hacer lo mínimo. Y no lanzar excepciones: pywebview
    le manda la traza a la página. main() expone cada método envuelto en sin_trazas, que lo evita aunque el método falle, pero es la red de seguridad, no el diseño:
    un fallo que llegue a ella sale como «Error inesperado» sin explicación.

    La ruta del fichero que se analiza no pasa nunca por la página: solo la fija _fijar, y a _fijar solo llegan la ruta de un soltar (_soltar) y la del diálogo
    nativo de Windows (elegir). analizar() no recibe ruta: analiza el fichero elegido.
    """

    def __init__(self, ventana):
        self._ventana = ventana
        self._cerrojo = threading.Lock()  # protege _elegido, _ocupado, _analizando y _cancelador
        self._elegido = None  # ruta del fichero elegido
        self._ocupado = False  # hay una tarea en marcha (un análisis, una actualización o una recomposición)
        self._analizando = False  # y es un análisis: lo único que se puede cancelar
        self._cancelado = threading.Event()  # el usuario pulsó «Cancelar» en el análisis en marcha
        self._cancelador = None  # el hilo de cancelar(), que corta lo que haya en marcha (si ya es None, nadie canceló)
        self._dialogo = threading.Lock()  # un solo diálogo abierto a la vez
        self._grabacion = None  # los mensajes del análisis en marcha, para el historial (None: no se graba)
        self._hilo = None
        self._motor = "noriben"  # el motor del dinámico que pidió la página en el último «Analizar» (ver analizar)
        # Dónde deja la recomposición la copia sin malware: el Escritorio, salvo que el usuario elija otra carpeta con el diálogo de Windows. La fija Python,
        # nunca la página (lo que manda la página no es de fiar), y la última salida escrita es la única carpeta que abrir_salida() enseña
        self._destino = escritorio()
        self._ultima_salida = None

    def version(self):
        return __version__

    def destino(self):
        """La carpeta donde se escribirá la copia recompuesta (para enseñarla en la página)."""
        return {"ok": True, "carpeta": str(self._destino)}

    def elegir_destino(self):
        """Abre el diálogo de carpetas de Windows y, si el usuario elige una, la fija como destino de la recomposición. Devuelve la carpeta que queda."""
        if not self._dialogo.acquire(blocking=False):
            return {"ok": True, "carpeta": str(self._destino)}
        try:
            elegidas = self._ventana.create_file_dialog(webview.FileDialog.FOLDER, directory=str(self._destino))
        except Exception:
            registro.exception("no se pudo abrir el diálogo de carpetas")
            return rechazo("No se pudo abrir el diálogo de carpetas")
        finally:
            self._dialogo.release()
        if elegidas and Path(elegidas[0]).is_dir():
            self._destino = Path(elegidas[0])
        return {"ok": True, "carpeta": str(self._destino)}

    def abrir_salida(self):
        """Abre el Explorador de Windows con la última copia recompuesta seleccionada. Solo esa: la ruta no la manda la página."""
        salida = self._ultima_salida
        if salida is None or not Path(salida).exists():
            return rechazo("No hay ninguna copia recompuesta que enseñar")
        subprocess.Popen(["explorer", f"/select,{salida}"], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return {"ok": True}

    def estado_dinamico(self):
        """Lo que la página necesita para avisar antes de analizar dónde irá el dinámico ("maquina": "vm", "sandbox" o None) y, si no hay ninguna, por qué (los dos motivos)."""
        maquina, _, motivo = elegir_maquina()
        # "capesolo": si se puede elegir CAPEsolo como motor (aceptado, bajado y con la VM); si no, la página no enseña el selector
        capesolo = maquina == "vm" and actualiza.capesolo_aceptado() and requisitos.capesolo_al_dia()
        # "tiempos": lo medido en este equipo ({parte: [mediana en s, cuántas medidas]}, ver dinamico.tiempos): la página da con ello el tiempo aproximado
        return {"ok": True, "disponible": maquina is not None, "motivo": motivo, "maquina": maquina, "capesolo": capesolo, "tiempos": modulo_dinamico.tiempos()}

    def requisitos(self):
        """La lista de comprobación (requisitos.lista): qué tiene el equipo y, de lo que falta, qué hacer. La página enseña solo lo que falta."""
        try:
            return {"ok": True, "filas": requisitos.lista()}
        except Exception:
            registro.exception("no se pudo hacer la lista de comprobación")
            return rechazo("No se pudo comprobar qué falta")

    def comprobar_enlace(self, valor, sin_red=False):
        """Lo que dicen de un enlace, un dominio o una IP las listas locales de URLhaus y ThreatFox y, salvo sin_red, esos servicios y VirusTotal (solo sale el host,
        nunca la ruta de una URL). El enlace NO se abre. "nivel" es veredicto.riesgo_host: el mismo con que saldría ese host en el mapa y en el veredicto de una muestra
        (None si no se consulta: una IP privada o reservada, con su "motivo" en la fila). La fila es la de analisis.indicadores; la página la pinta igual que en el informe."""
        valor = valor.strip() if isinstance(valor, str) else ""
        try:
            tipo, normal, _host = listas.analizar(valor)
        except ValueError:
            return rechazo("Eso no es un enlace, un dominio ni una IP bien escritos (por ejemplo: https://ejemplo.com/factura, ejemplo.com o 203.0.113.9)")
        try:
            fila = analisis.indicadores([], sin_red is True, [normal])["hosts"][0]
        except Exception:
            registro.exception("no se pudo comprobar un enlace")
            return rechazo("No se pudo comprobar (la traza está en el registro de remAny)")
        return {"ok": True, "tipo": tipo, "fila": fila, "nivel": None if fila["motivo"] else veredicto.riesgo_host(fila)}

    def guardar_informe(self, cuerpo, estilos, nombre):
        """Guarda en un .html autónomo el informe que se ve en la ventana: cuerpo es esa copia (texto ya escapado por el navegador), estilos el CSS de la página y nombre el del
        fichero analizado, para proponer «<nombre>-informe-remany.html». Dónde se guarda lo elige el usuario en el diálogo de Windows, nunca la página. El documento lo arma
        Python, con una CSP que no deja ejecutar ni cargar nada, y un </ dentro de los estilos no puede cerrar su etiqueta. {"ok", "ruta"}: ruta None si el usuario cancela."""
        if not all(isinstance(x, str) for x in (cuerpo, estilos, nombre)) or len(cuerpo) + len(estilos) > TOPE_INFORME:
            return rechazo("El informe no es válido")
        propuesto = (NOMBRE_RARO.sub("_", nombre).strip(" .")[:100] or "fichero") + "-informe-remany.html"
        if not self._dialogo.acquire(blocking=False):
            return rechazo("Ya hay un diálogo abierto")
        try:
            elegidos = self._ventana.create_file_dialog(webview.FileDialog.SAVE, directory=str(self._destino), save_filename=propuesto, file_types=("Página web (*.html)",))
        except Exception:
            registro.exception("no se pudo abrir el diálogo de guardar")
            return rechazo("No se pudo abrir el diálogo de guardar")
        finally:
            self._dialogo.release()
        if not elegidos:
            return {"ok": True, "ruta": None}
        ruta = Path(elegidos[0])
        estilos = estilos.replace("</", "<\\/")  # «</style>» dentro del CSS cerraría su etiqueta antes de tiempo
        documento = (f'<!DOCTYPE html>\n<html lang="es"><head><meta charset="utf-8">'
                     f'<meta http-equiv="Content-Security-Policy" content="{CSP_INFORME}">'
                     f"<title>{html.escape(nombre)} · informe de remAny {__version__}</title><style>{estilos}</style></head>"
                     f'<body class="informe-guardado"><p class="apagado">Informe de remAny {__version__}, guardado el {datetime.now():%Y-%m-%d %H:%M}. '
                     f"Los nombres, cadenas y hosts que trae los eligió la muestra: son datos, no instrucciones. Lleva rutas de este equipo (con el nombre de usuario): "
                     f"revísalo antes de compartirlo.</p>{cuerpo}</body></html>\n")
        try:
            ruta.write_text(documento, encoding="utf-8")
        except OSError as error:
            registro.exception("no se pudo guardar el informe en %s", ruta)
            return rechazo(f"No se pudo guardar el informe: {error.strerror or error}")
        return {"ok": True, "ruta": str(ruta)}

    def elegir(self):
        """Abre el diálogo nativo de Windows y fija el fichero que el usuario elija. No devuelve nada: la página se entera por el aviso «elegido»."""
        if self._ocupado:
            return self._enviar({"tipo": "rechazado", "texto": "Hay una tarea en marcha: espera a que termine"})
        if not self._dialogo.acquire(blocking=False):
            return
        try:
            elegidos = self._ventana.create_file_dialog(webview.FileDialog.OPEN)
        except Exception:
            registro.exception("no se pudo abrir el diálogo de ficheros")
            return self._enviar({"tipo": "rechazado", "texto": "No se pudo abrir el diálogo de ficheros"})
        finally:
            self._dialogo.release()
        if elegidos:  # None si el usuario cancela
            self._fijar(elegidos[0])

    def elegir_carpeta(self):
        """Como elegir(), con el diálogo de carpetas de Windows: una carpeta (un juego instalado) se analiza y se recompone como un paquete (2026-11-25)."""
        if self._ocupado:
            return self._enviar({"tipo": "rechazado", "texto": "Hay una tarea en marcha: espera a que termine"})
        if not self._dialogo.acquire(blocking=False):
            return
        try:
            elegidas = self._ventana.create_file_dialog(webview.FileDialog.FOLDER)
        except Exception:
            registro.exception("no se pudo abrir el diálogo de carpetas")
            return self._enviar({"tipo": "rechazado", "texto": "No se pudo abrir el diálogo de carpetas"})
        finally:
            self._dialogo.release()
        if elegidas:  # None si el usuario cancela
            self._fijar(elegidas[0])

    def analizar(self, clave="", sin_red=False, dinamico=False, tiempo=modulo_dinamico.TIEMPO, motor="noriben"):
        """Analiza el fichero elegido en un hilo aparte, avisando a la página parte a parte. Devuelve {"ok": True} o {"ok": False, "motivo": ...}.

        Con dinamico, tras el análisis estático lo ejecuta además en una máquina aislada, `tiempo` segundos: la VM de VMware si la hay y, si no, un Espacio aislado de Windows
        (elegir_maquina); la página se entera por los mensajes «dinamico», que dicen en cuál ("maquina"). Si el equipo no tiene ninguna de las dos (o sus herramientas), no se
        ejecuta nada: el mensaje final es la fase «no_disponible» con los dos motivos, que no es un error.
        motor: quién ejecuta y vigila la muestra, «noriben» o «capesolo» (solo en la VM; la página solo lo ofrece si estado_dinamico() dice "capesolo": True).
        """
        # Los cinco argumentos vienen de la página
        if not isinstance(clave, str) or len(clave) > LIMITE_CLAVE:
            return rechazo(f"La contraseña tiene que ser un texto de {LIMITE_CLAVE} caracteres como máximo")
        if not isinstance(sin_red, bool):
            return rechazo("El interruptor «Sin red» no es válido")
        if not isinstance(dinamico, bool):
            return rechazo("La casilla del análisis dinámico no es válida")
        # type(...) is int: un bool es un int (True llegaría como 1 segundo), y un float de JSON no es un número de segundos entero
        if type(tiempo) is not int or not modulo_dinamico.TIEMPO_MINIMO <= tiempo <= modulo_dinamico.TIEMPO_MAXIMO:
            return rechazo(f"El tiempo del análisis dinámico tiene que ser un número entero de segundos entre {modulo_dinamico.TIEMPO_MINIMO} y {modulo_dinamico.TIEMPO_MAXIMO}")
        if not isinstance(motor, str) or motor not in MOTORES:
            return rechazo("El motor del análisis dinámico no es válido")
        with self._cerrojo:
            if self._ocupado:
                return rechazo("Ya hay una tarea en marcha")
            if self._elegido is None:
                return rechazo("No hay ningún fichero elegido")
            self._ocupado = self._analizando = True
            self._motor = motor  # lo lee _dinamico: el mismo hilo, tras el estático
            dinamico = dinamico and not os.path.isdir(self._elegido)  # una carpeta no se ejecuta
            self._cancelado.clear()
            self._cancelador = None
            ruta = self._elegido
        # clave vacía = sin clave (un zip sin contraseña se mira como paquete: él y lo de dentro). Daemon: si se cierra la ventana a medias (capa tarda minutos), el proceso termina sin esperarlo
        # (lo que sí hay que esperar, la VM o el Espacio aislado en marcha, lo paran modulo_vm.cortar() y modulo_dinamico.cortar() al cerrarse la ventana: ver main())
        self._hilo = threading.Thread(target=self._trabajar, args=(ruta, clave or None, sin_red, dinamico, tiempo), daemon=True)
        self._hilo.start()
        return {"ok": True}

    def cancelar(self):
        """Cancela el análisis en marcha (no una actualización ni una recomposición). Devuelve {"ok": True} enseguida, sin esperar a que pare, o un rechazo si no hay análisis.

        Marca la cancelación y arranca el hilo que corta lo que haya en marcha (_detener: wsb stop tarda segundos); el hilo del análisis acaba solo (ver _trabajar). Cancelar dos
        veces vale lo mismo que una: la segunda no hace nada más.
        """
        with self._cerrojo:
            if not self._analizando:
                return rechazo("No hay ningún análisis en marcha")
            if self._cancelador is None:
                self._cancelado.set()  # antes que el hilo: lo que comprueba el análisis entre una parte y la siguiente tiene que verlo ya
                cancelador = threading.Thread(target=self._detener, daemon=True)
                cancelador.start()
                self._cancelador = cancelador  # ya arrancado: _trabajar lo espera con join() y no puede ver uno sin arrancar
        return {"ok": True}

    def actualizar(self, sin_circl=False):
        """Comprueba y descarga los datos pendientes en un hilo aparte, avisando del progreso. Devuelve {"ok": True} o {"ok": False, "motivo": ...}."""
        if not isinstance(sin_circl, bool):  # la casilla la manda la página: que sea exactamente un booleano
            return rechazo("La casilla «Sin CIRCL» no es válida")
        with self._cerrojo:
            if self._ocupado:
                return rechazo("Ya hay una tarea en marcha")
            self._ocupado = True
        self._hilo = threading.Thread(target=self._actualizar, args=(sin_circl,), daemon=True)
        self._hilo.start()
        return {"ok": True}

    def recomponer(self, clave="", sin_red=False, quitar=None, abrir=False, solo_verificados=False, ejecutar=False, clave_contenedor=""):
        """Propone (quitar=None) o escribe (quitar=[nombres]) una copia recompuesta, en un hilo aparte. Devuelve {"ok": True} o {"ok": False, "motivo": ...}.
        abrir y solo_verificados: los de «remany recompone --abrir --solo-verificados» (casillas de la pestaña). ejecutar: rama B, --ejecutar en la máquina
        aislada que elige elegir_maquina() (la del análisis dinámico). clave_contenedor: la de un 7z o RAR cifrado con la suya (el campo que sale al pedirla)."""
        if not isinstance(clave, str) or len(clave) > LIMITE_CLAVE:
            return rechazo(f"La contraseña tiene que ser un texto de {LIMITE_CLAVE} caracteres como máximo")
        if not isinstance(clave_contenedor, str) or len(clave_contenedor) > LIMITE_CLAVE:
            return rechazo(f"La contraseña del contenedor tiene que ser un texto de {LIMITE_CLAVE} caracteres como máximo")
        if not isinstance(sin_red, bool):
            return rechazo("El interruptor «Sin red» no es válido")
        if not isinstance(abrir, bool) or not isinstance(solo_verificados, bool) or not isinstance(ejecutar, bool):
            return rechazo("Las casillas de la recomposición no son válidas")
        if quitar is not None and (
            not isinstance(quitar, list) or len(quitar) > LIMITE_QUITAR
            or not all(isinstance(nombre, str) and 0 < len(nombre) <= LIMITE_NOMBRE for nombre in quitar)
        ):
            return rechazo("La lista de componentes que quitar no es válida")
        with self._cerrojo:
            if self._ocupado:
                return rechazo("Ya hay una tarea en marcha")
            if self._elegido is None:
                return rechazo("No hay ningún fichero elegido")
            self._ocupado = True
            ruta = self._elegido
        self._hilo = threading.Thread(target=self._hacer_recomposicion, args=(ruta, clave or None, sin_red, quitar, abrir, solo_verificados, ejecutar,
                                                                            clave_contenedor or None), daemon=True)
        self._hilo.start()
        return {"ok": True}

    def _soltar(self, evento):
        """Manejador del soltar de la zona (lo registra main). El evento lo manda la página: la única ruta de fiar es una que WebView2 haya entregado (soltadas)."""
        try:
            soltados = evento["dataTransfer"]["files"]
            ruta = soltados[0]["pywebviewFullPath"]
        except (KeyError, IndexError, TypeError):
            ruta = None
        if not isinstance(ruta, str) or ruta not in soltadas:
            return self._enviar({"tipo": "rechazado", "texto": "No se pudo leer la ruta del fichero soltado: usa «Elegir fichero»"})
        if self._fijar(ruta) and len(soltados) > 1:
            self._enviar({"tipo": "aviso", "texto": f"Has soltado {len(soltados)} ficheros: solo se analiza el primero"})

    def _fijar(self, ruta):
        """Fija el fichero elegido (una ruta de fiar: del soltar o del diálogo) y avisa a la página. True si lo fijó."""
        try:
            if os.path.isdir(ruta):  # una carpeta (2026-11-25: un juego instalado): un paquete, con todos sus ficheros; no se ejecuta
                ficheros = len(identificacion.ficheros_carpeta(ruta))
                with self._cerrojo:
                    if self._ocupado:
                        return self._rechazar("Hay una tarea en marcha: espera a que termine")
                    self._elegido = ruta
                self._enviar({"tipo": "elegido", "nombre": os.path.basename(os.path.normpath(ruta)) or ruta, "bytes": None, "carpeta": ficheros, "es_zip": False,
                              "formato": None, "documento": False})
                return True
            tamano = os.path.getsize(ruta)
            es_zip = pyzipper.is_zipfile(ruta)  # por el contenido, no por la extensión
        except OSError as error:
            return self._rechazar(f"No se puede leer el fichero: {error.strerror or 'error del sistema'}")
        formato = formato_zip(ruta) if es_zip else None  # un documento de Office, un APK...: por dentro es un zip, pero no hay contraseña que pedir
        with self._cerrojo:
            if self._ocupado:
                return self._rechazar("Hay una tarea en marcha: espera a que termine")
            self._elegido = ruta
        # ("tipo" ya es el del mensaje: lo que es el zip va en "formato")
        # "documento": la pestaña Recomponer lo desarma y no le ofrece «Abrir el paquete» ni «Solo lo verificado» (es_documento)
        self._enviar({"tipo": "elegido", "nombre": os.path.basename(ruta), "bytes": tamano, "es_zip": es_zip and formato is None, "formato": formato,
                      "documento": es_documento(ruta, formato)})
        return True

    def _rechazar(self, texto):
        self._enviar({"tipo": "rechazado", "texto": texto})
        return False

    def _enviar(self, mensaje, grabar=True):
        """Manda un mensaje a la página: remany.recibir(<JSON>). El valor va SIEMPRE por json.dumps, nunca formateado a mano dentro del JS: el nombre de un fichero
        o de un miembro de un zip es del atacante, y json.dumps (ASCII puro) escapa las comillas, los saltos de línea, \\u2028 y todo lo demás.
        grabar=False: no va a la grabación en curso (el final de un análisis, que _trabajar apunta en la suya: ver allí)."""
        cerrada = self._ventana.events.closed.is_set
        if grabar and (grabacion := self._grabacion) is not None:  # lo mismo que ve la página, para el historial (append no se pisa con el hilo de capa)
            grabacion.append(mensaje)
        if cerrada():
            return
        try:
            self._ventana.evaluate_js(f"remany.recibir({json.dumps(mensaje)})")
        except Exception:
            if not cerrada():  # con la ventana cerrándose a medias, que no pueda avisar es lo esperado
                registro.exception("no se pudo avisar a la página")

    def _trabajar(self, ruta, clave, sin_red, dinamico, tiempo):
        """El hilo del análisis: avisa de cada parte según el motor la termina, y al final de 'terminado', del error o de 'cancelado'.

        Con dinamico, el 'terminado' del estático lleva "dinamico": True y no libera nada: el puente sigue ocupado y la página, bloqueada, hasta el último mensaje
        «dinamico» (fase fin, error, no_disponible o cancelado), que se manda ya con el puente libre. La página enseña el informe del estático en cuanto llega ese 'terminado'
        (con el veredicto «provisional») y su recuadro sigue en curso, con la fase y su cronómetro, hasta el último mensaje. Con ese último mensaje (el final, sea cual sea,
        salvo cancelado) salen también el título, el parpadeo y el pitido de _avisar_fin.

        Si el usuario cancela (cancelar), el motor se interrumpe entre una parte y la siguiente (_avisar lanza _Cancelado) y el final es CANCELADO, y la página descarta lo
        parcial; con el estático ya mandado, es cancelado_dinamico(maquina) y el informe estático se queda. No sale ni el título de fin, ni el parpadeo ni el pitido. El puente no se
        libera hasta que el hilo de cancelar() acaba: cuando la página ve el final cancelado ya no queda nada en marcha. Un análisis que acaba justo cuando llega la cancelación
        sale completo o cancelado, nunca los dos ni ninguno: manda el último mensaje de este hilo, que es uno solo.
        """
        comienzo = time.monotonic()
        self._titular(TITULO)  # empieza otro análisis: fuera el «terminado» del anterior
        grabacion = self._grabacion = []  # lo que ve la página de ESTE análisis, para el historial
        try:
            self._enviar({"tipo": "inicio", "partes": list(PARTES)})
            # Un paquete grande (más de identificacion.A_FONDO_TODO ficheros: un juego, una carpeta) va resumido (_ResumenPaquete) y sin dinámico: no hay una muestra
            # que ejecutar, y capa va dentro del estático (aparte, sus avisos llegarían con un índice de pestaña que ya no es el suyo)
            total = analisis.cuantos_ficheros(ruta, clave)
            resumen = _ResumenPaquete(self, total) if total > identificacion.A_FONDO_TODO else None
            dinamico = dinamico and resumen is None
            # Con dinámico, capa (la parte lenta) se deja aparte: el informe sale y la máquina aislada arranca sin esperarla, y corre a la vez en otro hilo
            aparte = [] if dinamico else None
            inicio = time.monotonic()
            if resumen:
                for _ in analisis.informes(ruta, clave, sin_red, avisar=resumen.avisar):  # no se guardan: sin dinámico no hacen falta, y son miles
                    pass
                informes = []
            else:
                informes = list(analisis.informes(ruta, clave, sin_red, avisar=self._avisar, capa_aparte=aparte))  # se guardan: el dinámico recalcula el veredicto con el estático
            self._sin_cancelar()  # una cancelación posterior a la última parte también descarta el informe, mientras la página no lo haya visto
            modulo_dinamico.apuntar_tiempo("estatico", time.monotonic() - inicio)  # para el «tiempo aproximado» (estado_dinamico): con dinámico, sin capa, que va a la vez
            final = {"tipo": "terminado", "ficheros": len(informes)} if resumen is None else {"tipo": "terminado", "ficheros": resumen.mostrados, "paquete": resumen.cuentas()}
            if dinamico:
                capa = threading.Thread(target=self._capa_aparte, args=(aparte,), name="remany-capa", daemon=True)
                capa.start()
                self._enviar({**final, "dinamico": True})  # el estático ya está hecho; la página enseña su informe (provisional) y sigue «en curso» hasta el último mensaje
                try:
                    final = self._dinamico(ruta, clave, tiempo, informes, sin_red, capa.join)
                finally:
                    capa.join()  # el último mensaje no sale con capa aún en marcha: el análisis siguiente no se cruza con ella
        except _Cancelado:
            final = CANCELADO
        except analisis.ErrorAnalisis as error:  # contraseña mala o zip roto: su texto es para el usuario
            final = {"tipo": "error", "texto": str(error)}
        except Exception:  # la traza al registro; a la página, un error genérico
            registro.exception("falló el análisis de %s", ruta)
            final = {"tipo": "error", "texto": f"Error inesperado durante el análisis ({donde_esta_la_traza()})"}
        finally:
            with self._cerrojo:  # desde aquí cancelar() ya no se acepta: lo que se haya cancelado es lo que hay que esperar
                self._analizando = False
                cancelador = self._cancelador
            if cancelador:  # sin liberar el puente: un análisis nuevo no puede cruzarse con lo que aún se está parando
                cancelador.join()
                herramientas.reanudar()  # la cancelación vale para este análisis y no para el siguiente (ni para recomponer)
                modulo_dinamico.reanudar()
                modulo_vm.reanudar()
            with self._cerrojo:  # antes de avisar del final, para que la página pueda volver a analizar en cuanto lo vea
                self._ocupado = False
                # Se deja de grabar en el mismo paso en que se libera el puente: un análisis que empiece ahora graba en su propia lista, y nada de este cae en la suya (2026-11-23)
                if self._grabacion is grabacion:
                    self._grabacion = None
        # Antes de mandar el final a la página: en cuanto lo vea puede empezar otro análisis, y su _titular(TITULO) no puede pisarse con el «terminado» de este
        self._avisar_fin(final, time.monotonic() - comienzo)
        self._enviar(final, grabar=False)
        grabacion.append(final)
        if final["tipo"] in ("terminado", "dinamico"):  # con informe: el estático acabó (un error o una cancelación del estático no dejan nada que enseñar)
            # el formato (un documento de Office, un APK...): la nota de la sección dinámica al volver a abrirlo es la de ESTE fichero, no la del elegido entonces
            guardar_en_historial(Path(ruta).name, grabacion, formato_zip(ruta) if pyzipper.is_zipfile(ruta) else None)

    def historial(self):
        """Los análisis guardados, del más nuevo al más viejo: [{"id", "fecha", "nombre", "nivel"}]. Uno ilegible no se enseña."""
        entradas = []
        for fichero in sorted(HISTORIAL.glob("*.json"), reverse=True) if HISTORIAL.is_dir() else ():
            try:
                datos = json.loads(fichero.read_text(encoding="utf-8"))
                entradas.append({"id": fichero.stem, "fecha": str(datos["fecha"]), "nombre": str(datos["nombre"]), "nivel": str(datos["nivel"])})
            except (OSError, ValueError, KeyError, TypeError):
                registro.warning("entrada del historial ilegible: %s", fichero.name)
        return {"ok": True, "entradas": entradas}

    def abrir_historial(self, id_):
        """Vuelve a mandar a la página los mensajes de un análisis guardado, precedidos de {"tipo": "historial", "nombre", "fecha"}: lo pinta igual que la primera vez,
        sin ejecutar nada. Ocupa el puente mientras dura, como un análisis. El id lo dio historial(): otro texto no se acepta (no es una ruta que mande la página)."""
        if not isinstance(id_, str) or not ID_HISTORIAL.fullmatch(id_):
            return rechazo("Esa entrada del historial no existe")
        try:
            datos = json.loads((HISTORIAL / f"{id_}.json").read_text(encoding="utf-8"))
            mensajes = datos["mensajes"]
        except (OSError, ValueError, KeyError, TypeError):
            return rechazo("No se pudo leer esa entrada del historial")
        with self._cerrojo:
            if self._ocupado:
                return rechazo("Hay una tarea en marcha: espera a que termine")
            self._ocupado = True
        try:
            formato = datos.get("formato") if datos.get("formato") in FORMATOS_ZIP else None  # el del fichero que se analizó (una entrada vieja no lo lleva)
            self._enviar({"tipo": "historial", "nombre": str(datos.get("nombre", "")), "fecha": str(datos.get("fecha", "")), "formato": formato})
            for mensaje in mensajes:
                self._enviar(mensaje)
        finally:
            with self._cerrojo:
                self._ocupado = False
        return {"ok": True}

    def _titular(self, titulo):
        """Pone el título de la ventana. Un fallo se registra y sigue: el título no puede estropear el análisis."""
        try:
            self._ventana.set_title(titulo)
        except Exception:
            registro.exception("no se pudo cambiar el título de la ventana")

    def _avisar_fin(self, final, segundos):
        """Al acabar el análisis (estático o dinámico; final es su último mensaje), lo que se nota desde fuera de la página: el título, el parpadeo del botón de la barra de tareas
        si la ventana no está en primer plano y, si duró más de SEGUNDOS_PARA_SONAR, un pitido. Cada cosa por separado y sin lanzar: un fallo se registra y sigue."""
        if self._ventana.events.closed.is_set() or "cancelado" in (final["tipo"], final.get("fase")):  # cancelado: el título ya es el de siempre, y ni parpadeo ni pitido
            return
        fallo = final["tipo"] == "error" or final.get("fase") == "error"  # el error del estático o la fase «error» del dinámico
        self._titular(TITULO_ERROR if fallo else TITULO_FIN)
        try:
            parpadear(self._ventana)
        except Exception:
            registro.exception("no se pudo hacer parpadear la barra de tareas")
        if segundos > SEGUNDOS_PARA_SONAR:
            try:
                winsound.MessageBeep()
            except Exception:
                registro.exception("no se pudo hacer sonar el aviso")

    def _capa_aparte(self, trabajos):
        """El hilo de capa cuando el estático la dejó aparte (analisis.informes con capa_aparte): corre cada trabajo, y su aviso llega a la página como el de cualquier parte. Cada uno
        borra su copia temporal al acabar, también si se canceló: herramientas.cancelar() mata capa y el aviso lanza _Cancelado. Uno que falle no impide los demás."""
        for trabajo in trabajos:
            try:
                trabajo()
            except _Cancelado:
                pass
            except Exception:  # la traza al registro; capa se queda «en curso» y el veredicto la cuenta como no comprobada
                registro.exception("falló capa en segundo plano")

    def _avisar(self, indice, parte, valor):
        self._sin_cancelar()  # el motor avisa al acabar cada parte: aquí se corta si el usuario canceló, y lo parcial no llega a la página
        self._enviar({"tipo": "parte", "indice": indice, "parte": parte, "valor": valor})

    def _sin_cancelar(self):
        """Lanza _Cancelado si el usuario canceló el análisis."""
        # ponytail: el análisis solo se corta entre una parte y la siguiente. Lo que no es un proceso externo (YARA, EMBER2024, Magika, las consultas en línea) no se interrumpe: acaba
        # y entonces se nota. Mejorar: pasarle el evento de cancelación al motor y mirarlo dentro de cada parte
        if self._cancelado.is_set():
            raise _Cancelado

    def _detener(self):
        """El hilo de cancelar(): corta lo que el análisis tenga en marcha (capa, DIE, Defender), para el Espacio aislado (tarda lo que tarde wsb stop) y devuelve la VM a su instantánea
        limpia (tarda lo que tarde vmrun); de las dos máquinas solo una está en uso, y la otra no hace nada. Cada cosa por separado y sin lanzar: un fallo (p. ej. no se pudo parar el
        Espacio aislado) se registra y sigue; el análisis lo cuenta también desde su lado."""
        for nombre, cancelar in (("herramientas", herramientas.cancelar), ("dinamico", modulo_dinamico.cancelar), ("vm", modulo_vm.cancelar)):
            try:
                cancelar()
            except Exception:
                registro.exception("al cancelar: no se pudo cancelar %s", nombre)

    def _dinamico(self, ruta, clave, tiempo, informes, sin_red, esperar_capa=lambda: None):
        """La parte dinámica del hilo, tras el estático: ejecuta la muestra en la máquina aislada que elige elegir_maquina() (la VM de VMware, o el Espacio aislado de Windows si no hay VM) y
        devuelve el último mensaje para la página (fase «fin», «error», «no_disponible» o «cancelado»). Cada mensaje «dinamico», las fases y este, lleva "maquina" ("vm", "sandbox" o None
        si no hay ninguna): la página dice dónde corre y dónde corrió.

        informes: los del estático (el dinámico solo se lanza con un fichero). El «fin» lleva además "indicadores": los hosts que tocó la muestra contra las listas locales
        y, salvo con sin_red, en línea (analisis.indicadores), "veredicto": el del fichero recalculado con lo dinámico (veredicto.decidir), que sustituye al del estático, y "mapa": el mapa
        de conexiones (mapa.construir; None si no hay nada que dibujar, y False si falló). No lanza: lo que salga mal (ya hay otro Espacio aislado en marcha, la VM no responde...) es una fase
        «error» y el informe estático ya pintado se queda; los errores de las dos máquinas (ErrorDinamico y ErrorVM) tienen texto para el usuario. Que el equipo no tenga ni VM ni Espacio
        aislado, o sus herramientas, no es un fallo sino una ausencia conocida (decisión de Calvo, 2026-09-26: todas las capas siempre, y solo se omite la que el equipo no tiene): fase
        «no_disponible», con los dos motivos, sin llamar a ningún analizar. El veredicto del estático ya lo cuenta en no_comprobado («análisis dinámico (Espacio aislado): no se ejecutó»).
        """
        maquina = None  # la que corre el análisis, para decirlo en cada mensaje; None mientras no se elige (y si no hay)
        try:
            maquina, motor, motivo = elegir_maquina()
            if maquina is None:
                # Sin máquina no queda nada más que esperar: el informe ya está a la vista (salió sin esperar a capa) y aquí se espera a capa y se rehace el veredicto de cada
                # fichero con ella; si no, se quedaba el provisional, con capa «en curso» en «No se pudo comprobar» (2026-11-23)
                esperar_capa()
                return {"tipo": "dinamico", "fase": "no_disponible", "texto": motivo, "maquina": None,  # la página ya dice «no disponible en este equipo»: aquí van solo los porqués
                        "veredictos": [veredicto.decidir(informe) for informe in informes]}
            if clave is not None and len(informes) != 1:  # analiza.py (el del invitado) ejecuta UN fichero: con varios no sabría cuál
                return {"tipo": "dinamico", "fase": "error", "maquina": maquina,
                        "texto": f"No se lanzó el análisis dinámico: el zip trae {len(informes)} ficheros y solo se admite uno"}
            # «ambos»: Noriben y después CAPEsolo, cada uno desde su instantánea limpia (a la vez se ensuciarían el uno al otro); el veredicto junta los dos
            motores = ("noriben", "capesolo") if self._motor == "ambos" else (self._motor,)
            if "capesolo" in motores and maquina != "vm":
                return {"tipo": "dinamico", "fase": "error", "maquina": maquina, "texto": "CAPEsolo solo va en la VM de VMware, y este equipo no la tiene lista"}
            hechos = []  # (resultado, carpeta, informe, indicadores) de cada motor
            for nombre_motor in motores:
                inicio = time.monotonic()
                resultado = motor.analizar(ruta, clave, tiempo, aviso=lambda fase: self._avisar_dinamico(fase, maquina),
                                           **({} if nombre_motor == "noriben" else {"motor": nombre_motor}))
                carpeta = resultado["resultados"]
                if resultado["estado"] == "cancelado" or self._cancelado.is_set():
                    return self._dinamico_cancelado(carpeta, maquina)
                if resultado["estado"] == "ok" and not resultado.get("capesolo_instalado"):  # la vez que instala CAPEsolo no vale para estimar las siguientes
                    modulo_dinamico.apuntar_tiempo(f"{maquina}:{nombre_motor}", time.monotonic() - inicio - tiempo)
                informe = modulo_dinamico.informe(carpeta)  # la carpeta de la VM trae lo mismo que la del Espacio aislado: las dos las llena el mismo script del invitado
                indicadores = self._indicadores(informe, sin_red)
                if self._cancelado.is_set():  # los indicadores consultan servicios en línea y pueden tardar: si se canceló mientras, no se sigue con el veredicto
                    return self._dinamico_cancelado(carpeta, maquina)
                hechos.append((resultado, carpeta, informe, indicadores))
            esperar_capa()  # el veredicto final lleva capa: con un ejecutable grande puede tardar más que el dinámico, y se la espera aquí
            if self._cancelado.is_set():
                return self._dinamico_cancelado(hechos[-1][1], maquina)
            partes = []
            for resultado, carpeta, informe, indicadores in hechos:
                veredicto_fichero = self._veredicto(informes[0], informe, indicadores, resultado["estado"], resultado.get("maquina"), resultado.get("red_falsa"))
                # estado es nuestro; motivo, carpeta e informe vienen de la carpeta de resultados, que la ha podido escribir la muestra: la página los trata como texto no fiable
                partes.append({"estado": resultado["estado"], "motivo": resultado["motivo"], "carpeta": str(carpeta), "informe": informe, "indicadores": indicadores,
                               "limpieza": self._guia(informe), "veredicto": veredicto_fichero, "mapa": self._mapa(informe, indicadores, veredicto_fichero)})
            fin = {"tipo": "dinamico", "fase": "fin", "maquina": maquina, **partes[0]}
            if len(partes) == 2:  # «ambos»: lo de CAPEsolo va aparte, en "capesolo", y el veredicto del fichero es el de los dos juntos
                vistos = [p["veredicto"] for p in partes if p["veredicto"]]
                fin.update(capesolo=partes[1], veredicto=veredicto.combinar(*vistos) if vistos else None)
            return fin
        except (modulo_dinamico.ErrorDinamico, modulo_vm.ErrorVM) as error:  # su texto es para el usuario
            return {"tipo": "dinamico", "fase": "error", "texto": str(error), "maquina": maquina}
        except Exception:  # la traza al registro; a la página, un error genérico
            registro.exception("falló el análisis dinámico de %s", ruta)
            return {"tipo": "dinamico", "fase": "error", "maquina": maquina, "texto": f"Error inesperado durante el análisis dinámico ({donde_esta_la_traza()})"}

    def _dinamico_cancelado(self, carpeta, maquina):
        """El último mensaje de un dinámico cancelado. La carpeta de resultados se deja como está (no se borra nada: puede tener lo grabado hasta entonces) y se anota en el registro."""
        registro.info("análisis dinámico cancelado: la carpeta de resultados se deja como está, en %s", carpeta)
        return cancelado_dinamico(maquina)

    def _indicadores(self, informe, sin_red):
        """analisis.indicadores de los hosts de la muestra del informe; None sin informe o si falla. Un fallo (una lista local rota...) va al registro y no puede costarle a la
        página el informe dinámico entero, que ya salió de minutos de análisis en la máquina aislada."""
        if informe is None:
            return None
        try:
            return analisis.indicadores(informe.get("hosts_muestra", []), sin_red, informe.get("urls_muestra", ()), self._cancelado)
        except Exception:
            registro.exception("fallaron los indicadores de la muestra")
            return None

    def _guia(self, informe):
        """limpieza.guia(informe); None sin informe o si falla. Un fallo de la guía no puede costarle a la página el informe dinámico entero."""
        if informe is None:
            return None
        try:
            return limpieza.guia(informe)
        except Exception:
            registro.exception("falló la guía de limpieza")
            return None

    def _veredicto(self, informe, dinamico, indicadores, estado, maquina=None, red_falsa=None):
        """veredicto.decidir del fichero con lo dinámico; None si falla. Un fallo no puede costarle a la página el informe dinámico entero: el veredicto del estático se queda."""
        try:
            return veredicto.decidir(informe, dinamico, indicadores, estado, maquina, red_falsa)
        except Exception:
            registro.exception("falló el veredicto con el análisis dinámico")
            return None

    def _mapa(self, informe, indicadores, veredicto_fichero):
        """mapa.construir con lo mismo que el veredicto; None sin informe o si no hay nada que dibujar, y False si falla (la página lo distingue de «no hay»). Un fallo no puede
        costarle a la página el informe dinámico entero."""
        if informe is None:
            return None
        try:
            return mapa.construir(informe, indicadores, veredicto_fichero)
        except Exception:
            registro.exception("falló el mapa de conexiones")
            return False

    def _avisar_dinamico(self, fase, maquina):
        self._enviar({"tipo": "dinamico", "fase": fase, "maquina": maquina})

    def _actualizar(self, sin_circl):
        """El hilo de la actualización: las fases de actualiza.actualizar se reenvían tal cual a la página."""
        try:
            actualiza.actualizar(sin_circl, evento=self._aviso_actualiza)
            final = {"tipo": "actualiza", "estado": "fin"}
        except (OSError, HTTPException) as error:  # sin red, descarga cortada, disco lleno...: el texto es para el usuario
            final = {"tipo": "actualiza", "estado": "error", "texto": f"No se pudo actualizar: {error}"}
        except Exception:  # respuesta rara de una API, un JSON que no es lo esperado: traza al registro y aviso genérico
            registro.exception("falló la actualización de datos")
            final = {"tipo": "actualiza", "estado": "error", "texto": f"Error inesperado durante la actualización ({donde_esta_la_traza()})"}
        finally:
            with self._cerrojo:  # antes de avisar del final, para que la página pueda volver a usar los controles en cuanto lo vea
                self._ocupado = False
        self._enviar(final)

    def _aviso_actualiza(self, evento):
        self._enviar({"tipo": "actualiza", **evento})

    def _hacer_recomposicion(self, ruta, clave, sin_red, quitar, abrir=False, solo_verificados=False, ejecutar=False, clave_contenedor=None):
        """El hilo de la recomposición: propone (quitar None) o escribe (lista), sin bloquear la ventana."""
        try:
            self._enviar({"tipo": "recompone", "fase": "inicio", "propuesta": quitar is None})
            maquina = None
            if ejecutar:  # rama B: en la misma máquina aislada que el análisis dinámico; la muestra se ejecuta una vez aunque se proponga y luego se recomponga
                maquina, _, motivo = elegir_maquina()
                if maquina is None:
                    raise recomposicion.ErrorRecomposicion(f"No hay ninguna máquina aislada donde ejecutarlo. {motivo}")

            def hacer(abrir, maquina=maquina):
                if quitar is None:
                    return recomposicion.propuesta(ruta, clave, sin_red, abrir=abrir, ejecutar=maquina, avisar=self._aviso_recompone, solo_verificados=solo_verificados,
                                                   clave_contenedor=clave_contenedor)
                return recomposicion.recomponer(ruta, clave, quitar, sin_red, avisar=self._aviso_recompone, abrir=abrir, solo_verificados=solo_verificados,
                                                carpeta=self._destino, ejecutar=maquina, clave_contenedor=clave_contenedor)

            # «Abrir el paquete» va marcada por defecto (sin ella, de un binder no sale nada, y en la demo de Calvo nadie la marcó): si con esta entrada no
            # tiene sentido (un zip con varios ficheros, algo sin ejecutables dentro), se recompone tal cual y la página lo dice; los demás errores salen como siempre
            try:
                resultado = hacer(abrir)
            except recomposicion.AbrirNoAplica as error:
                if not abrir:
                    raise
                resultado = {**hacer(False, None), "sin_abrir": f"«Abrir el paquete» no aplica aquí: {error.corto}. Se ha tratado el fichero tal cual."}
            if quitar is not None:
                if resultado.get("salidas"):
                    self._ultima_salida = resultado["salidas"][0]
                resultado = {**resultado, "carpeta": str(self._destino)}
            final = {"tipo": "recompone", "fase": "fin", "resultado": resultado}
        except recomposicion.ContenedorCifrado as error:  # la página enseña el campo de la contraseña del contenedor, sin cuadro de error
            final = {"tipo": "recompone", "fase": "error", "texto": str(error), "pide_clave": True}
        except recomposicion.ErrorRecomposicion as error:  # texto para el usuario
            final = {"tipo": "recompone", "fase": "error", "texto": str(error)}
        except Exception:  # la traza al registro; a la página, un error genérico
            registro.exception("falló la recomposición de %s", ruta)
            final = {"tipo": "recompone", "fase": "error", "texto": "Error inesperado durante la recomposición (la traza está en la salida de errores de remAny)"}
        finally:
            with self._cerrojo:
                self._ocupado = False
        self._enviar(final)

    def _aviso_recompone(self, evento):
        self._enviar({"tipo": "recompone", **evento})

    def _registrar_soltar(self):
        """Engancha _soltar a la zona de la página. Hay que hacerlo con la página cargada, y de nuevo si se recarga."""
        self._ventana.dom.get_element("#zona").on("drop", self._soltar)


def pagina():
    """El HTML de ventana.html con un nonce nuevo para la CSP (solo el script y el estilo que lo llevan se ejecutan)."""
    html = files("remany").joinpath("ventana.html").read_text(encoding="utf-8")
    return html.replace("__NONCE__", secrets.token_urlsafe(16))


def precalentar():
    """Carga EMBER2024 (ember.precargar) y la lista de huellas de MalwareBazaar mientras se elige el fichero, para que el primer análisis (o la primera
    propuesta de Recomponer) no lo pague: el mismo import y las mismas cachés, así que ningún resultado cambia. Medido el 2026-11-24 con la demo: la primera
    propuesta, 26,9 s en frío; la lista son 3 a 7 s de eso (un bucle de Python, que suelta el GIL cada pocos ms: la ventana sigue respondiendo). Las reglas
    YARA no: compilarlas bloquea a Python entero ~4 s (medido el 2026-11-04) y la ventana no respondería a un clic.
    Un fallo aquí solo se registra: el análisis lo dirá como siempre."""
    try:
        ember.precargar()
    except Exception:
        registro.exception("no se pudo adelantar la carga de EMBER2024")
    try:
        listas.en_malwarebazaar("0" * 64)
    except Exception:
        registro.exception("no se pudo adelantar la lista de MalwareBazaar")


def main(func=None, **opciones):
    """Abre la ventana y no vuelve hasta que se cierra. func y opciones (hidden=True...) son solo para la prueba de humo."""
    try:
        migrar_datos()  # antes del registro: escribir en DATOS la crearía vacía y la migración ya no se haría
    except OSError as error:
        aviso_nativo(TITULO, str(error))  # sin la ventana: seguir con una carpeta de datos vacía bajaría GB de nuevo
        return
    configurar_registro()
    registro.info("remAny %s: arranca la ventana", __version__)
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Rodrigo.remAny")
    except Exception:
        pass
    # La ventana se crea oculta y se muestra al cargar, después de poner el icono: si se muestra antes, Windows usa el icono de python.exe en la barra de tareas.
    oculto = bool(opciones.pop("hidden", False))
    # text_select=True: si no, pywebview mete un <style> sin nonce para impedir seleccionar texto y la CSP lo bloquea; además hay que poder copiar una huella
    # background_color: el fondo de la página, para que al abrir (o al cambiar de tamaño) no se vea un destello blanco ni de otro color antes de pintarla
    ventana = webview.create_window(TITULO, html=pagina(), width=900, height=640, min_size=(560, 420), text_select=True, background_color=FONDO, hidden=True, **opciones)
    puente = Puente(ventana)
    vigilar_soltados()
    ventana.events.loaded += puente._registrar_soltar
    mostrada = threading.Event()

    def mostrar():
        """Enseña la ventana una sola vez (salvo en la prueba de humo, que la quiere oculta) y, ya enseñada, adelanta en segundo plano lo que el primer
        análisis pagaría en frío (ver precalentar)."""
        if oculto or mostrada.is_set():
            return
        mostrada.set()
        try:
            ventana.show()
        except Exception:
            registro.exception("no se pudo mostrar la ventana")
        threading.Thread(target=precalentar, name="remany-precalentar", daemon=True).start()

    # La ventana nace oculta y la enseña «loaded»; si la página no llegara a cargar, remAny seguiría vivo sin ventana que cerrar: el vigía la enseña igual.
    # Arranca con WebView2 (exigir_edge) y se cancela al volver start(): la ventana ya no existe
    vigia = threading.Timer(ESPERA_MOSTRAR, mostrar)
    vigia.daemon = True

    def poner_icono():
        """Pone el logo de remAny en la barra de título y la barra de tareas, en vez del icono de Python."""
        try:
            ruta = Path(__file__).with_name("remany.ico")
            if not ruta.is_file() or ventana.native is None:
                return
            hwnd = int(ventana.native.Handle.ToInt64())
            user32 = ctypes.windll.user32
            user32.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
            user32.LoadImageW.restype = ctypes.c_void_p
            user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
            user32.SendMessageW.restype = ctypes.c_void_p
            for tamano, tipo in ((32, 1), (16, 0)):
                icono = user32.LoadImageW(None, str(ruta), 1, tamano, tamano, 0x10)
                if icono:
                    user32.SendMessageW(hwnd, 0x80, tipo, icono)  # WM_SETICON: ICON_BIG / ICON_SMALL
        except Exception:
            registro.exception("no se pudo poner el icono de la ventana")
        finally:
            mostrar()

    ventana.events.loaded += poner_icono
    # Cerrar la ventana corta lo que el análisis tenga en marcha (capa tarda minutos): el hilo del análisis es daemon, pero sus procesos no morirían con él.
    # Y la máquina del análisis dinámico, que seguiría encendida con la muestra dentro: modulo_dinamico.cortar() para el Espacio aislado (wsb stop) y modulo_vm.cortar() devuelve la VM de
    # VMware a su instantánea limpia (vmrun revertToSnapshot); tardan lo que tarden, y la que no esté en uso no hace nada.
    # Los manejadores de closed empiezan a parar cuanto antes, pero NO se puede contar con que el intérprete los espere (medido dos veces con la ventana real, con el botón X
    # y con destroy(): main() volvió a los 0,8 s, el Espacio aislado seguía en «wsb list» y el proceso terminó sin pararlo). Event.set() (webview/event.py) ejecuta los
    # manejadores, uno tras otro, en un threading.Thread sin daemon explícito, que hereda el del hilo que lo crea; y closed.set() lo llama el hilo de la interfaz
    # (winforms.py:395), un System.Threading.Thread de .NET (winforms.py:825). Para Python es un _DummyThread, y esos son daemon: el hilo de los manejadores también,
    # y muere al salir el intérprete antes de que wsb stop acabe. Por eso main() vuelve a cortar tras webview.start(), en el hilo principal, que el intérprete sí espera
    # (más abajo). Los fallos de un manejador los captura Event.set y los escribe en el registro de pywebview, que va al fichero REGISTRO
    ventana.events.closed += herramientas.cortar
    ventana.events.closed += modulo_dinamico.cortar
    ventana.events.closed += modulo_vm.cortar
    # Solo EdgeChromium (WebView2). pywebview en Windows (6.2.1) decide el motor al importar webview/platforms/winforms.py, y si falta WebView2 o .NET 4.6.2
    # (_is_chromium, winforms.py:68-127) CAE EN SILENCIO a MSHTML, el motor de Internet Explorer, que no entiende la CSP (winforms.py:130-155: solo un aviso «MSHTML is
    # deprecated» al logger de pywebview, sin excepción). Medido en el código instalado:
    # - gui="edgechromium" NO fuerza nada en Windows: guilib.py:128 solo mira si es 'qt', y winforms.py:131 solo lo usa para no usar WebView2 si es 'mshtml'. Sí sirve
    #   para que la variable de entorno PYWEBVIEW_GUI (guilib.py:92-98, solo se lee si no se pasa gui) no pueda bajar a remAny a mshtml o cef;
    # - lo que sí permite parar es el evento initialized: window.py:212 lo lanza con el motor elegido (gui.renderer) ANTES de crear el formulario y de cargar la página,
    #   __init__.py:282-284 hace que start() vuelva sin abrir nada si un manejador devuelve False, y window.py:167 lo declara con should_lock (se ejecuta en el momento,
    #   no en un hilo). Ojo: event.py:48-49 se traga las excepciones de un manejador y entonces NO aborta, así que este solo compara y registra: el aviso va después de start().
    # Quedan dos cosas fuera de nuestro alcance: al elegir MSHTML pywebview ya ha escrito sus claves de emulación de IE en HKCU (winforms.py:154, antes de este evento), y si
    # WebView2 está instalado pero falla al arrancar, edgechromium.py:267-273 solo lo registra (en el fichero de registro) y la ventana se queda en blanco.
    motores = []

    def exigir_edge(motor):
        motores.append(motor)
        registro.info("pywebview eligió el motor %s", motor)
        if motor == "edgechromium" and vigia.ident is None:
            vigia.start()
        return motor == "edgechromium"  # False aborta start()

    ventana.events.initialized += exigir_edge
    # expose() y no js_api=Puente(): con js_api pywebview solo oculta a la página los nombres con «_», pero cuando le llega un mensaje busca el nombre con getattr
    # sin filtrar (webview/util.py, js_bridge_call). Medido en 6.2.1: una página que manda el mensaje en bruto (chrome.webview.postMessage) llama a un método «_privado»
    # y hasta a «version.__globals__.update(...)», que le cambia las variables del módulo. Con expose() el nombre se busca exacto entre los expuestos y ahí acaba.
    expuestas = (puente.abrir_historial, puente.abrir_salida, puente.actualizar, puente.analizar, puente.cancelar, puente.comprobar_enlace, puente.destino, puente.elegir,
                 puente.elegir_carpeta, puente.elegir_destino, puente.estado_dinamico, puente.guardar_informe, puente.historial)
    ventana.expose(*map(sin_trazas, expuestas + (puente.recomponer, puente.requisitos, puente.version)))
    # ponytail: parche de webview.util.js_bridge_call, que es interno de pywebview 6.x (pyproject lo limita a <7). Tiene que hacerse antes de webview.start(): edgechromium.py:25
    # lo importa por su nombre al cargarse, dentro de start(). Si pywebview cambia, el test de la ventana real (parámetros «null» y «5») lo canta. Mejorar: arreglarlo en pywebview
    if not hasattr(webview.util.js_bridge_call, "__wrapped__"):
        webview.util.js_bridge_call = solo_listas(webview.util.js_bridge_call)
    webview.start(func, gui="edgechromium", debug=False)
    vigia.cancel()
    # La ventana ya está cerrada. Siempre, en el hilo principal y esperando: si el manejador de closed (daemon) ya paró algo, esto no encuentra nada que parar (son idempotentes);
    # si aún está a medias, repite el wsb stop (o el revertToSnapshot de la VM) y espera a que acabe. Un fallo se registra y no impide el aviso de abajo
    for nombre, cortar in (("herramientas", herramientas.cortar), ("dinamico", modulo_dinamico.cortar), ("vm", modulo_vm.cortar)):
        try:
            cortar()
        except Exception:
            registro.exception("al cerrar: no se pudo cortar %s", nombre)
    if motores and motores[0] != "edgechromium":
        registro.error("sin WebView2 no se abre la ventana (pywebview eligió %s)", motores[0])
        aviso_nativo("remAny", TEXTO_SIN_WEBVIEW2)

