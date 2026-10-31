# Se lanza con: python tests/test_ventana.py (la parte 4 abre de verdad la ventana, oculta, unos segundos: necesita el WebView2 de Windows. No usa la red ni toca tu remany-datos;
# el motor de análisis se sustituye por uno falso salvo para la contraseña mala de un zip de prueba, y el soltar se simula con lo que hace pywebview al recibir de WebView2
# los ficheros soltados, porque un arrastre de verdad no se puede hacer desde un test. La parte 5 lanza un Python aparte donde pywebview cree que no hay WebView2.
# Nunca se abre un cuadro de mensaje ni un diálogo de verdad: aviso_nativo se sustituye siempre. Tampoco se arranca nunca un Espacio aislado: dinamico.analizar,
# dinamico.informe y (en la ventana real) todo lo de wsb son falsos; dinamico.disponible (¿hay Espacio aislado en este equipo?) da True en TODA la prueba, salvo donde se falsea a
# (False, motivo) para probar la ausencia. Y nada suena ni parpadea: FlashWindowEx (el parpadeo de la barra de tareas) y winsound.MessageBeep son falsos en TODA la prueba y anotan
# la llamada en `fuera`.
# Las líneas «[pywebview] Function ... does not exist» que salen son lo esperado: pywebview rechazando los mensajes de la página hostil)
import ctypes
import json
import logging
import logging.handlers
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import winsound
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pyzipper
import webview
from webview.dom import _dnd_state
from webview.event import Event

from remany import __version__, actualiza, analisis, dinamico, enlinea, estatico, herramientas, limpieza, mapa, recomposicion, veredicto, ventana

# La CSP de la página, literal tal como estaba en bb0825e (con Windows 95): el estilo XP va con degradados CSS y no necesita nada más
CSP = "default-src 'none'; script-src 'nonce-__NONCE__'; style-src 'nonce-__NONCE__'; connect-src 'none'; base-uri 'none'; form-action 'none'"
LIMITE = 180  # segundos para toda la prueba de humo: si WebView2 no arranca o se cuelga, se corta con un error en vez de quedarse esperando
HOSTIL = "a\"b'c</script><script>window.__xss=1</script>\n\u2028x\\n&amp;<img src=x onerror=window.__xss=2>"  # un nombre de un zip puede traer cualquier cosa
EN_DISCO = "o'neil\u2028&amp;{{x}} $(calc) `x`.txt"  # lo más hostil que Windows deja en el nombre de un fichero (sin <>:"/\|?* ni controles)
HOSTIL_RICO = HOSTIL + " \U0001F600"  # con un emoji, para los informes completos
PARTES = list(ventana.PARTES)
ventana.migrar_datos = lambda: None  # la migración de la carpeta de datos es otro asunto (test_migracion): este test no mueve la tuya
tmp = Path(tempfile.mkdtemp(prefix="remany-test-ventana-"))


def _identificacion(sha256, sha1, tamano, malware):
    return {"sha256": sha256, "sha1": sha1, "bytes": tamano, "tipo": "PE Windows executable (executable)", "extension_engana": False,
            "extensiones_esperadas": ["exe", "dll"], "malwarebazaar": [malware, "2026-10-16"], "circl": [False, "2026-10-06"]}


def anidar(plano):
    """Estos informes falsos son planos (una clave por parte, como las avisa el motor); el informe real lleva las partes del estático dentro de «estatico»."""
    return {**{k: v for k, v in plano.items() if k not in analisis.PARTES_ESTATICAS and k != "veredicto"}, "estatico": {k: plano[k] for k in analisis.PARTES_ESTATICAS}}


def con_veredicto(plano):
    """El informe plano con su parte «veredicto», la que calcula el motor (veredicto.decidir sobre el informe real) y avisa la última."""
    return {**plano, "veredicto": veredicto.decidir(anidar(plano))}


def _notepad():
    return {
        "nombre": "notepad.exe",
        "identificacion": _identificacion("468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e", "76cd26b59923157e09d2bc927ba8fb059f3155dc", 360448, False),
        "en_linea": None,
        "pe": {"arquitectura": "x64 (64 bits)", "compilado": "1979-02-19", "firma_incrustada": False, "version": {"empresa": "Microsoft Corporation", "nombre_original": "NOTEPAD.EXE"},
               "zona_firma": None,
               "secciones": [{"nombre": ".text", "bytes": 159744, "entropia": 6.24}, {"nombre": ".rsrc", "bytes": 126976, "entropia": 7.12}],
               "importaciones": {"GDI32.dll": ["SetMapMode", "LPtoDP"], "COMCTL32.dll": ["ordinal 381"]}},
        "firma": {"estado": "válida", "tipo": "en un catálogo de Windows", "firmante": "CN=Microsoft Windows, O=Microsoft Corporation, C=US"},
        "suplantacion": [],
        "defender": {"estado": "sin amenazas", "detalle": ""},
        "yara": [],
        "ember": {"estado": "ok", "puntuacion": 0.03},
        "die": {"estado": "ok", "detectado": {"compilador": ["Microsoft Visual C/C++ 19.38.33145 [LTCG/C]"], "lenguaje": [], "empaquetador": []}},
        "capa": {"estado": "ok", "capacidades": [["accept command line arguments", "T1059 Command and Scripting Interpreter"]] + [[f"capacidad {i}", ""] for i in range(29)]},
    }


def notepad_falso():
    """Un informe con la forma real de analisis.analizar (sin_red=True) y los datos de notepad.exe: sin indicios, con una nota (CIRCL lo conoce)."""
    d = _notepad()
    d["identificacion"]["circl"] = [True, "2026-10-06"]
    return con_veredicto(d)


def azorult_falso():
    """Lo que sale de azorult.zip con sin_red=True (medido): MalwareBazaar y Defender dicen malware; ni YARA ni suplantación; capa y DIE sin aplicar."""
    return con_veredicto({
        "nombre": "7de2c1bf58bce09eecc70476747d88a26163c3d6bb1d85235c24a558d1f16754.exe",
        "identificacion": _identificacion("7de2c1bf58bce09eecc70476747d88a26163c3d6bb1d85235c24a558d1f16754", "77543bde72105ae1a28cc71815d9ea89ea162052", 903680, True),
        "en_linea": None,
        "pe": {"arquitectura": "x86 (32 bits)", "compilado": "2020-10-19", "firma_incrustada": False, "version": {"empresa": "", "nombre_original": ""}, "zona_firma": None,
               "secciones": [{"nombre": ".text", "bytes": 833024, "entropia": 6.91}], "importaciones": {"mscoree.dll": ["_CorExeMain"]}},
        "firma": None,
        "suplantacion": [],
        "defender": {"estado": "DETECTADO", "detalle": "TrojanSpy:MSIL/AgentTesla.SP!MTB"},
        "yara": [],
        "ember": {"estado": "ok", "puntuacion": 0.93},
        "die": {"estado": "no aplicado", "detalle": "Defender bloqueó la copia de la muestra"},
        "capa": {"estado": "no aplicado", "detalle": "Defender bloqueó la copia de la muestra"},
    })


def texto_falso():
    """Un fichero que no es PE (un .txt con extensión que engaña): lo que no aplica sale None o «no aplica»."""
    d = _notepad()
    d["nombre"] = "nota.jpg"
    d["identificacion"].update(bytes=123, tipo="Text document (text)", extension_engana=True, extensiones_esperadas=["txt"])
    d.update(pe=None, firma=None, suplantacion=None, ember={"estado": "no aplica", "detalle": "solo ejecutables de Windows (PE)"},
             capa={"estado": "no aplica", "detalle": "capa solo analiza ejecutables de Windows (PE)"},
             die={"estado": "ok", "detectado": {"compilador": [], "lenguaje": [], "empaquetador": []}})
    return con_veredicto(d)


def hostil_falso(estados_hostiles=False):
    """Un informe completo con cadenas hostiles en TODOS los campos de texto: es lo que mandaría un zip con nombres de atacante, un PE con datos de versión
    y firmante de atacante, reglas YARA con descripciones de atacante y un servicio en línea comprometido. Con estados_hostiles=True también los estados
    (los textos que gobiernan la lógica: «DETECTADO», «ok»...) son hostiles: un estado desconocido se enseña tal cual, como dato."""
    h = HOSTIL_RICO
    estado = (lambda valor: h) if estados_hostiles else (lambda valor: valor)
    return con_veredicto({
        "nombre": h,
        "identificacion": {"sha256": h, "sha1": h, "bytes": 5, "tipo": h, "extension_engana": True, "extensiones_esperadas": [h], "malwarebazaar": [True, h], "circl": [True, h]},
        "en_linea": {"CIRCL": {"estado": estado("malware"), "detalle": h}, "MalwareBazaar": {"estado": estado("malware"), "detalle": h},
                     "VirusTotal": {"estado": estado("malware"), "detalle": h}, h: {"estado": h, "detalle": h}},
        "pe": {"arquitectura": h, "compilado": h, "firma_incrustada": True, "version": {"empresa": h, "nombre_original": h}, "zona_firma": {"tras": 0, "dentro": 0, "relleno": 0},
               "secciones": [{"nombre": h, "bytes": 5, "entropia": 7.5}], "importaciones": {h: [h, h]}},
        "firma": {"estado": h, "tipo": h, "firmante": h},
        "suplantacion": [h, h],
        "defender": {"estado": estado("DETECTADO"), "detalle": h},
        "yara": [[h, h]],
        "ember": {"estado": estado("ok"), "puntuacion": 0.5, "detalle": h},
        "die": {"estado": estado("ok"), "detectado": {h: [h], "lenguaje": [h], "empaquetador": []}, "detalle": h},
        "capa": {"estado": estado("ok"), "capacidades": [[h, h]] * 7, "detalle": h},
    })


HWND_FALSO = 1234  # el HWND de las ventanas falsas (window.native.Handle)
fuera = []  # lo que el puente hace fuera de la página, en orden: ("parpadeo", hwnd, banderas, tamaño de FLASHWINFO) y ("pitido", ...); 3j3 añade lo que recibe la página y el título


def flash_falso(puntero):
    """Sustituye a user32.FlashWindowEx: anota lo que recibiría (puntero es el byref de la FLASHWINFO)."""
    info = puntero._obj
    fuera.append(("parpadeo", info.hwnd, info.dwFlags, info.cbSize))


def pitido_falso(*args):
    """Sustituye a winsound.MessageBeep."""
    fuera.append(("pitido", *args))


parches_fuera = [mock.patch.object(ctypes.windll.user32, "FlashWindowEx", flash_falso), mock.patch.object(winsound, "MessageBeep", pitido_falso),
                 mock.patch.object(dinamico, "disponible", lambda: (True, ""))]  # que la prueba no dependa de si este equipo tiene wsb y las herramientas del invitado
for parche in parches_fuera:
    parche.start()


class VentanaFalsa:
    """Lo mínimo de webview.Window que usa el puente: events.closed, evaluate_js (lo anota), set_title (lo anota), native.Handle (el HWND), create_file_dialog y dom."""

    def __init__(self):
        self.events = SimpleNamespace(closed=threading.Event())
        self.js = []
        self.titulos = []  # los títulos que le puso el puente, en orden
        self.native = SimpleNamespace(Handle=SimpleNamespace(ToInt64=lambda: HWND_FALSO))
        self.dialogo = None  # lo que devuelve el diálogo: una tupla de rutas, None (cancelado) o una excepción
        self.dialogos = 0

    def evaluate_js(self, script):
        self.js.append(script)

    def set_title(self, titulo):
        self.titulos.append(titulo)

    def create_file_dialog(self, tipo, *args, **kwargs):
        assert tipo == webview.FileDialog.OPEN, tipo
        self.dialogos += 1
        if isinstance(self.dialogo, Exception):
            raise self.dialogo
        return self.dialogo

    def mensajes(self):
        """Los mensajes que recibió la página, ya en JSON; limpia la lista. Cada uno tiene que ser exactamente remany.recibir(<JSON en ASCII>)."""
        recibidos = []
        for js in self.js:
            assert js.startswith("remany.recibir(") and js.endswith(")") and js.isascii() and "\n" not in js, js
            recibidos.append(json.loads(js[len("remany.recibir("):-1]))
        self.js.clear()
        return recibidos


def zip_aes(nombre, miembros, clave=b"infected"):
    ruta = tmp / nombre
    with pyzipper.AESZipFile(ruta, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(clave)
        for miembro, contenido in miembros.items():
            z.writestr(miembro, contenido)
    return str(ruta)


def fichero(nombre, contenido=b"hola mundo"):
    ruta = tmp / nombre
    ruta.write_bytes(contenido)
    return str(ruta)


def entregar(*rutas):
    """Lo que hace pywebview (edgechromium) al recibir de WebView2 los ficheros que se acaban de soltar."""
    _dnd_state["paths"] += [(os.path.basename(ruta), ruta) for ruta in rutas]


def evento(*rutas):
    """El evento «drop» tal como le llega al manejador de Python cuando pywebview ya ha puesto pywebviewFullPath."""
    return {"type": "drop", "dataTransfer": {"files": [{"name": os.path.basename(ruta), "pywebviewFullPath": ruta} for ruta in rutas]}}


user32 = ctypes.windll.user32


def titulo_nativo(hwnd):
    """El título de la ventana de Windows (GetWindowTextW), no el que pywebview recuerda."""
    texto = ctypes.create_unicode_buffer(256)
    user32.GetWindowTextW(ctypes.c_void_p(hwnd), texto, 256)
    return texto.value


def proceso_de(hwnd):
    pid = ctypes.c_ulong()
    user32.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(pid))
    return pid.value


# El recuadro «Análisis en curso» / «Análisis terminado» de la página: [¿recuadro oculto?, su título, ¿lo de en curso oculto?, ¿lo del final oculto?, titular del final, ¿su línea del
# dinámico oculta?, esa línea, el ::before del círculo (✓ o ✕), su fondo, el color del titular]
ESTADO_FIN = """(() => { const f = document.getElementById('fin'), t = document.getElementById('fin-titular'), d = document.getElementById('fin-din'), c = getComputedStyle(f, '::before');
    return [document.getElementById('avance').hidden, document.getElementById('avance-titulo').textContent, document.getElementById('en-curso').hidden, f.hidden,
            t.textContent, d.hidden, d.textContent, c.content, c.backgroundImage, getComputedStyle(t).color]; })()"""
VERDE, ROJO = "rgb(42, 157, 30)", "rgb(221, 17, 17)"  # el medio del degradado del círculo (#2a9d1e y #d11)
RECOMPONE_A_LA_VISTA = "[document.getElementById('recompone').getClientRects().length > 0, document.getElementById('recompone').hidden]"  # [¿tiene caja en pantalla?, ¿su atributo hidden?]

# Las pestañas «Analizar» y «Recomponer»: [el rol del contenedor, por pestaña [texto, rol, aria-selected, ¿deshabilitada?, rol del panel que dice controlar, ¿ese panel la nombra?], y de lo que
# es de una u otra (los controles de análisis, la contraseña y «Sin red», el progreso, el informe y la recomposición) si tiene caja en pantalla: «a la vista», no solo sin el atributo hidden]
IDS_DE_LOS_MODOS = ("dinamico", "campo-segundos", "analizar", "nota-dinamico", "campo-clave", "sinred", "avance", "informe", "recompone")
ESTADO_MODOS = """(() => { const c = document.getElementById('modos'), ver = id => document.getElementById(id).getClientRects().length > 0;
    return [c.getAttribute('role'), [...c.children].map(t => { const p = document.getElementById(t.getAttribute('aria-controls'));
              return [t.textContent, t.getAttribute('role'), t.getAttribute('aria-selected'), t.disabled, p && p.getAttribute('role'), p && p.getAttribute('aria-labelledby') === t.id]; }),
            Object.fromEntries(%s.map(id => [id, ver(id)]))]; })()""" % json.dumps(IDS_DE_LOS_MODOS)


# La disposición del cuerpo: [¿centrado (justify-content: center o safe center)?, el min-height de la caja de soltar]. Sin informe y en Analizar, la zona de soltar va centrada y grande (190 px);
# con informe, o en Recomponer, compacta y arriba (86 px): centrado y con más alto que la ventana, el panel de recomposición se cortaría por arriba, y las pestañas con él
DISPOSICION = "[getComputedStyle(document.querySelector('.cuerpo')).justifyContent.endsWith('center'), getComputedStyle(document.querySelector('.caja-soltar')).minHeight]"


def modos(recomponer, bloqueadas=(False, False), a_la_vista=()):
    """Lo que tiene que devolver ESTADO_MODOS: cuál de las dos pestañas está abierta, cuáles están deshabilitadas (Analizar, Recomponer) y qué está a la vista (lo demás, no)."""
    return ["tablist", [["Analizar", "tab", "false" if recomponer else "true", bloqueadas[0], "tabpanel", True],
                        ["Recomponer", "tab", "true" if recomponer else "false", bloqueadas[1], "tabpanel", True]], {i: i in a_la_vista for i in IDS_DE_LOS_MODOS}]


class Registro(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lineas = []

    def emit(self, registro):
        self.lineas.append(self.format(registro))


errores = Registro()
errores.setFormatter(logging.Formatter("%(levelname)s %(message)s"))  # con exc_info, format() añade la traza
logging.getLogger("remany").addHandler(errores)
registro = ventana.registro

try:
    # 1. El puente: la versión, y de público solo lo que la página puede llamar (un método «_privado» o nuevo sin pensar sería una puerta más desde la página)
    assert [nombre for nombre in dir(ventana.Puente) if not nombre.startswith("_")] == ["actualizar", "analizar", "elegir", "estado_dinamico", "recomponer", "version"]
    assert ventana.Puente(VentanaFalsa()).version() == __version__

    # 2. La página: CSP cerrada y nada externo ni montado con HTML
    html = files("remany").joinpath("ventana.html").read_text(encoding="utf-8")
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]*)"', html).group(1)
    assert csp == CSP, csp  # literal: el cambio de estilo (Windows 95 → XP) no tocó la política
    directivas = {d.split()[0]: d.split()[1:] for d in csp.split("; ")}
    assert directivas["default-src"] == ["'none'"] and directivas["connect-src"] == ["'none'"], csp
    assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp, csp  # los scripts y estilos propios van por nonce
    espacio_svg = "http://www.w3.org/2000/svg"  # el del mapa de conexiones (createElementNS): un identificador y no una dirección, nada se carga de ahí; es lo único con «http://»
    assert html.count(espacio_svg) == 1
    for prohibido in ("http://", "https://", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "prefers-color-scheme", "alert(", "confirm(",
                      'setAttribute("style"', "setAttribute('style'"):
        assert prohibido not in html.replace(espacio_svg, ""), prohibido
    assert not re.search(r"\b(?:src|href)=|@import|url\(", html), "la página no carga ficheros externos"
    assert html.count("<script") == 1 and html.count("<style") == 1, "un solo script y un solo estilo"
    # Windows XP (Luna): los colores de la paleta y las fuentes; la app ocupa todo el interior, sin barra de título ni fondo de escritorio de adorno
    for color in ("#ece9d8", "#d0d0bf", "#f6f5ef", "#0046d5", "#003c74", "#f8b33a", "#7f9db9", "#2bd23a", "#fff7d6", "#e5c365", "#c00", "#2a7d1e", "#808080",
                  "#0997ff", "Tahoma", '"Segoe UI"', '"Trebuchet MS"'):
        assert color in html, color
    for resto in ("#c0c0c0", "#000080", "#008080", "#4d8ae0", "Microsoft Sans Serif", "Windows 95", "Bliss", "bliss", "#5fa840"):  # nada del estilo anterior, del teal, del azul de fondo, de la pradera ni de la foto de Windows
        assert resto not in html, resto
    assert 'class="titulo"' not in html and "<h1>" not in html  # sin barra de título falsa: el marco es el de Windows 11
    assert html.count('role="alertdialog"') == 1 and html.count('id="aviso-aceptar"') == 1  # un único cuadro de mensaje, dentro de la página
    # La entropía alta es la de la terminal: una sola definición en Python, la misma en la página
    assert float(re.search(r"const ENTROPIA_ALTA = ([\d.]+);", html).group(1)) == estatico.ENTROPIA_ALTA
    # y el umbral de EMBER2024: el del veredicto (veredicto.EMBER_UMBRAL), también donde la barra pone su raya; ya no queda nada de «sin calibrar»
    assert float(re.search(r"const UMBRAL_EMBER = ([\d.]+);", html).group(1)) == veredicto.EMBER_UMBRAL
    assert "sin calibrar" not in html and "hito 7" not in html
    # El análisis dinámico: la casilla junto a «Sin red» y el campo de segundos, apagado de entrada y con los mismos límites y valor por defecto que Python
    assert html.index('id="sinred"') < html.index('id="dinamico" type="checkbox"') < html.index('id="segundos"') < html.index('id="analizar"')
    campo = re.search(r'<input id="segundos"[^>]*>', html).group(0)
    assert 'type="number"' in campo and " disabled" in campo and 'step="1"' in campo, campo
    assert all(f'{atributo}="{valor}"' in campo for atributo, valor in (("min", dinamico.TIEMPO_MINIMO), ("max", dinamico.TIEMPO_MAXIMO), ("value", dinamico.TIEMPO))), campo
    assert "Análisis dinámico siempre activo (Espacio aislado, sin red)" in html
    assert re.search(r"const CONTROLES = \[[^\]]*\bejecutarDin\b[^\]]*\bsegundos\b[^\]]*\];", html)  # se bloquean con el resto durante una tarea
    # Las pestañas «Analizar» y «Recomponer»: su propio contenedor (#pestanas es el de los ficheros de un zip), dentro de CONTROLES (no se cambia de pestaña a mitad de una tarea), y la
    # recomposición ya no la enseña el final de un análisis sino la pestaña
    assert html.count('role="tablist"') == 2 and re.search(r'<div id="modos" role="tablist"[^>]*>\s*<button id="modo-analizar" class="pestana"', html)
    assert re.search(r"const CONTROLES = \[[^\]]*\bbotonModoAnalizar\b[^\]]*\bbotonModoRecomponer\b[^\]]*\];", html)
    assert "mostrarRecompone" not in html
    assert "Lo ha escrito la máquina aislada que ejecutó la muestra: datos no fiables" in html
    assert all(html.count(f'id="{i}"') == 1 for i in ("avance-titulo", "en-curso", "fin", "fin-titular", "fin-din")) and "Análisis en curso" in html  # el recuadro del final del análisis
    primera, segunda = ventana.pagina(), ventana.pagina()
    assert "__NONCE__" not in primera and primera != segunda  # un nonce nuevo en cada arranque
    nonce = re.search(r"script-src 'nonce-([^']+)'", primera).group(1)
    assert f"style-src 'nonce-{nonce}'" in primera and primera.count(f'nonce="{nonce}"') == 2  # el script y el estilo de la página

    # 3. El puente sin ventana: con una ventana falsa que anota lo que recibiría la página
    ventana.vigilar_soltados()
    w = VentanaFalsa()
    puente = ventana.Puente(w)

    # 3a. Lo que anota el registro de lo soltado: la ruta con el unquote que pywebview le aplica al entregarla
    entregar(r"C:\datos\a%41.txt")
    assert r"C:\datos\aA.txt" in ventana.soltadas

    # 3b. Soltar: el manejador fija el elegido con una ruta que WebView2 entregó
    texto = fichero("a.txt")
    entregar(texto)
    puente._soltar(evento(texto))
    assert puente._elegido == texto
    assert w.mensajes() == [{"tipo": "elegido", "nombre": "a.txt", "bytes": 10, "es_zip": False}]

    # 3c. es_zip se decide por el contenido, no por la extensión
    zip_ok = zip_aes("cifrado.dat", {"uno.txt": b"hola"})
    falso_zip = fichero("parece.zip", b"esto no es un zip")
    entregar(zip_ok, falso_zip)
    puente._soltar(evento(zip_ok))
    puente._soltar(evento(falso_zip))
    zip_elegido, falso_elegido = w.mensajes()
    assert zip_elegido["es_zip"] is True and zip_elegido["nombre"] == "cifrado.dat" and falso_elegido["es_zip"] is False, (zip_elegido, falso_elegido)

    # 3d. Una carpeta se rechaza con mensaje y el elegido no cambia
    carpeta = tmp / "carpeta"
    carpeta.mkdir()
    entregar(str(carpeta))
    puente._soltar(evento(str(carpeta)))
    [m] = w.mensajes()
    assert m["tipo"] == "rechazado" and "carpeta" in m["texto"] and puente._elegido == falso_zip, m

    # 3e. Varios ficheros: se coge el primero y se dice
    otro = fichero("b.txt", b"adios")
    entregar(texto, otro)
    puente._soltar(evento(texto, otro))
    elegido, aviso = w.mensajes()
    assert puente._elegido == texto and elegido["nombre"] == "a.txt" and aviso["tipo"] == "aviso", (elegido, aviso)
    assert "2 ficheros" in aviso["texto"] and "primero" in aviso["texto"], aviso

    # 3f. La página no puede dar una ruta: un evento falso (con su propio pywebviewFullPath) o roto no fija nada y no lanza excepciones
    secreto = fichero("secreto.txt")  # existe, pero WebView2 no lo entregó
    for falso in (evento(secreto), None, "texto", [], {}, {"dataTransfer": None}, {"dataTransfer": {"files": []}}, {"dataTransfer": {"files": {"0": 1}}},
                  {"dataTransfer": {"files": ["a.txt"]}}, {"dataTransfer": {"files": [{"name": "x"}]}},
                  {"dataTransfer": {"files": [{"pywebviewFullPath": 5}]}}, {"dataTransfer": {"files": [{"pywebviewFullPath": [texto]}]}}):
        puente._soltar(falso)
        [m] = w.mensajes()
        assert m["tipo"] == "rechazado" and puente._elegido == texto, (falso, m, puente._elegido)

    # 3g. El diálogo nativo: lo que elige el usuario se fija; cancelar no cambia nada; si falla, mensaje (sin traza) y el puente sigue vivo
    w.dialogo = (otro,)
    assert puente.elegir() is None and puente._elegido == otro and w.dialogos == 1
    assert w.mensajes() == [{"tipo": "elegido", "nombre": "b.txt", "bytes": 5, "es_zip": False}]
    w.dialogo = None
    puente.elegir()
    assert puente._elegido == otro and w.mensajes() == []
    w.dialogo = RuntimeError("fallo-interno-del-dialogo")
    puente.elegir()
    [m] = w.mensajes()
    assert m["tipo"] == "rechazado" and "fallo-interno" not in m["texto"] and puente._elegido == otro, m
    w.dialogo = (str(tmp / "no-existe.txt"),)  # borrado entre medias
    puente.elegir()
    [m] = w.mensajes()
    assert m["tipo"] == "rechazado" and puente._elegido == otro, m
    errores.lineas.clear()

    # 3h. analizar sin elegido se rechaza, y no arranca nada
    def reventar(*args, **kwargs):
        raise AssertionError(f"el motor no debía llamarse: {args}")

    vacio = ventana.Puente(VentanaFalsa())
    with mock.patch.object(analisis, "informes", reventar):
        r = vacio.analizar("infected", True)
        assert r["ok"] is False and "elegido" in r["motivo"] and vacio._hilo is None, r

        # 3i. Los argumentos de la página: contraseña que no es str o de más de 256, sin_red que no es bool
        for clave, sin_red in ((5, True), (None, True), (b"infected", True), (["x"], True), ({"a": 1}, True), ("a" * 257, True), ("ñ" * 257, False),
                               ("infected", "si"), ("infected", 1), ("infected", 0), ("infected", None), ("infected", [])):
            r = puente.analizar(clave, sin_red)
            assert r["ok"] is False and "elegido" not in r["motivo"] and puente._hilo is None and not puente._ocupado, (clave, sin_red, r)

        # 3i2. Los argumentos de actualizar: la casilla «Sin CIRCL» tiene que ser un booleano
        for valor in ("si", 1, None, [], {}):
            r = puente.actualizar(valor)
            assert r["ok"] is False and "Sin CIRCL" in r["motivo"] and puente._hilo is None and not puente._ocupado, (valor, r)

        # 3i3. Los argumentos del dinámico: la casilla tiene que ser un bool y los segundos un int de verdad (ni bool, ni float, ni texto) entre el mínimo y el máximo;
        # se validan siempre, también con la casilla sin marcar
        MIN, MAX = dinamico.TIEMPO_MINIMO, dinamico.TIEMPO_MAXIMO
        CASILLA = "casilla del análisis dinámico"
        for casilla, tiempo, motivo in ((1, 60, CASILLA), (0, 60, CASILLA), ("si", 60, CASILLA), (None, 60, CASILLA), ([], 60, CASILLA),
                                        (True, True, "tiempo"), (False, True, "tiempo"), (True, 60.0, "tiempo"), (True, "60", "tiempo"), (True, None, "tiempo"), (True, [60], "tiempo"),
                                        (True, {"a": 1}, "tiempo"), (True, MIN - 1, "tiempo"), (True, MAX + 1, "tiempo"), (True, 0, "tiempo"), (True, -5, "tiempo"), (False, 10**9, "tiempo")):
            r = puente.analizar("", False, casilla, tiempo)
            assert r["ok"] is False and motivo in r["motivo"] and "elegido" not in r["motivo"] and puente._hilo is None and not puente._ocupado, (casilla, tiempo, r)
            assert (f"{MIN} y {MAX}" in r["motivo"]) == (motivo == "tiempo"), r  # el rechazo de los segundos dice los límites
    assert w.mensajes() == []

    # 3j. analizar con un motor falso: cada parte llega con JSON válido, también con nombres y valores hostiles, y al final «terminado»
    llamadas = []

    def valor_de(parte):  # en_linea es None con sin_red: la página lo enseña como «no aplica»
        return None if parte == "en_linea" else {"parte": parte, "texto": HOSTIL, "lista": [1, None, True], "n": 0.5}

    def motor_falso(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
        llamadas.append((ruta, clave, sin_red))
        for indice, nombre in enumerate(("uno.txt", HOSTIL)):
            avisar(indice, "nombre", nombre)
            for parte in PARTES:
                avisar(indice, parte, valor_de(parte))
            yield {"nombre": nombre}

    def correr(puente, *argumentos):
        r = puente.analizar(*argumentos)
        if r["ok"]:
            puente._hilo.join(10)
            assert not puente._hilo.is_alive()
        return r

    with mock.patch.object(analisis, "informes", motor_falso):
        assert correr(puente, "infected", True) == {"ok": True} and puente._hilo.daemon is True  # daemon: cerrar la ventana a medias no deja el proceso colgado
        recibidos = w.mensajes()
        esperado = [{"tipo": "inicio", "partes": PARTES}]
        for indice, nombre in enumerate(("uno.txt", HOSTIL)):
            esperado.append({"tipo": "parte", "indice": indice, "parte": "nombre", "valor": nombre})
            esperado += [{"tipo": "parte", "indice": indice, "parte": parte, "valor": valor_de(parte)} for parte in PARTES]
        esperado.append({"tipo": "terminado", "ficheros": 2})
        assert recibidos == esperado, recibidos
        assert llamadas[-1] == (otro, "infected", True), llamadas  # la ruta es la elegida, no una que dé la página; la clave y el interruptor, los de la página
        assert not puente._ocupado
        # clave vacía = el zip como un fichero más (clave None en el motor); y sin_red por defecto apagado
        assert correr(puente, "", False) == {"ok": True}
        assert llamadas[-1] == (otro, None, False), llamadas
        assert correr(puente, "x" * 256, False) == {"ok": True}  # el tope es de 256 inclusive
        w.mensajes()

    # 3j2. El análisis dinámico, con dinamico.analizar/informe falsos: tras el estático, las fases y el «fin» con el informe; el puente sigue ocupado hasta el último mensaje
    w4 = VentanaFalsa()
    p4 = ventana.Puente(w4)
    estados = []  # p4._ocupado en el momento de mandar cada mensaje
    w4.evaluate_js = lambda script: (estados.append(p4._ocupado), w4.js.append(script)) and None
    assert p4._fijar(otro) and [m["tipo"] for m in w4.mensajes()] == ["elegido"]
    del estados[:]
    informe_falso = {"informe": "Noriben_t.txt", "procesos": [{"pid": "1", "padre": HOSTIL, "orden": HOSTIL}], "ficheros": [], "registro": [], "red": [], "hosts": [HOSTIL],
                     "totales": {"procesos": 5, "ficheros": 4, "registro": 3, "red": 2}, "de_la_muestra": {"procesos": 1, "ficheros": 0, "registro": 0, "red": 0}, "recortado": False}
    guia_falsa = [{"tecnica": "T1547.001 Registry Run Keys / Startup Folder", "que": "Valor de prueba", "como": "Bórralo a mano."}]
    lanzadas, hay_que_soltar, en_el_dinamico, resultado_din = [], threading.Event(), threading.Event(), {"informe": informe_falso}

    def analizar_falso(fichero, clave, tiempo, maximo=None, aviso=None):
        lanzadas.append((fichero, clave, tiempo))
        for fase in ("arrancando", "ejecutando"):
            aviso(fase)
        en_el_dinamico.set()
        assert hay_que_soltar.wait(20)
        aviso("apagando")
        return {"resultados": tmp / "res-din", "estado": "ok", "motivo": HOSTIL}

    def motor_uno(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
        avisar(0, "nombre", "uno.exe")
        for parte in PARTES:
            avisar(0, parte, valor_de(parte))
        yield {"nombre": "uno.exe"}

    def fase(texto):
        return {"tipo": "dinamico", "fase": texto}

    def correr4(*argumentos):
        r = p4.analizar(*argumentos)
        if r["ok"]:
            p4._hilo.join(10)
            assert not p4._hilo.is_alive()
        return r

    with mock.patch.object(dinamico, "analizar", analizar_falso), mock.patch.object(dinamico, "informe", lambda carpeta: resultado_din["informe"]), \
            mock.patch.object(limpieza, "guia", lambda informe: guia_falsa):
        hay_que_soltar.set()
        with mock.patch.object(analisis, "informes", motor_falso):
            # fichero suelto (clave vacía = None): se lanza, con la ruta elegida, la clave None y los segundos de la página
            assert correr4("", True, True, 45) == {"ok": True}
            recibidos = w4.mensajes()
            assert recibidos[0] == {"tipo": "inicio", "partes": PARTES} and recibidos[-5:] == [
                {"tipo": "terminado", "ficheros": 2, "dinamico": True}, fase("arrancando"), fase("ejecutando"), fase("apagando"),
                {"tipo": "dinamico", "fase": "fin", "estado": "ok", "motivo": HOSTIL, "carpeta": str(tmp / "res-din"), "informe": informe_falso,
                 "indicadores": {"hosts": [], "recortado": False}, "limpieza": guia_falsa, "mapa": None,
                 "veredicto": veredicto.decidir({"nombre": "uno.txt"}, informe_falso, {"hosts": [], "recortado": False}, "ok")}], recibidos[-5:]  # sin "hosts_muestra" en el informe, los indicadores salen vacíos (y sin tocar la red)
            persistente = recibidos[-1]["veredicto"]  # la guía falsa trae una persistencia de verdad (T1547.001): el veredicto del «fin» la cuenta
            assert persistente["veredicto"] == "sospechoso" and [r["id"] for r in persistente["reglas"]] == ["PERSISTENCIA"], persistente
            assert lanzadas[-1] == (otro, None, 45) and not p4._ocupado
            assert all(estados[:-1]) and estados[-1] is False, estados  # ocupado durante todo, también al mandar «terminado»; el «fin» sale ya con el puente libre
            del estados[:]
            # sin la casilla, nada de «dinamico»: ni el campo en «terminado» ni mensajes de fase
            assert correr4("", False, False, 60) == {"ok": True} and len(lanzadas) == 1
            assert w4.mensajes()[-1] == {"tipo": "terminado", "ficheros": 2}
            # los segundos en sus límites se aceptan
            for tiempo in (dinamico.TIEMPO_MINIMO, dinamico.TIEMPO_MAXIMO):
                assert correr4("", False, True, tiempo) == {"ok": True} and lanzadas[-1] == (otro, None, tiempo)
            w4.mensajes()
            # un zip con contraseña y DOS ficheros: no se lanza (analiza.py solo admite uno) y se dice, con el estático ya pintado
            n = len(lanzadas)
            assert correr4("infected", False, True, 30) == {"ok": True} and len(lanzadas) == n
            *_, terminado, final = w4.mensajes()
            assert terminado == {"tipo": "terminado", "ficheros": 2, "dinamico": True}, terminado
            assert final["tipo"] == "dinamico" and final["fase"] == "error" and "2 ficheros" in final["texto"] and "solo se admite uno" in final["texto"], final
            assert not p4._ocupado
        with mock.patch.object(analisis, "informes", motor_uno):
            # un zip con contraseña y UN fichero sí: entra al Espacio aislado el zip cifrado y su contraseña
            assert correr4("infected", False, True, 30) == {"ok": True} and lanzadas[-1] == (otro, "infected", 30)
            assert w4.mensajes()[-1]["fase"] == "fin"
            # informe que no se pudo leer: llega None
            resultado_din["informe"] = None
            assert correr4("", False, True, 30) == {"ok": True}
            final = w4.mensajes()[-1]
            assert final["informe"] is None and final["veredicto"]["no_comprobado"][-1] == "análisis dinámico: sin informe legible (estado: ok)", final  # el veredicto lo dice
            resultado_din["informe"] = informe_falso
            # Los indicadores del «fin»: los hosts de la muestra del informe y el «Sin red» de la página llegan a analisis.indicadores; sin informe no se llama; si falla, None y el «fin» sigue
            pedidos, informe_con_hosts = [], {**informe_falso, "hosts_muestra": ["a.example", "10.0.0.1"]}
            indicadores_falsos = {"hosts": [{"host": "a.example", "listas": None, "en_linea": None, "motivo": None}], "recortado": False}
            resultado_din["informe"] = informe_con_hosts
            with mock.patch.object(analisis, "indicadores", lambda hosts, sin_red: pedidos.append((hosts, sin_red)) or indicadores_falsos):
                for sin_red in (True, False):
                    assert correr4("", sin_red, True, 30) == {"ok": True}
                    final = w4.mensajes()[-1]
                    assert final["fase"] == "fin" and final["indicadores"] == indicadores_falsos, final
                assert pedidos == [(["a.example", "10.0.0.1"], True), (["a.example", "10.0.0.1"], False)], pedidos
                resultado_din["informe"] = None
                assert correr4("", False, True, 30) == {"ok": True}
                final = w4.mensajes()[-1]
                assert final["indicadores"] is None and final["limpieza"] is None and len(pedidos) == 2  # sin informe, ni hosts ni guía
            errores.lineas.clear()

            def veredicto_roto(*args):
                raise OSError("veredicto-roto-secreto")

            resultado_din["informe"] = informe_falso
            with mock.patch.object(veredicto, "decidir", veredicto_roto):
                assert correr4("", False, True, 30) == {"ok": True}
                final = w4.mensajes()[-1]
                assert final["fase"] == "fin" and final["veredicto"] is None and final["informe"] == informe_falso and "secreto" not in json.dumps(final), final  # el estático se queda
                assert len(errores.lineas) == 1 and "veredicto-roto-secreto" in errores.lineas[0] and "Traceback" in errores.lineas[0], errores.lineas  # la traza, al registro
                assert not p4._ocupado
            errores.lineas.clear()

            def guia_rota(informe):
                raise OSError("guia-rota-secreta")

            resultado_din["informe"] = informe_falso
            with mock.patch.object(limpieza, "guia", guia_rota):
                assert correr4("", False, True, 30) == {"ok": True}
                final = w4.mensajes()[-1]
                assert final["fase"] == "fin" and final["limpieza"] is None and final["informe"] == informe_falso and "secreta" not in json.dumps(final), final  # el informe se queda
                assert "regla PERSISTENCIA: no se pudo evaluar (OSError)" in final["veredicto"]["no_comprobado"], final  # el veredicto no se cae con la guía: dice qué regla no pudo
                assert len(errores.lineas) == 1 and "guia-rota-secreta" in errores.lineas[0] and "Traceback" in errores.lineas[0], errores.lineas  # la traza, al registro
                assert not p4._ocupado
            errores.lineas.clear()

            def indicadores_rotos(hosts, sin_red):
                raise OSError("lista-local-rota-secreta")

            resultado_din["informe"] = informe_con_hosts
            with mock.patch.object(analisis, "indicadores", indicadores_rotos):
                assert correr4("", False, True, 30) == {"ok": True}
                final = w4.mensajes()[-1]
                assert final["fase"] == "fin" and final["indicadores"] is None and final["informe"] == informe_con_hosts and "secreta" not in json.dumps(final), final  # el informe se queda
                assert len(errores.lineas) == 1 and "lista-local-rota-secreta" in errores.lineas[0] and "Traceback" in errores.lineas[0], errores.lineas  # la traza, al registro
                assert not p4._ocupado
            errores.lineas.clear()
            # El mapa de conexiones del «fin»: mapa.construir del informe con sus indicadores y el veredicto del fichero (el nuevo); None si no hay nada que dibujar o no hay informe
            informe_con_red = {**informe_falso, "procesos": [{"pid": "5", "padre": "cmd.exe", "orden": dinamico.INVITADO_TRABAJO + "\\muestra\\m.exe"}],
                               "red": [{"protocolo": "DNS", "direccion": "intento", "proceso": "m.exe", "servidor": "malo.example (A) (sin respuesta)"}], "hosts_muestra": ["malo.example"]}
            indicadores_con_red = {"hosts": [{"host": "malo.example", "listas": None, "motivo": None, "en_linea": {
                "URLhaus": {"estado": "malware", "detalle": "HOST CON MALWARE CONOCIDO"}, "ThreatFox": {"estado": "no figura", "detalle": "no figura"}, "VirusTotal": {"estado": "no figura", "detalle": "no figura"}}}],
                                   "recortado": False}
            resultado_din["informe"] = informe_con_red
            with mock.patch.object(analisis, "indicadores", lambda hosts, sin_red: indicadores_con_red):
                assert correr4("", False, True, 30) == {"ok": True}
                final = w4.mensajes()[-1]
                assert final["fase"] == "fin" and final["mapa"] == mapa.construir(informe_con_red, indicadores_con_red, final["veredicto"]) and final["mapa"] is not None, final
                assert {n["etiqueta"]: n["riesgo"] for n in final["mapa"]["nodos"]} == {"m.exe": "malicioso", "malo.example": "malicioso"} and final["veredicto"]["veredicto"] == "malicioso", final["mapa"]
                assert json.loads(json.dumps(final["mapa"])) == final["mapa"]  # viaja a la página por JSON
                resultado_din["informe"] = None
                assert correr4("", False, True, 30) == {"ok": True}
                assert w4.mensajes()[-1]["mapa"] is None  # sin informe, ni mapa ni nada que explicar
                errores.lineas.clear()

                def mapa_roto(*args):
                    raise OSError("mapa-roto-secreto")

                resultado_din["informe"] = informe_con_red
                with mock.patch.object(mapa, "construir", mapa_roto):
                    assert correr4("", False, True, 30) == {"ok": True}
                    final = w4.mensajes()[-1]
                    assert final["fase"] == "fin" and final["mapa"] is False and final["informe"] == informe_con_red and final["veredicto"] is not None and "secreto" not in json.dumps(final), final  # el informe se queda
                    assert len(errores.lineas) == 1 and "mapa-roto-secreto" in errores.lineas[0] and "Traceback" in errores.lineas[0], errores.lineas  # la traza, al registro
                    assert not p4._ocupado
            errores.lineas.clear()
            resultado_din["informe"] = informe_falso
            # mientras dura el Espacio aislado el puente sigue ocupado: ni otro análisis ni una actualización
            hay_que_soltar.clear()
            en_el_dinamico.clear()
            assert p4.analizar("", False, True, 30) == {"ok": True}
            assert en_el_dinamico.wait(10) and p4._ocupado
            for rechazado in (p4.analizar("", False, False, 30), p4.analizar("", False, True, 30), p4.actualizar(False)):
                assert rechazado["ok"] is False and "en marcha" in rechazado["motivo"], rechazado
            assert [m.get("fase") for m in w4.mensajes()][-3:] == [None, "arrancando", "ejecutando"]  # «terminado» (sin fase) y las dos primeras fases; el fin aún no
            hay_que_soltar.set()
            p4._hilo.join(10)
            assert not p4._hilo.is_alive() and not p4._ocupado and w4.mensajes()[-1]["fase"] == "fin"
            # ErrorDinamico (sin Espacio aislado, faltan herramientas, otro en marcha): fase «error» con su texto, sin traza, y el puente queda libre
            errores.lineas.clear()

            def sin_espacio(fichero, clave, tiempo, maximo=None, aviso=None):
                raise dinamico.ErrorDinamico("no está disponible el Espacio aislado de Windows: así se activa")

            with mock.patch.object(dinamico, "analizar", sin_espacio):
                assert correr4("", False, True, 30) == {"ok": True}
                *_, terminado, final = w4.mensajes()
                assert terminado["dinamico"] is True and final == {"tipo": "dinamico", "fase": "error", "texto": "no está disponible el Espacio aislado de Windows: así se activa"}, final
                assert not p4._ocupado and errores.lineas == []

            # Sin Espacio aislado o sin sus herramientas (dinamico.disponible dice que no): dinamico.analizar no se llama, el estático se hace entero y el dinámico sale como fase
            # «no_disponible» con el motivo. No es un error (ni fase «error» ni «error» del estático ni traza), y el veredicto del estático ya cuenta que el dinámico no se ejecutó
            sin_llamar = []

            def no_debia_llamarse(fichero, clave, tiempo, maximo=None, aviso=None):
                sin_llamar.append(fichero)
                raise AssertionError("dinamico.analizar no debía llamarse sin Espacio aislado")

            def motor_con_veredicto(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
                avisar(0, "nombre", "uno.exe")
                informe_estatico = notepad_falso()  # con el veredicto de verdad (veredicto.decidir sobre el estático, sin dinámico)
                for parte in PARTES:
                    avisar(0, parte, informe_estatico[parte])
                yield {"nombre": "uno.exe"}

            with mock.patch.object(dinamico, "disponible", lambda: (False, "MOTIVO-DE-PRUEBA")), mock.patch.object(dinamico, "analizar", no_debia_llamarse), \
                    mock.patch.object(analisis, "informes", motor_con_veredicto):
                assert correr4("", False, True, 30) == {"ok": True}
                recibidos = w4.mensajes()
                *_, veredicto_estatico, terminado, final = recibidos
                assert veredicto_estatico["parte"] == "veredicto" and "análisis dinámico (Espacio aislado): no se ejecutó" in veredicto_estatico["valor"]["no_comprobado"], veredicto_estatico
                assert terminado == {"tipo": "terminado", "ficheros": 1, "dinamico": True}, terminado
                assert final == {"tipo": "dinamico", "fase": "no_disponible", "texto": "MOTIVO-DE-PRUEBA"}, final  # solo el porqué: «no disponible en este equipo» lo pone la página
                assert sin_llamar == [] and not any(m["tipo"] == "error" or m.get("fase") == "error" for m in recibidos), (sin_llamar, recibidos)
                assert not p4._ocupado and errores.lineas == []

            # cualquier otra excepción: error genérico sin traza en la página (la traza va al registro) y el puente queda libre
            def roto(fichero, clave, tiempo, maximo=None, aviso=None):
                raise KeyError("detalle-interno-secreto")

            with mock.patch.object(dinamico, "analizar", roto):
                assert correr4("", False, True, 30) == {"ok": True}
                final = w4.mensajes()[-1]
                assert final["tipo"] == "dinamico" and final["fase"] == "error" and "secreto" not in final["texto"] and "KeyError" not in final["texto"] and "Traceback" not in final["texto"], final
                assert len(errores.lineas) == 1 and "detalle-interno-secreto" in errores.lineas[0] and "Traceback" in errores.lineas[0], errores.lineas
                assert not p4._ocupado
            errores.lineas.clear()
            # si el estático falla (contraseña mala), el dinámico no se lanza y el error es el de siempre
            n = len(lanzadas)
        entregar(zip_ok)
        assert p4._fijar(zip_ok)
        w4.mensajes()
        assert correr4("mala", False, True, 30) == {"ok": True} and len(lanzadas) == n
        assert w4.mensajes() == [{"tipo": "inicio", "partes": PARTES}, {"tipo": "error", "texto": "contraseña incorrecta"}] and not p4._ocupado
        p4._fijar(otro)
        w4.mensajes()

    # 3j3. El final del análisis se nota fuera de la página: el título (vuelve a «remAny» al empezar otro), el parpadeo del botón de la barra de tareas y, si duró más de
    # SEGUNDOS_PARA_SONAR, el pitido. Los falsos de FlashWindowEx y MessageBeep (arriba) anotan la llamada en `fuera`, y aquí también lo que recibe la página y el título, para ver
    # el orden. El reloj de ventana (ventana.time) es falso: el motor lo adelanta y no se espera de verdad
    reloj = [1000.0]
    w5 = VentanaFalsa()
    p5 = ventana.Puente(w5)
    w5.evaluate_js = lambda script: fuera.append(("pagina", json.loads(script[len("remany.recibir("):-1])))
    w5.set_title = lambda titulo: fuera.append(("titulo", titulo))
    assert p5._fijar(otro)
    PARPADEO = ("parpadeo", HWND_FALSO, 0xF, ctypes.sizeof(ventana._FLASHWINFO))  # FLASHW_ALL (3) | FLASHW_TIMERNOFG (0xC), con el HWND de la ventana
    assert (ventana.FLASHW_ALL, ventana.FLASHW_TIMERNOFG) == (3, 0xC) and ventana.SEGUNDOS_PARA_SONAR == 20
    FIN, ERROR = ("titulo", "remAny — análisis terminado"), ("titulo", "remAny — error")
    ni_parpadeo_ni_pitido = lambda hecho: [h for h in hecho if h[0] in ("parpadeo", "pitido")] == []

    def motor_que_tarda(segundos, falla=False):
        def motor(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
            avisar(0, "nombre", "uno.txt")
            reloj[0] += segundos
            if falla:
                raise analisis.ErrorAnalisis("contraseña incorrecta")
            yield {"nombre": "uno.txt"}
        return motor

    def correr5(motor, *argumentos):
        del fuera[:]
        with mock.patch.object(analisis, "informes", motor):
            assert p5.analizar(*argumentos) == {"ok": True}
            p5._hilo.join(10)
            assert not p5._hilo.is_alive() and not p5._ocupado
        return list(fuera)

    with mock.patch.object(ventana, "time", SimpleNamespace(monotonic=lambda: reloj[0])):
        # un análisis corto (y el justo de 20 s, que no es «más de 20»): «remAny» al empezar; al final el título, el parpadeo y solo después el «terminado» a la página; sin pitido
        for segundos in (3, ventana.SEGUNDOS_PARA_SONAR):
            hecho = correr5(motor_que_tarda(segundos), "", True)
            assert hecho[0] == ("titulo", "remAny") and hecho[1][1]["tipo"] == "inicio" and ni_parpadeo_ni_pitido(hecho[:-3]), hecho  # nada de esto antes del final
            assert hecho[-3:] == [FIN, PARPADEO, ("pagina", {"tipo": "terminado", "ficheros": 1})], hecho
        # uno largo: además el pitido, justo antes de mandar el final
        hecho = correr5(motor_que_tarda(ventana.SEGUNDOS_PARA_SONAR + 1), "", True)
        assert ni_parpadeo_ni_pitido(hecho[:-4]) and hecho[-4:] == [FIN, PARPADEO, ("pitido",), ("pagina", {"tipo": "terminado", "ficheros": 1})], hecho
        # el título cambia y vuelve a «remAny» con cada análisis nuevo
        assert [h[1] for h in hecho if h[0] == "titulo"] == ["remAny", "remAny — análisis terminado"]
        # con error del motor (contraseña mala...): título de error y parpadeo, y pitido solo si tardó
        hecho = correr5(motor_que_tarda(2, falla=True), "x", True)
        assert ni_parpadeo_ni_pitido(hecho[:-3]) and hecho[-3:] == [ERROR, PARPADEO, ("pagina", {"tipo": "error", "texto": "contraseña incorrecta"})], hecho
        hecho = correr5(motor_que_tarda(60, falla=True), "x", True)
        assert hecho[-4:] == [ERROR, PARPADEO, ("pitido",), ("pagina", {"tipo": "error", "texto": "contraseña incorrecta"})], hecho

        # con el dinámico, el «terminado» del estático (dinamico: True) NO es el final: ni título ni parpadeo ni pitido hasta el último mensaje
        suelta5, dentro5 = threading.Event(), threading.Event()

        def dinamico_que_tarda(fichero, clave, tiempo, maximo=None, aviso=None):
            aviso("ejecutando")
            dentro5.set()
            assert suelta5.wait(20)
            reloj[0] += 200
            return {"resultados": tmp / "res-din", "estado": "ok", "motivo": ""}

        del fuera[:]
        with mock.patch.object(dinamico, "analizar", dinamico_que_tarda), mock.patch.object(dinamico, "informe", lambda carpeta: None), \
                mock.patch.object(analisis, "informes", motor_que_tarda(5)):
            assert p5.analizar("", True, True, 30) == {"ok": True}
            assert dentro5.wait(10)
            assert ("pagina", {"tipo": "terminado", "ficheros": 1, "dinamico": True}) in fuera and ("pagina", {"tipo": "dinamico", "fase": "ejecutando"}) in fuera, fuera
            assert ni_parpadeo_ni_pitido(fuera) and [h for h in fuera if h[0] == "titulo"] == [("titulo", "remAny")], fuera
            suelta5.set()
            p5._hilo.join(10)
            assert not p5._hilo.is_alive() and fuera[-1][1]["fase"] == "fin" and fuera[-4:-1] == [FIN, PARPADEO, ("pitido",)], fuera  # 205 s en total
        # la fase «error» del dinámico (sin Espacio aislado...) también es un final: título de error y parpadeo; con el dinámico sin lanzar, rápido y sin pitido
        def sin_espacio5(fichero, clave, tiempo, maximo=None, aviso=None):
            raise dinamico.ErrorDinamico("no está disponible el Espacio aislado de Windows")

        with mock.patch.object(dinamico, "analizar", sin_espacio5):
            hecho = correr5(motor_que_tarda(1), "", True, True, 30)
        assert hecho[-3:-1] == [ERROR, PARPADEO] and hecho[-1][1]["fase"] == "error" and ("pitido",) not in hecho, hecho
        # y sin Espacio aislado de verdad (dinamico.disponible dice que no) tampoco hay fallo: título de fin y no de error (sin_espacio5 fallaría si se llamase)
        with mock.patch.object(dinamico, "disponible", lambda: (False, "MOTIVO-DE-PRUEBA")), mock.patch.object(dinamico, "analizar", sin_espacio5):
            hecho = correr5(motor_que_tarda(1), "", True, True, 30)
        assert hecho[-3:-1] == [FIN, PARPADEO] and hecho[-1] == ("pagina", {"tipo": "dinamico", "fase": "no_disponible", "texto": "MOTIVO-DE-PRUEBA"}), hecho
        assert ("pitido",) not in hecho and ERROR not in hecho, hecho

        # un fallo del título, del parpadeo o del pitido se registra y no estropea nada: lo demás se hace y el final llega a la página
        def roto(*args):
            raise OSError("fallo-del-sistema")

        errores.lineas.clear()
        with mock.patch.object(w5, "set_title", roto), mock.patch.object(ctypes.windll.user32, "FlashWindowEx", roto), mock.patch.object(winsound, "MessageBeep", roto):
            hecho = correr5(motor_que_tarda(60), "", True)
        assert hecho[-1] == ("pagina", {"tipo": "terminado", "ficheros": 1}) and not p5._ocupado, hecho
        assert [l.split("\n")[0] for l in errores.lineas] == ["ERROR no se pudo cambiar el título de la ventana"] * 2 + ["ERROR no se pudo hacer parpadear la barra de tareas",
                                                                                                                         "ERROR no se pudo hacer sonar el aviso"], errores.lineas
        assert all("OSError: fallo-del-sistema" in l for l in errores.lineas)
        errores.lineas.clear()

        # con la ventana cerrada no se hace nada de esto
        w5.events.closed.set()
        hecho = correr5(motor_que_tarda(60), "", True)
        assert ni_parpadeo_ni_pitido(hecho) and FIN not in hecho and not any(h[0] == "pagina" for h in hecho), hecho
        w5.events.closed.clear()

        # parpadear() de verdad (con FlashWindowEx falso): el HWND sale de window.native.Handle, y si no hay forma de sacarlo lanza (el puente lo registra y sigue)
        del fuera[:]
        ventana.parpadear(VentanaFalsa())
        assert fuera == [PARPADEO], fuera
        try:
            ventana.parpadear(SimpleNamespace(native=None))
            raise AssertionError("tendría que haber lanzado sin HWND")
        except AttributeError:
            pass
    del fuera[:]

    # 3k. Contraseña mala de un zip AES de prueba (inofensivo, creado aquí), con el motor de verdad: el texto del motor como error y sin ninguna parte
    entregar(zip_ok)
    puente._soltar(evento(zip_ok))
    w.mensajes()
    assert correr(puente, "mala", True) == {"ok": True}
    assert w.mensajes() == [{"tipo": "inicio", "partes": PARTES}, {"tipo": "error", "texto": "contraseña incorrecta"}]
    assert not puente._ocupado and errores.lineas == []

    # 3l. Cualquier otra excepción: error genérico sin traza en la página (la traza va al registro) y el puente queda libre
    def motor_roto(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
        avisar(0, "nombre", "uno.txt")
        raise KeyError("detalle-interno-secreto")
        yield  # noqa: hace de esto un generador, como el motor de verdad

    with mock.patch.object(analisis, "informes", motor_roto):
        assert correr(puente, "", True) == {"ok": True}
        *_, final = w.mensajes()
        assert final["tipo"] == "error" and "secreto" not in final["texto"] and "Traceback" not in final["texto"] and "KeyError" not in final["texto"], final
        assert len(errores.lineas) == 1 and "detalle-interno-secreto" in errores.lineas[0] and "Traceback" in errores.lineas[0], errores.lineas
        assert not puente._ocupado
    errores.lineas.clear()

    # 3m. Dos analizar seguidos: el segundo se rechaza mientras dura el primero (y no se puede cambiar el fichero ni abrir el diálogo); al terminar, se puede otra vez
    seguir, dentro = threading.Event(), threading.Event()

    def motor_lento(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
        avisar(0, "nombre", "lento.txt")
        dentro.set()
        assert seguir.wait(20), "el test no soltó el motor"
        yield {"nombre": "lento.txt"}

    with mock.patch.object(analisis, "informes", motor_lento):
        assert puente.analizar("", True) == {"ok": True}
        assert dentro.wait(10)
        segundo = puente.analizar("", True)
        assert segundo["ok"] is False and "en marcha" in segundo["motivo"], segundo
        no_actualiza = puente.actualizar(False)  # tampoco se puede actualizar mientras analiza
        assert no_actualiza["ok"] is False and "en marcha" in no_actualiza["motivo"], no_actualiza
        w.mensajes()
        w.dialogo = (otro,)
        dialogos = w.dialogos
        puente.elegir()
        assert w.dialogos == dialogos and puente._fijar(otro) is False and puente._elegido == zip_ok  # mientras analiza, ni diálogo ni otro fichero
        assert [m["tipo"] for m in w.mensajes()] == ["rechazado", "rechazado"]
        seguir.set()
        puente._hilo.join(10)
        assert not puente._hilo.is_alive() and w.mensajes()[-1] == {"tipo": "terminado", "ficheros": 1}
        assert correr(puente, "", True) == {"ok": True}  # libre otra vez (seguir sigue puesto: el motor no espera)
        w.mensajes()

    # 3n. Cerrar la ventana a medias: _enviar deja de avisar (sin excepción ni traza), el hilo es daemon y termina solo
    seguir.clear()
    dentro.clear()

    def motor_a_medias(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
        avisar(0, "nombre", "uno.txt")
        dentro.set()
        assert seguir.wait(20)
        avisar(0, "identificacion", {})  # ya con la ventana cerrada
        yield {"nombre": "uno.txt"}

    with mock.patch.object(analisis, "informes", motor_a_medias):
        assert puente.analizar("", True) == {"ok": True}
        assert dentro.wait(10)
        w.mensajes()
        w.events.closed.set()
        seguir.set()
        puente._hilo.join(10)
        assert not puente._hilo.is_alive() and w.js == [] and not puente._ocupado and errores.lineas == [], (w.js, errores.lineas)

    # 3o. Si la ventana falla al recibir, el hilo no muere con una excepción sin más: se registra y sigue
    def evaluate_js_roto(script):
        raise RuntimeError("la página se rompió")

    w2 = VentanaFalsa()
    w2.evaluate_js = evaluate_js_roto
    ventana.Puente(w2)._enviar({"tipo": "aviso", "texto": "x"})
    assert len(errores.lineas) == 1 and "la página se rompió" in errores.lineas[0], errores.lineas
    errores.lineas.clear()

    # 3p. La actualización: sus fases llegan a la página como eventos, ocupa el puente como un análisis y, al terminar, lo libera
    w3 = VentanaFalsa()
    p3 = ventana.Puente(w3)
    dentro_act, seguir_act = threading.Event(), threading.Event()
    vistos = []

    def actualizar_lento(sin_circl=False, pendientes=None, evento=None):
        vistos.append(sin_circl)
        evento({"estado": "comprobando"})
        evento({"estado": "descargando", "nombre": "CIRCL", "motivo": "no hay copia", "tamano": 1000, "indice": 0, "total": 1})
        evento({"estado": "progreso", "nombre": "CIRCL", "recibidos": 500, "tamano": 1000, "indice": 0, "total": 1})
        dentro_act.set()
        assert seguir_act.wait(20)
        evento({"estado": "hecho", "nombre": "CIRCL", "indice": 0, "total": 1})

    with mock.patch.object(actualiza, "actualizar", actualizar_lento):
        assert p3.actualizar(False) == {"ok": True}
        assert dentro_act.wait(10)
        assert p3.actualizar(True)["ok"] is False  # una sola tarea a la vez
        no_analiza = p3.analizar("", True)
        assert no_analiza["ok"] is False and "en marcha" in no_analiza["motivo"], no_analiza
        seguir_act.set()
        p3._hilo.join(10)
        assert not p3._hilo.is_alive() and not p3._ocupado and p3._hilo.daemon
    assert vistos == [False], vistos
    assert [m.get("estado") for m in w3.mensajes()] == ["comprobando", "descargando", "progreso", "hecho", "fin"]

    # 3q. sin_trazas: un fallo del método (o unos argumentos que no encajan) llega a la página como rechazo genérico, y la traza al registro
    class Ejemplo:
        def uno(self, a, b=0):
            return {"ok": True, "a": a}

        def roto(self):
            raise KeyError("detalle-interno-secreto")

        def tipo_interno(self):
            return len(None)  # un TypeError que NO es de argumentos

    ejemplo = Ejemplo()
    uno, roto, tipo_interno = (ventana.sin_trazas(m) for m in (ejemplo.uno, ejemplo.roto, ejemplo.tipo_interno))
    assert (uno.__name__, roto.__name__) == ("uno", "roto")  # pywebview nombra la función de JS con __name__
    assert uno(1) == {"ok": True, "a": 1} and uno(1, 2) == {"ok": True, "a": 1}
    sobra = {"ok": False, "motivo": "Argumentos no válidos"}
    errores.lineas.clear()
    for args in ((), (1, 2, 3), ("clave-secreta-de-un-zip", 2, 3, 4, 5), (ventana._NO_LISTA,)):
        assert uno(*args) == sobra, args
    assert roto(1) == sobra and roto() == {"ok": False, "motivo": "Error inesperado"}
    assert tipo_interno() == {"ok": False, "motivo": "Error inesperado"}  # un TypeError de dentro no se hace pasar por uno de argumentos
    assert len(errores.lineas) == 7 and all("Traceback" in linea for linea in errores.lineas), errores.lineas  # la traza, entera, al registro
    assert any("detalle-interno-secreto" in linea for linea in errores.lineas) and not any("clave-secreta-de-un-zip" in linea for linea in errores.lineas)  # ni un valor
    errores.lineas.clear()

    # 3r. solo_listas: unos parámetros que no son una lista (null, un número, un texto, un dict) llegan al método como un argumento que no encaja
    recibidos_bridge = []
    falso_bridge = lambda window, func_name, param, value_id: recibidos_bridge.append((func_name, param))
    filtrada = ventana.solo_listas(falso_bridge)
    ventana_bridge = SimpleNamespace(_functions={"version": None})
    for param in ([], [1, 2], None, 5, "abc", {"a": 1}):
        filtrada(ventana_bridge, "version", param, "id")
    filtrada(ventana_bridge, "desconocida", None, "id")  # lo que no es un método expuesto no se toca: pywebview lo rechaza («does not exist»)
    assert recibidos_bridge == [("version", []), ("version", [1, 2])] + [("version", [ventana._NO_LISTA])] * 4 + [("desconocida", None)], recibidos_bridge
    assert filtrada.__wrapped__ is falso_bridge

    # 3r2. La recomposición: valida lo que manda la página, ocupa el puente mientras dura y manda «inicio»/«fin» (o «error»); nunca lanza
    w6 = VentanaFalsa()
    p6 = ventana.Puente(w6)
    p6._elegido = otro
    for args in (("x" * 257, False, None), ("", "si", None), ("", False, "no"), ("", False, ["a", 5]), ("", False, ["a"] * 201), ("", False, [""])):
        r = p6.recomponer(*args)
        assert r["ok"] is False and p6._hilo is None and not p6._ocupado, (args, r)
    sin_elegido = ventana.Puente(VentanaFalsa())
    r = sin_elegido.recomponer()
    assert r["ok"] is False and "elegido" in r["motivo"] and sin_elegido._hilo is None, r
    propuesta = {"estado": "VERIFICADO", "componentes": [], "propuesta": [], "salidas": [], "no_escrito": None, "nota": "x"}
    pedidos = []
    with mock.patch.object(recomposicion, "propuesta", lambda ruta, clave, sin_red: pedidos.append(("propuesta", ruta, clave, sin_red)) or propuesta):
        assert p6.recomponer("infected", True) == {"ok": True}
        p6._hilo.join(10)
    assert pedidos == [("propuesta", otro, "infected", True)], pedidos
    mensajes = w6.mensajes()
    assert [m["fase"] for m in mensajes] == ["inicio", "fin"] and mensajes[0]["propuesta"] is True and mensajes[1]["resultado"] == propuesta, mensajes
    escrito = {**propuesta, "estado": "SIN VERIFICAR", "salidas": [r"C:\salida.exe"]}
    with mock.patch.object(recomposicion, "recomponer", lambda ruta, clave, quitar, sin_red, avisar=None: pedidos.append(("recomponer", ruta, clave, quitar, sin_red)) or escrito):
        assert p6.recomponer("", False, ["malo.exe"]) == {"ok": True}
        p6._hilo.join(10)
    assert pedidos[-1] == ("recomponer", otro, None, ["malo.exe"], False), pedidos
    mensajes = w6.mensajes()
    assert [m["fase"] for m in mensajes] == ["inicio", "fin"] and mensajes[0]["propuesta"] is False and mensajes[1]["resultado"] == escrito, mensajes
    # mientras dura, el puente queda ocupado; un error de la recomposición sale como fase «error» y lo libera
    dentro_rec, seguir_rec = threading.Event(), threading.Event()

    def propuesta_lenta(ruta, clave, sin_red):
        dentro_rec.set()
        assert seguir_rec.wait(20)
        return propuesta

    with mock.patch.object(recomposicion, "propuesta", propuesta_lenta):
        assert p6.recomponer("", True) == {"ok": True}
        assert dentro_rec.wait(10)
        assert p6.recomponer("", True)["ok"] is False and p6.analizar("", True)["ok"] is False
        seguir_rec.set()
        p6._hilo.join(10)
    w6.mensajes()
    with mock.patch.object(recomposicion, "propuesta", lambda *a, **k: (_ for _ in ()).throw(recomposicion.ErrorRecomposicion("no se puede"))):
        assert p6.recomponer("", True) == {"ok": True}
        p6._hilo.join(10)
    final = w6.mensajes()[-1]
    assert final["tipo"] == "recompone" and final["fase"] == "error" and final["texto"] == "no se puede" and not p6._ocupado, final

    # 3s. configurar_registro: el fichero (rotativo, con fecha, nivel y traza), el logger de pywebview, las excepciones sin capturar de cualquier hilo y NINGUNA clave
    carpeta_log = tmp / "log"
    nivel_antes, ganchos_antes = registro.level, (sys.excepthook, threading.excepthook)
    manejadores_antes = {nombre: list(logging.getLogger(nombre).handlers) for nombre in ("remany", "pywebview")}
    claves = {"REMANY_ABUSECH_KEY": "abuse-clave-falsa-0123456789", "REMANY_VT_KEY": "vt-clave-falsa-9876543210"}
    sys.excepthook, threading.excepthook = (lambda *args: None), (lambda args: None)  # lo "anterior": para que la prueba no escriba trazas a la terminal
    try:
        with mock.patch.object(ventana, "REGISTRO", carpeta_log / "remany-ventana.log"), mock.patch.dict(os.environ, claves):
            manejador = ventana.configurar_registro()
            assert isinstance(manejador, logging.handlers.RotatingFileHandler) and (manejador.maxBytes, manejador.backupCount) == (1_000_000, 3)
            registro.info("información de prueba")
            registro.error("falló con la clave %s", claves["REMANY_VT_KEY"])
            try:
                raise OSError(f"HTTP con {claves['REMANY_ABUSECH_KEY']}")
            except OSError:
                registro.exception("traza con la clave %s", claves["REMANY_ABUSECH_KEY"])
            logging.getLogger("pywebview").error("WebView2 initialization failed: prueba")

            def revienta():
                raise ValueError("fallo-en-un-hilo")

            hilo = threading.Thread(target=revienta, name="hilo-de-prueba")
            hilo.start()
            hilo.join()
            try:
                raise RuntimeError("fallo-sin-capturar")
            except RuntimeError:
                sys.excepthook(*sys.exc_info())  # lo que haría el intérprete con una excepción que nadie captura en el hilo principal
            hilo_salida = threading.Thread(target=lambda: sys.exit(0), name="hilo-que-sale")  # SystemExit en un hilo no es un fallo
            hilo_salida.start()
            hilo_salida.join()
            manejador.flush()
            texto_log = (carpeta_log / "remany-ventana.log").read_text(encoding="utf-8")
        assert re.search(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} INFO remany \[MainThread\] información de prueba$", texto_log, re.M), texto_log
        assert "ERROR remany" in texto_log and "Traceback (most recent call last)" in texto_log and "OSError: HTTP con" in texto_log, texto_log
        assert "ERROR pywebview" in texto_log and "WebView2 initialization failed" in texto_log, texto_log
        assert "CRITICAL remany [hilo-de-prueba] excepción sin capturar en el hilo hilo-de-prueba" in texto_log and "ValueError: fallo-en-un-hilo" in texto_log, texto_log
        assert "excepción sin capturar\nTraceback" in texto_log and "RuntimeError: fallo-sin-capturar" in texto_log and "hilo-que-sale" not in texto_log, texto_log
        assert not any(clave in texto_log for clave in claves.values()) and texto_log.count("***") == 3, texto_log  # ninguna clave (ni en el mensaje ni en el texto de la excepción), y se nota dónde estaba
        # Sin sitio donde escribir: no revienta, devuelve None y no toca nada más
        with mock.patch.object(ventana, "REGISTRO", carpeta_log / "remany-ventana.log" / "dentro"):  # «dentro» de un fichero
            ganchos_ahora = (sys.excepthook, threading.excepthook)
            assert ventana.configurar_registro() is None and (sys.excepthook, threading.excepthook) == ganchos_ahora
    finally:
        manejador.close()
        for nombre, antes in manejadores_antes.items():
            logging.getLogger(nombre).handlers[:] = antes
        registro.setLevel(nivel_antes)
        sys.excepthook, threading.excepthook = ganchos_antes
    errores.lineas.clear()

    # 3t. main() sin WebView2: pywebview elige otro motor (MSHTML, sin CSP) → no se abre la ventana, se registra y sale el cuadro nativo (sustituido aquí)
    def main_con(motor, fallo=False):
        """Lo que hace main() cuando pywebview elige este motor, con webview.create_window/start sustituidos: (ventana, avisos, argumentos de start, cortar, cortar del dinámico).
        fallo: herramientas.cortar lanza una excepción."""
        creadas, arranques, avisos, hilos = [], [], [], []  # hilos: (quién, el hilo en que corrió) de cada cortar que ya TERMINÓ

        class VentanaDeMain(VentanaFalsa):
            def __init__(self):
                super().__init__()
                self.events = SimpleNamespace(closed=Event(None), loaded=Event(None), initialized=Event(None, True))  # los de pywebview: should_lock en initialized
                self.expuestas = []

            def expose(self, *funciones):
                self.expuestas = list(funciones)

        def crear(*args, **kwargs):
            creadas.append(VentanaDeMain())
            return creadas[0]

        def arrancar(func=None, **kwargs):  # lo que hace start(): lanza initialized con el motor y, si nadie aborta, muestra la ventana (aquí, el usuario la cierra)
            arranques.append(kwargs)
            if not creadas[0].events.initialized.set(motor):
                # pywebview llama a closed.set() desde el hilo de la interfaz, que es un hilo de .NET (winforms.py:825): para Python es un _DummyThread, y esos son daemon.
                # Event.set() crea el hilo de los manejadores sin decir daemon, así que lo hereda. Un hilo daemon creado a propósito hace lo mismo que el de .NET
                cierre = threading.Thread(target=creadas[0].events.closed.set, daemon=True)
                cierre.start()
                cierre.join()  # solo hasta que Event.set() lanza el hilo de los manejadores, que sigue por su cuenta

        def cortar_dinamico():  # tarda lo que tarda wsb stop: si nadie espera a que acabe, no deja constancia
            time.sleep(0.5)
            hilos.append(("dinamico", threading.current_thread()))

        def cortar_herramientas():
            if fallo:
                raise OSError("fallo-de-prueba")
            hilos.append(("herramientas", threading.current_thread()))

        with mock.patch.object(webview, "create_window", crear), mock.patch.object(webview, "start", arrancar), \
                mock.patch.object(ventana, "aviso_nativo", lambda titulo, texto: avisos.append((titulo, texto))), \
                mock.patch.object(ventana, "configurar_registro"), mock.patch.object(herramientas, "cortar") as cortar, mock.patch.object(dinamico, "cortar") as cortar_din:
            cortar.side_effect = cortar_herramientas
            cortar_din.side_effect = cortar_dinamico
            cortar_din.hilos = hilos
            ventana.main()
            cortar_din.al_volver = list(hilos)  # lo que ya había terminado cuando main() volvió: el intérprete no espera a nada más (los hilos daemon mueren con él)
            limite = time.monotonic() + 5
            while motor == "edgechromium" and len(hilos) < 4 and time.monotonic() < limite:  # y el del manejador de closed, que sigue por su cuenta
                time.sleep(0.05)
        return creadas[0], avisos, arranques, cortar, cortar_din

    for motor in ("mshtml", "cef"):
        v, avisos, arranques, cortar, cortar_din = main_con(motor)
        assert avisos == [("remAny", ventana.TEXTO_SIN_WEBVIEW2)], (motor, avisos)
        assert ventana.URL_WEBVIEW2 == "https://developer.microsoft.com/microsoft-edge/webview2/" and ventana.URL_WEBVIEW2 in avisos[0][1] and "WebView2 Runtime" in avisos[0][1]
        assert arranques == [{"gui": "edgechromium", "debug": False}], arranques  # gui: PYWEBVIEW_GUI del entorno no puede elegir otro motor
        # la página no se cargó y closed no se lanzó (sus manejadores no corrieron), pero main() corta igualmente al volver de start(): aquí no hay nada en marcha
        assert not v.events.loaded.is_set() and cortar.call_count == 1 and cortar_din.call_count == 1 and [h for _, h in cortar_din.hilos] == [threading.main_thread()] * 2
        assert any("sin WebView2" in linea and motor in linea for linea in errores.lineas), errores.lineas
        errores.lineas.clear()
    # un fallo al cortar se registra, no impide el siguiente cortar y no tapa el aviso de «sin WebView2»
    v, avisos, arranques, cortar, cortar_din = main_con("mshtml", fallo=True)
    assert avisos == [("remAny", ventana.TEXTO_SIN_WEBVIEW2)] and cortar_din.call_count == 1, (avisos, cortar_din.call_count)
    assert any("no se pudo cortar herramientas" in linea and "OSError: fallo-de-prueba" in linea for linea in errores.lineas), errores.lineas
    errores.lineas.clear()
    v, avisos, arranques, cortar, cortar_din = main_con("edgechromium")
    # con WebView2 no hay aviso, y al cerrar la ventana se corta lo que haya en marcha: las herramientas (capa, DIE) y el Espacio aislado del análisis dinámico
    assert avisos == [] and cortar.call_count == 2 and cortar_din.call_count == 2, (avisos, cortar.call_count, cortar_din.call_count)
    # Los manejadores de «closed» corren en UN hilo DAEMON (webview/event.py, Event.set: hereda el daemon de quien lo llama, que es un hilo de .NET) y el intérprete no lo espera:
    # medido con la ventana real, wsb stop no llegaba a terminar y el Espacio aislado seguía encendido. Por eso main() vuelve a cortar, en el hilo principal, tras start():
    # cuando main() vuelve, dinamico.cortar() ya acabó en el hilo principal (hilos solo anota los cortar terminados)
    principal = threading.main_thread()
    hilo_closed = next((h for q, h in cortar_din.hilos if q == "herramientas" and h is not principal), None)
    assert hilo_closed is not None and hilo_closed.daemon, cortar_din.hilos
    assert len(cortar_din.hilos) == 4 and set(cortar_din.hilos) == {(q, h) for q in ("herramientas", "dinamico") for h in (hilo_closed, principal)}, cortar_din.hilos  # el mismo hilo daemon corre los dos
    assert ("dinamico", principal) in cortar_din.al_volver, cortar_din.al_volver
    assert [f.__name__ for f in v.expuestas] == ["actualizar", "analizar", "elegir", "estado_dinamico", "recomponer", "version"]  # sin_trazas conserva los nombres
    assert v.expuestas[5]() == __version__ and v.expuestas[1](1, 2, 3, 4, 5) == sobra and v.expuestas[5](1) == sobra and v.expuestas[1]("x" * 300, True)["ok"] is False
    assert hasattr(webview.util.js_bridge_call, "__wrapped__")  # main() parchea js_bridge_call (solo_listas) antes de start()
    errores.lineas.clear()

    # 3t2. La ventana nace oculta y la enseña «loaded». Si «loaded» no llega (la página no carga), el vigía la enseña a los ESPERA_MOSTRAR segundos, una sola vez;
    # y si se cierra antes, el vigía se cancela y no toca una ventana que ya no existe
    def main_vigia(dura):
        """Cuántas veces se enseñó la ventana con un start() que elige WebView2 y dura `dura` segundos sin que llegue «loaded»."""
        mostradas = []

        class VentanaVigia(VentanaFalsa):
            def __init__(self):
                super().__init__()
                self.events = SimpleNamespace(closed=Event(None), loaded=Event(None), initialized=Event(None, True))

            def expose(self, *funciones):
                pass

            def show(self):
                mostradas.append(time.monotonic())

        def arrancar(func=None, **kwargs):
            v.events.initialized.set("edgechromium")
            time.sleep(dura)

        v = VentanaVigia()
        with mock.patch.object(webview, "create_window", lambda *args, **kwargs: v), mock.patch.object(webview, "start", arrancar), \
                mock.patch.object(ventana, "ESPERA_MOSTRAR", 0.2), mock.patch.object(ventana, "configurar_registro"), \
                mock.patch.object(herramientas, "cortar"), mock.patch.object(dinamico, "cortar"):
            ventana.main()
        time.sleep(0.5)  # más que ESPERA_MOSTRAR: si el vigía siguiera vivo, ya habría saltado
        return len(mostradas)

    assert main_vigia(0.6) == 1  # sin «loaded», el vigía la enseña, y una sola vez
    assert main_vigia(0) == 0  # cerrada antes de que salte: el vigía se cancela
    errores.lineas.clear()

    # 4. Prueba de humo real: la ventana de verdad (oculta), con el puente y la CSP dentro de WebView2, y lo que intentaría una página hostil
    resultado = {}
    privado = []  # un método «_privado» de mentira en Puente: si la página llega a llamarlo, aparece aquí
    instancias = []  # el Puente que crea main()
    notepad = r"C:\Windows\System32\notepad.exe"
    en_disco = fichero(EN_DISCO)
    zip_mala = zip_aes("mala.zip", {"nota.txt": b"hola"})
    bloqueo, bloqueado = threading.Event(), threading.Event()

    def motor_de_la_ventana(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
        """Falso: para el fichero de nombre hostil emite cuatro informes completos; para notepad.exe se queda a medias hasta que el test lo suelta."""
        if ruta == en_disco:
            llamadas.append((ruta, clave, sin_red))
            for indice, (nombre, informe) in enumerate((("uno.txt", notepad_falso()), ("azorult.exe", azorult_falso()),
                                                        (HOSTIL, hostil_falso()), ("nota.jpg", texto_falso()))):
                avisar(indice, "nombre", nombre)
                for parte in PARTES:
                    avisar(indice, parte, informe[parte])
                yield informe
        else:
            assert ruta == notepad, ruta
            avisar(0, "nombre", "notepad.exe")
            avisar(0, "identificacion", notepad_falso()["identificacion"])
            bloqueado.set()
            assert bloqueo.wait(30)
            avisar(0, "en_linea", None)  # ya con la ventana cerrada
            yield {"nombre": "notepad.exe"}

    class PuenteDeLaPrueba(ventana.Puente):
        def __init__(self, *args):
            super().__init__(*args)
            instancias.append(self)

    def esperar(w, js, esperado=True, segundos=30):
        limite = time.monotonic() + segundos
        while time.monotonic() < limite:
            valor = w.evaluate_js(js)
            if valor == esperado:
                return valor
            time.sleep(0.2)
        raise AssertionError(f"la página no llegó a {js!r} == {esperado!r}: {valor!r}")

    def en_bruto(w, nombre, parametros):
        """Un mensaje en bruto [nombre, parámetros en JSON, id] sin pasar por window.pywebview.api, como lo mandaría una página hostil."""
        w.evaluate_js(f"window.chrome.webview.postMessage({json.dumps([nombre, parametros, 'x'])}); null")

    def soltar_en_bruto(w, ruta, nodo):
        """Un «drop» como el que manda la página: sin ruta; pywebview la pone si coincide con un fichero que WebView2 entregó."""
        param = {"event": {"type": "drop", "dataTransfer": {"files": [{"name": os.path.basename(ruta)}]}}, "nodeId": nodo}
        en_bruto(w, "pywebviewEventHandler", json.dumps(param))

    NO_VALIDO, SIN_FICHERO = "Argumentos no válidos", "No hay ningún fichero elegido"
    NO_DINAMICO = "La casilla del análisis dinámico no es válida"
    NO_TIEMPO = f"El tiempo del análisis dinámico tiene que ser un número entero de segundos entre {dinamico.TIEMPO_MINIMO} y {dinamico.TIEMPO_MAXIMO}"
    # Lo que una página manda en bruto: (método, parámetros en JSON tal como los manda pywebview.stringify, motivo del rechazo). analizar con 0 o 1 argumentos SÍ encaja
    # (tiene valores por defecto) y se rechaza por no haber fichero; nunca se llama bien a elegir (abriría el diálogo) ni a actualizar (iría a la red)
    llamadas_raras = [
        ("analizar", "[]", SIN_FICHERO), ("analizar", '["a"]', SIN_FICHERO), ("analizar", '["a",true,3]', NO_DINAMICO), ("analizar", '["a",true,3,4,5]', NO_VALIDO),
        ("analizar", '["a",true,false,5,6]', NO_VALIDO), ("analizar", '["a",true,true,"60"]', NO_TIEMPO), ("analizar", '["a",true,true,true]', NO_TIEMPO),
        ("analizar", '["a",true,true,null]', NO_TIEMPO), ("analizar", '["a",true,true,60.5]', NO_TIEMPO), ("analizar", '["a",true,true,9]', NO_TIEMPO),
        ("analizar", '["a",true,false,901]', NO_TIEMPO), ("analizar", '["a",true,null]', NO_DINAMICO),
        ("version", "[1]", NO_VALIDO), ("version", "[1,2,3]", NO_VALIDO), ("elegir", "[1]", NO_VALIDO), ("actualizar", "[true,false]", NO_VALIDO),
        ("actualizar", "[1,2,3]", NO_VALIDO),
        # parámetros que ni siquiera son una lista: pywebview hace func(*param) y la excepción salta antes de entrar en el método
        ("analizar", "null", NO_VALIDO), ("analizar", "5", NO_VALIDO), ("analizar", '"abc"', NO_VALIDO), ("analizar", '{"a":1}', NO_VALIDO),
        ("version", "null", NO_VALIDO), ("version", "5", NO_VALIDO), ("elegir", "null", NO_VALIDO), ("actualizar", "7", NO_VALIDO),
    ]

    def comprobar():
        w = webview.windows[0]
        try:
            assert w.events.loaded.wait(30), "la ventana no cargó en 30 s"
            limite = time.monotonic() + 30
            while time.monotonic() < limite:  # el pie cambia cuando el puente contesta
                resultado["pie"] = w.evaluate_js("document.getElementById('pie').textContent")
                if resultado["pie"] == f"Versión {__version__}":
                    break
                time.sleep(0.2)
            resultado["api"] = w.evaluate_js("Object.keys(window.pywebview.api)")
            w.evaluate_js('try { localStorage.removeItem("remany-tema"); } catch (error) {} aplicarTema("clasico"); null')
            resultado["tema_inicial"] = w.evaluate_js('[document.documentElement.dataset.tema, document.getElementById("tema").value]')
            w.evaluate_js('document.getElementById("tema").value = "wii"; document.getElementById("tema").dispatchEvent(new Event("change")); null')
            resultado["tema_wii"] = w.evaluate_js('[document.documentElement.dataset.tema, document.getElementById("tema").value]')
            # Las pestañas «Analizar» y «Recomponer» en cada tema: el color del texto de la abierta y de la deshabilitada (Recomponer, sin fichero), el hueco entre ellas y la línea de abajo del contenedor
            estilo_modos = """['modo-analizar', 'modo-recomponer'].map(id => getComputedStyle(document.getElementById(id)).color)
                .concat([getComputedStyle(document.getElementById('modos')).columnGap, getComputedStyle(document.getElementById('modos')).borderBottomStyle])"""
            resultado["modos_estilo_wii"] = w.evaluate_js(estilo_modos)
            w.evaluate_js('document.getElementById("tema").value = "clasico"; document.getElementById("tema").dispatchEvent(new Event("change")); null')
            resultado["modos_estilo_clasico"] = w.evaluate_js(estilo_modos)
            (puente,) = instancias
            # El HWND que usa ventana.parpadear (window.native.Handle de pywebview): es de verdad una ventana de este proceso, con el título de la ventana
            hwnd = w.native.Handle.ToInt64()
            resultado["hwnd_valor"] = hwnd
            resultado["hwnd"] = [bool(user32.IsWindow(ctypes.c_void_p(hwnd))), proceso_de(hwnd) == os.getpid(), titulo_nativo(hwnd)]
            del fuera[:]
            # El puente con mensajes en bruto que no encajan, antes de elegir nada: la página recibe un rechazo, nunca la traza (el callback hace lo que window.pywebview.api)
            w.evaluate_js("""window.__r = {}; window.__llamar = (n, p, id) => {
                window.pywebview._returnValuesCallbacks[n][id] = r => { window.__r[id] = r; };
                window.chrome.webview.postMessage([n, p, id]); }; null""")
            for i, (nombre, parametros, _) in enumerate(llamadas_raras):
                w.evaluate_js(f"window.__llamar({json.dumps(nombre)}, {json.dumps(parametros)}, 'c{i}'); null")
            w.evaluate_js("window.__llamar('version', '[]', 'version'); null")
            esperar(w, f"Object.keys(window.__r).length === {len(llamadas_raras) + 1}")
            resultado["raras"] = json.loads(w.evaluate_js("JSON.stringify(window.__r)"))
            assert puente._elegido is None and not puente._ocupado and puente._hilo is None  # ninguna de ellas arrancó nada
            limite = time.monotonic() + 30
            while _dnd_state["num_listeners"] == 0 and time.monotonic() < limite:  # main() engancha el soltar cuando la página carga
                time.sleep(0.2)
            assert _dnd_state["num_listeners"] == 1, "el soltar no se enganchó a la zona"
            nodo = w.evaluate_js("document.getElementById('zona').getAttribute('data-pywebview-id')")
            w.evaluate_js("window.__v = []; document.addEventListener('securitypolicyviolation', e => window.__v.push(e.violatedDirective)); null")
            texto_de = lambda selector: w.evaluate_js(f"document.querySelector({json.dumps(selector)}).textContent")
            informe_oculto = lambda: w.evaluate_js("document.getElementById('informe').hidden")  # el informe solo está a la vista cuando acaba el análisis
            resultado["informe_inicial"] = informe_oculto()  # recién abierta la ventana, sin nada analizado
            # Las pestañas «Analizar» y «Recomponer»: al abrir, la primera seleccionada y la segunda deshabilitada (sin fichero no hay qué recomponer; pulsarla no hace nada), y cada una apunta con
            # aria-controls a un tabpanel que la nombra. Una tarea que acaba sin fichero elegido (aquí, una actualización) tampoco habilita Recomponer: bloquear(false) respeta lo del fichero
            resultado["modos_inicial"] = w.evaluate_js(ESTADO_MODOS)
            w.evaluate_js("document.getElementById('modo-recomponer').click(); null")
            resultado["modos_inicial_clic"] = w.evaluate_js(ESTADO_MODOS)
            with mock.patch.object(actualiza, "actualizar", lambda sin_circl=False, pendientes=None, evento=None: evento({"estado": "comprobando"})):
                w.evaluate_js("document.getElementById('actualizar').click(); null")
                esperar(w, "document.getElementById('actualizacion').hidden")  # el click lo muestra y el «fin» de la actualización lo esconde
            resultado["modos_tras_actualizar"] = w.evaluate_js(ESTADO_MODOS)

            # Lo que enseña el cuadro de mensaje abierto: [título, clase (el tipo), id del elemento con el foco, ¿lo de detrás inert?, icono (el ::before de su círculo)]
            cuadro = lambda: w.evaluate_js("""[document.getElementById('aviso-titulo').textContent, document.getElementById('aviso').className, document.activeElement.id,
                [...document.querySelectorAll('.cuerpo, .estado-barra')].every(e => e.inert), getComputedStyle(document.querySelector('.cuadro-icono'), '::before').content]""")

            # Soltar de mentira: la página manda un «drop» con una ruta que ella elige y WebView2 no entregó. No se fija nada y el cuadro de mensaje lo dice
            en_bruto(w, "pywebviewEventHandler", json.dumps({"event": {"type": "drop", "dataTransfer": {"files": [{"name": "x.txt", "pywebviewFullPath": notepad}]}}, "nodeId": nodo}))
            esperar(w, "document.getElementById('aviso').hidden === false")
            resultado["falso_aviso"] = w.evaluate_js("document.getElementById('aviso').hidden")
            resultado["falso_texto"] = texto_de("#aviso-texto")
            resultado["falso_cuadro"] = cuadro()
            resultado["falso_elegido"] = puente._elegido
            resultado["falso_visible"] = w.evaluate_js("!document.getElementById('elegido').hidden")

            # Soltar de verdad (lo que pywebview recibe de WebView2 y luego el evento de la página): un fichero con nombre hostil
            entregar(en_disco)
            soltar_en_bruto(w, en_disco, nodo)
            esperar(w, "!document.getElementById('elegido').hidden")
            resultado["cuadro_al_elegir"] = w.evaluate_js("[document.getElementById('aviso').hidden, document.querySelector('.cuerpo').inert]")  # elegir otro fichero lo cierra
            resultado["elegido"] = puente._elegido
            resultado["nombre_mostrado"] = texto_de("#nombre")
            resultado["tamano_mostrado"] = texto_de("#tamano")
            resultado["clave_visible"] = w.evaluate_js("!document.getElementById('campo-clave').hidden")
            resultado["modos_tras_elegir"] = w.evaluate_js(ESTADO_MODOS)  # con fichero, Recomponer ya se puede usar (sin haber analizado); sigue abierta Analizar, con sus controles a la vista
            resultado["disposicion_analizar"] = w.evaluate_js(DISPOSICION)
            # En una ventana baja (el cuerpo con 325 px, como en el mínimo de 560x420; una ventana oculta no vuelve a crecer tras encogerla, así que se le pone ese alto al cuerpo por CSSOM) el contenido
            # es más alto que el cuerpo: centrado a secas se cortaría por arriba y las pestañas no se alcanzarían ni con scroll
            resultado["ventana_baja"] = w.evaluate_js("""(() => { const c = document.querySelector('.cuerpo'); c.style.flex = 'none'; c.style.height = '325px';
                const r = [c.scrollHeight > c.clientHeight, document.getElementById('modos').getBoundingClientRect().top >= c.getBoundingClientRect().top];
                c.style.flex = ''; c.style.height = ''; return r; })()""")

            # Recomponer SIN haber analizado nada (las dos pestañas trabajan sobre el mismo fichero elegido): la pestaña enseña solo el panel de recomposición (y la contraseña y «Sin red», que son
            # de las dos). Propuesta con casillas (solo los componentes con evidencias), confirmación y resultado; rutas y nombres, solo texto. En plena tarea, las pestañas están deshabilitadas
            propuesta_hostil = {
                "estado": "SIN VERIFICAR",
                "componentes": [{"nombre": HOSTIL, "evidencias": [HOSTIL], "decision": "conservado", "motivo": HOSTIL},
                                {"nombre": "nota.txt", "evidencias": [], "decision": "conservado", "motivo": "sin pruebas"}],
                "propuesta": [HOSTIL], "salidas": [], "no_escrito": None, "nota": HOSTIL,
            }
            escrito_hostil = {**propuesta_hostil, "salidas": [str(tmp / "salida.zip"), str(tmp / "salida.json")]}
            rec_pedidos = []
            rec_dentro, rec_seguir = threading.Event(), threading.Event()

            def propuesta_lenta(ruta, clave, sin_red):  # se queda a medias hasta que el test la suelta: así se ve la página en plena tarea
                rec_dentro.set()
                assert rec_seguir.wait(30), "el test no soltó la recomposición"
                return propuesta_hostil

            w.evaluate_js("document.getElementById('sinred').checked = true; document.getElementById('modo-recomponer').click(); null")
            resultado["modo_recomponer"] = w.evaluate_js(ESTADO_MODOS)
            resultado["disposicion_recomponer"] = w.evaluate_js(DISPOSICION)
            with mock.patch.object(recomposicion, "propuesta", propuesta_lenta), \
                    mock.patch.object(recomposicion, "recomponer",
                                      lambda ruta, clave, quitar, sin_red, avisar=None: rec_pedidos.append((ruta, clave, quitar, sin_red)) or escrito_hostil):
                w.evaluate_js("document.getElementById('recompone-propuesta').click(); null")
                assert rec_dentro.wait(30)
                resultado["rec_en_curso"] = w.evaluate_js(ESTADO_MODOS)
                rec_seguir.set()
                esperar(w, "!document.getElementById('recompone-confirmar').hidden")
                resultado["rec_propuesta"] = w.evaluate_js("""[
                    [...document.querySelectorAll('#recompone-lista .casilla')].map(e => [e.querySelector('input').checked, e.querySelector('span').textContent]),
                    document.getElementById('recompone-estado').textContent,
                    document.querySelectorAll('#recompone a, #recompone img, #recompone script').length]""")
                w.evaluate_js("document.getElementById('recompone-confirmar').click(); null")
                esperar(w, "!document.getElementById('recompone-resultado').hidden")
                resultado["rec_resultado"] = w.evaluate_js("""[
                    document.getElementById('recompone-estado').textContent,
                    [...document.querySelectorAll('#recompone-resultado .huella')].map(e => e.textContent),
                    document.querySelectorAll('#recompone a, #recompone img, #recompone script').length]""")
                resultado["rec_botones"] = w.evaluate_js("['recompone-propuesta', 'recompone-confirmar'].map(id => document.getElementById(id).hidden)")
            resultado["rec_pedidos"] = rec_pedidos
            resultado["rec_tras_tarea"] = w.evaluate_js(ESTADO_MODOS)  # acabada la recomposición, las pestañas vuelven a poder usarse
            # Elegir otro fichero con la recomposición hecha (su resultado a la vista) reinicia el panel (estado, lista, resultado y botones) y deja al usuario en la pestaña en que estaba
            otro_fichero = fichero("otro.bin", b"otro")
            entregar(otro_fichero)
            soltar_en_bruto(w, otro_fichero, nodo)
            esperar(w, "document.getElementById('nombre').textContent == 'otro.bin'")
            resultado["rec_reinicio"] = w.evaluate_js("""[document.getElementById('recompone-estado').textContent, document.getElementById('recompone-lista').children.length,
                document.getElementById('recompone-resultado').hidden, document.getElementById('recompone-resultado').children.length,
                ['recompone-propuesta', 'recompone-confirmar', 'recompone-progreso'].map(id => document.getElementById(id).hidden)]""")
            resultado["modo_tras_otro"] = w.evaluate_js(ESTADO_MODOS)
            entregar(en_disco)  # y el fichero de siempre para el resto de la prueba, en la pestaña Analizar
            soltar_en_bruto(w, en_disco, nodo)
            esperar(w, f"document.getElementById('nombre').textContent == {json.dumps(EN_DISCO)}")
            w.evaluate_js("document.getElementById('modo-analizar').click(); null")
            resultado["modos_vuelta_sin_analizar"] = w.evaluate_js(ESTADO_MODOS)  # volver a Analizar sin haber analizado nada: sus controles otra vez, y la recomposición fuera

            # El informe completo: cuatro ficheros falsos con la forma real (limpio, malware medido, hostil en todos los campos y un no-PE)
            def del_panel(js):
                return w.evaluate_js(f"(() => {{ const p = document.querySelector('#paneles .informe-fichero:not([hidden])'); return {js}; }})()")

            with mock.patch.object(analisis, "informes", motor_de_la_ventana):
                w.evaluate_js("document.getElementById('sinred').checked = true; document.getElementById('dinamico').checked = false; document.getElementById('analizar').click(); null")  # este bloque prueba solo el informe estático; el dinámico se prueba aparte
                esperar(w, "document.getElementById('resumen').textContent.startsWith('Terminado')")
            resultado["resumen"] = texto_de("#resumen")
            # El final del análisis (el «terminado» de verdad, de Python): el recuadro pasa a «Análisis terminado» con su círculo verde, el título de la ventana de Windows cambia
            # y el botón de la barra de tareas parpadea (una vez, con el HWND de la ventana)
            resultado["fin_real"] = w.evaluate_js(ESTADO_FIN)
            resultado["fin_real_fuera"] = [titulo_nativo(hwnd), list(fuera)]
            resultado["informe_fin"] = informe_oculto()  # y con el análisis acabado, el informe ya está a la vista
            # Las pestañas de los ficheros de un zip son las de #pestanas: las de arriba (Analizar y Recomponer) son otras
            resultado["recompone_tras"] = {"estatico": w.evaluate_js(RECOMPONE_A_LA_VISTA)}  # el final del análisis ya no enseña la recomposición: la enseña la pestaña
            resultado["pestanas"] = w.evaluate_js("[...document.querySelectorAll('#pestanas .pestana')].map(e => e.textContent)")
            resultado["seleccion_inicial"] = w.evaluate_js("[...document.querySelectorAll('#pestanas .pestana')].map(e => e.getAttribute('aria-selected'))")
            resultado["visible"] = w.evaluate_js("document.querySelectorAll('.informe-fichero:not([hidden])').length")
            for i, nombre in enumerate(("uno", "azorult", "hostil", "texto")):
                if i:
                    w.evaluate_js(f"document.querySelectorAll('#pestanas .pestana')[{i}].click(); null")
                resultado[f"resumen_{nombre}"] = del_panel("p.querySelector('.resumen-fichero').textContent")
                resultado[f"panel_{nombre}"] = del_panel("p.textContent")
                resultado[f"ember_{nombre}"] = del_panel("p.querySelector('.pista-ember .relleno')?.style.width ?? null")
                # La raya del umbral (el ::after de la pista): el valor que le puso la página por CSSOM, cómo se pinta y cuánto se desvía su posición del 63 % del hueco del relleno
                resultado[f"raya_{nombre}"] = del_panel("""(e => { if (!e) return null; const a = getComputedStyle(e, '::after');
                    return [e.style.getPropertyValue('--umbral'), a.position, a.backgroundColor, a.width, parseFloat(a.left) - (2 + (e.clientWidth - 4) * 0.63), e.clientWidth]; })(p.querySelector('.pista-ember'))""")
                # El icono del aviso amarillo del resumen (el ::before de la caja), el titular (color y negrita) y los colores de estado que haya en el panel
                resultado[f"icono_{nombre}"] = del_panel("getComputedStyle(p.querySelector('.resumen-fichero'), '::before').content")
                resultado[f"titular_{nombre}"] = del_panel("(e => [getComputedStyle(e).color, getComputedStyle(e).fontWeight])(p.querySelector('.titular'))")
                # La caja del veredicto: sus colores (rojo, ámbar o verde), cuántas líneas lleva, cuántos elementos que no sean texto y de qué clase es el nombre de cada regla
                resultado[f"caja_{nombre}"] = del_panel("(e => [getComputedStyle(e).backgroundColor, getComputedStyle(e).borderTopColor])(p.querySelector('.resumen-fichero'))")
                resultado[f"estructura_{nombre}"] = del_panel("""[p.querySelectorAll('.resumen-fichero li').length,
                    p.querySelectorAll('.resumen-fichero img, .resumen-fichero script, .resumen-fichero a, .resumen-fichero button, .resumen-fichero input, .resumen-fichero [onerror]').length,
                    [...p.querySelectorAll('.resumen-fichero li strong')].map(e => e.className)]""")
                resultado[f"colores_{nombre}"] = del_panel("['alarma', 'limpio', 'apagado'].map(c => { const e = p.querySelector('.' + c); return e && getComputedStyle(e).color; })")
                resultado[f"bloques_{nombre}"] = del_panel("(e => e && getComputedStyle(e).backgroundImage)(p.querySelector('.pista-ember .relleno'))")
            estilo_pestana = "e => { const s = getComputedStyle(e); return [s.backgroundColor, s.boxShadow]; }"  # la última pestaña (la cuarta) es la que quedó abierta
            resultado["pestana_activa"] = w.evaluate_js(f"({estilo_pestana})(document.querySelectorAll('#pestanas .pestana')[3])")
            resultado["pestana_inactiva"] = w.evaluate_js(f"({estilo_pestana})(document.querySelectorAll('#pestanas .pestana')[0])")
            resultado["botones"] = w.evaluate_js("['elegir', 'actualizar', 'analizar', 'clave', 'sinred', 'sincircl', 'dinamico'].map(id => document.getElementById(id).disabled)")
            resultado["avance_oculto"] = w.evaluate_js("document.getElementById('avance').hidden")
            # Con el análisis terminado (el informe y el recuadro «Análisis terminado» a la vista), la pestaña Recomponer esconde los controles de análisis, el progreso y el informe y enseña solo
            # la recomposición; Analizar lo devuelve todo tal como estaba
            resultado["modos_tras_analisis"] = w.evaluate_js(ESTADO_MODOS)
            resultado["disposicion_informe"] = w.evaluate_js(DISPOSICION)
            w.evaluate_js("document.getElementById('modo-recomponer').click(); null")
            resultado["modos_recomponer_tras_analisis"] = w.evaluate_js(ESTADO_MODOS)
            w.evaluate_js("document.getElementById('modo-analizar').click(); null")
            resultado["modos_vuelta"] = w.evaluate_js(ESTADO_MODOS)
            w.evaluate_js("document.getElementById('dinamico').checked = true; null")  # vuelve el estado fijo para el resto de la prueba

            # Pestañas con dos miembros de un zip, con los mensajes que mandaría Python (directo a la página): uno limpio y otro con hasta los ESTADOS hostiles
            mandar = lambda mensaje: w.evaluate_js(f"remany.recibir({json.dumps(mensaje)}); null")
            mandar({"tipo": "inicio", "partes": PARTES})
            resultado["fin_inicio"] = w.evaluate_js(ESTADO_FIN)[:4]  # otro análisis: el recuadro vuelve a «Análisis en curso»
            resultado["informe_inicio"] = informe_oculto()  # y el informe del análisis anterior, que estaba a la vista, se esconde
            for indice, (nombre, informe) in enumerate((("uno.txt", notepad_falso()), (HOSTIL, hostil_falso(estados_hostiles=True)))):
                mandar({"tipo": "parte", "indice": indice, "parte": "nombre", "valor": nombre})
                for parte in PARTES:
                    mandar({"tipo": "parte", "indice": indice, "parte": parte, "valor": informe[parte]})
            resultado["informe_partes"] = informe_oculto()  # con todas las partes ya recibidas, sigue oculto hasta el «terminado»
            mandar({"tipo": "terminado", "ficheros": 2})
            resultado["fin_terminado"] = w.evaluate_js(ESTADO_FIN)
            resultado["informe_terminado"] = informe_oculto()
            pestanas_dos = "[...document.querySelectorAll('#pestanas .pestana')].map(e => [e.textContent, e.getAttribute('aria-selected')])"
            resultado["dos_pestanas"] = w.evaluate_js(pestanas_dos)
            resultado["dos_visible"] = del_panel("p.querySelector('.nombre-fichero').textContent")
            w.evaluate_js("document.querySelectorAll('#pestanas .pestana')[1].click(); null")
            resultado["dos_tras_clic"] = w.evaluate_js(pestanas_dos)
            resultado["dos_visible_tras_clic"] = del_panel("p.querySelector('.nombre-fichero').textContent")
            resultado["dos_panel_hostil"] = del_panel("p.textContent")
            resultado["dos_visibles"] = w.evaluate_js("document.querySelectorAll('.informe-fichero:not([hidden])').length")

            # Un veredicto con otra forma de la esperada, o con un nivel o un nombre hostiles («__proto__», «constructor»), no tira la página: «no se pudo mostrar», o el nivel desconocido sin color
            hostil_nivel = {"id": HOSTIL, "nivel": "constructor", "que": HOSTIL, "prueba": HOSTIL}
            veredictos_raros = [None, {"veredicto": "__proto__", "reglas": [], "no_comprobado": []}, {"veredicto": "malicioso", "reglas": "x", "no_comprobado": []},
                                {"veredicto": "malicioso", "reglas": [None], "no_comprobado": []},
                                {"veredicto": "malicioso", "reglas": [hostil_nivel, {**hostil_nivel, "id": "x", "nivel": "__proto__"}], "no_comprobado": [HOSTIL]}]
            mandar({"tipo": "inicio", "partes": PARTES})
            for indice, v in enumerate(veredictos_raros):
                mandar({"tipo": "parte", "indice": indice, "parte": "nombre", "valor": f"v{indice}"})
                for parte in PARTES:
                    mandar({"tipo": "parte", "indice": indice, "parte": parte, "valor": v if parte == "veredicto" else notepad_falso()[parte]})
            mandar({"tipo": "terminado", "ficheros": len(veredictos_raros)})
            resultado["raros_veredicto"] = []
            for indice in range(len(veredictos_raros)):
                w.evaluate_js(f"document.querySelectorAll('#pestanas .pestana')[{indice}].click(); null")
                resultado["raros_veredicto"].append(del_panel("""[p.querySelector('.resumen-fichero').textContent, [...p.querySelectorAll('.resumen-fichero strong')].map(e => e.className),
                    p.querySelectorAll('.resumen-fichero img, .resumen-fichero script, .resumen-fichero a').length]"""))
            resultado["raros_estado"] = texto_de("#resumen")

            # Los cuadros de mensaje (rechazado y aviso), con texto hostil: literal, con su icono, y se cierran con «Aceptar» y con Escape
            resultado["cuadros"] = {}
            for tipo in ("rechazado", "aviso"):
                mandar({"tipo": tipo, "texto": HOSTIL})
                resultado["cuadros"][tipo] = [cuadro(), texto_de("#aviso-texto"), w.evaluate_js("document.getElementById('aviso').hidden")]
                w.evaluate_js("document.getElementById('aviso-aceptar').click(); null")
                resultado["cuadros"][tipo].append(w.evaluate_js("[document.getElementById('aviso').hidden, document.querySelector('.cuerpo').inert, document.querySelector('.estado-barra').inert, document.getElementById('aviso-texto').textContent]"))
            mandar({"tipo": "aviso", "texto": "se cierra con Escape"})
            w.evaluate_js("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'})); null")
            resultado["cuadro_escape"] = w.evaluate_js("[document.getElementById('aviso').hidden, document.querySelector('.cuerpo').inert]")
            resultado["inyecciones"] = w.evaluate_js("[window.__xss, document.querySelectorAll('script').length, document.querySelectorAll('img').length]")
            resultado["motor"] = list(llamadas[-1])

            # El tercer cuadro, error
            mandar({"tipo": "error", "texto": HOSTIL})
            resultado["cuadros"]["error"] = [cuadro(), texto_de("#aviso-texto"), w.evaluate_js("document.getElementById('aviso').hidden")]
            w.evaluate_js("document.getElementById('aviso-aceptar').click(); null")
            resultado["cuadros"]["error"].append(w.evaluate_js("[document.getElementById('aviso').hidden, document.querySelector('.cuerpo').inert, document.querySelector('.estado-barra').inert, document.getElementById('aviso-texto').textContent]"))

            # El informe tras un error del análisis: sin ningún fichero analizado (contraseña mala, zip roto) basta el cuadro de error y el informe sigue oculto; con alguno ya analizado, se enseña
            resultado["informe_error"] = []
            for ficheros_antes in ([], ["a.exe"]):
                mandar({"tipo": "inicio", "partes": PARTES})
                for indice, nombre in enumerate(ficheros_antes):
                    mandar({"tipo": "parte", "indice": indice, "parte": "nombre", "valor": nombre})
                mandar({"tipo": "error", "texto": "contraseña incorrecta"})
                resultado["informe_error"].append(informe_oculto())
                w.evaluate_js("document.getElementById('aviso-aceptar').click(); null")

            # El análisis dinámico de punta a punta: la casilla y los segundos de la página → puente → motor y Espacio aislado falsos → mensajes → sección «Análisis dinámico»
            todos_los_controles = "['elegir', 'actualizar', 'analizar', 'clave', 'sinred', 'sincircl', 'dinamico', 'segundos'].map(id => document.getElementById(id).disabled)"
            pestanas_deshabilitadas = "['modo-analizar', 'modo-recomponer'].map(id => document.getElementById(id).disabled)"  # durante una tarea, las dos
            resultado["din_inicial"] = w.evaluate_js(f"[{todos_los_controles}, document.getElementById('nota-dinamico').hidden]")  # sin marcar: los segundos apagados y sin nota
            w.evaluate_js("""const c = document.getElementById('dinamico'); c.checked = true; c.dispatchEvent(new Event('change'));
                document.getElementById('segundos').value = '45'; null""")
            resultado["din_marcado"] = w.evaluate_js("[document.getElementById('segundos').disabled, document.getElementById('nota-dinamico').hidden, document.getElementById('nota-dinamico').textContent]")
            din_dentro, din_seguir, din_args = threading.Event(), threading.Event(), []
            informe_hostil = {
                "informe": "Noriben_t.txt",
                "procesos": [{"pid": "6056", "padre": HOSTIL, "orden": HOSTIL}], "ficheros": [{"operacion": "CreateFile", "proceso": HOSTIL, "ruta": HOSTIL}],
                "registro": [{"operacion": "RegSetValue", "proceso": "reg.exe", "ruta": HOSTIL, "dato": HOSTIL}, {"operacion": "RegCreateKey", "proceso": "reg.exe", "ruta": "HKCU\\x", "dato": ""}],
                "red": [{"protocolo": "TCP", "direccion": "Send", "proceso": HOSTIL, "servidor": HOSTIL}], "hosts": [HOSTIL], "hosts_muestra": [HOSTIL, "visto.example", "10.0.0.1"],
                "totales": {"procesos": 9, "ficheros": 8, "registro": 7, "red": 6}, "de_la_muestra": {"procesos": 1, "ficheros": 1, "registro": 2, "red": 1}, "recortado": True,
            }
            # Lo que devolvería analisis.indicadores: un host hostil que un servicio da por malware (con todo lo que viene de fuera hostil), otro «visto antes» (sin alarma) y una IP que no se consulta
            sin_figurar = {"estado": "no figura", "detalle": "no figura"}
            indicadores_hostiles = {"hosts": [
                {"host": HOSTIL, "motivo": None,
                 "listas": [[{"lista": "URLhaus", "coincide": "host", "tipo": HOSTIL, "amenaza": HOSTIL, "familia": HOSTIL, "fecha": HOSTIL, "cuantas": 3},
                             {"lista": "ThreatFox", "coincide": "exacta", "tipo": "dominio", "amenaza": "", "familia": "", "fecha": "", "cuantas": 1}], {"URLhaus": HOSTIL, "ThreatFox": "2026-10-22"}],
                 "en_linea": {"URLhaus": {"estado": "malware", "detalle": HOSTIL}, "ThreatFox": sin_figurar, "VirusTotal": {"estado": "error", "detalle": HOSTIL}}},
                {"host": "visto.example", "motivo": None, "listas": [[], {"URLhaus": "2026-10-22"}],
                 "en_linea": {"URLhaus": {"estado": "visto antes", "detalle": "estuvo en URLhaus: 4 URL, ninguna activa"}, "ThreatFox": sin_figurar, "VirusTotal": sin_figurar}},
                {"host": "10.0.0.1", "motivo": HOSTIL, "listas": None, "en_linea": None},
            ], "recortado": True}
            guia_hostil = [{"tecnica": HOSTIL, "que": HOSTIL, "como": HOSTIL}]

            def analizar_dinamico_falso(fichero, clave, tiempo, maximo=None, aviso=None):
                din_args.append([fichero, clave, tiempo])
                aviso("arrancando")
                aviso("ejecutando")
                din_dentro.set()
                assert din_seguir.wait(30)
                aviso("apagando")
                return {"resultados": tmp / "res-din-real", "estado": "tiempo agotado", "motivo": HOSTIL}

            def motor_uno_ventana(ruta, clave=None, sin_red=False, secciones=analisis.SECCIONES, avisar=None):
                avisar(0, "nombre", "uno.exe")
                for parte in PARTES:
                    avisar(0, parte, notepad_falso()[parte])
                yield {**anidar(notepad_falso()), "veredicto": notepad_falso()["veredicto"]}  # como lo devuelve analisis.informes: el estático anidado

            with mock.patch.object(analisis, "informes", motor_uno_ventana), mock.patch.object(dinamico, "analizar", analizar_dinamico_falso), \
                    mock.patch.object(dinamico, "informe", lambda carpeta: informe_hostil), mock.patch.object(analisis, "indicadores", lambda hosts, sin_red: indicadores_hostiles), \
                    mock.patch.object(limpieza, "guia", lambda informe: guia_hostil):
                w.evaluate_js("document.getElementById('analizar').click(); null")
                assert din_dentro.wait(30)
                esperar(w, "document.getElementById('actividad').textContent.includes('ejecutando la muestra')")
                resultado["din_veredicto_antes"] = w.evaluate_js("document.querySelector('.resumen-fichero .titular').textContent")  # mientras corre el Espacio aislado, el del estático
                # Mientras dura el dinámico (el estático ya acabó y mandó su «terminado», con dinamico: true): el recuadro sigue «en curso», el título vuelve a «remAny» y no ha parpadeado nada más
                resultado["fin_durante_din"] = [w.evaluate_js(ESTADO_FIN)[:4], titulo_nativo(hwnd), len(fuera)]
                # Mientras dura: todo bloqueado (los segundos también), la barra de progreso a la vista con la fase y el tiempo, y la sección con la fase; el estático ya está pintado
                resultado["din_durante"] = w.evaluate_js(f"[{todos_los_controles}, document.getElementById('actividad').textContent, !document.getElementById('avance').hidden, "
                                                         "document.querySelector('.dinamico .fila .val').textContent, document.getElementById('resumen').textContent, "
                                                         "document.querySelectorAll('.informe-fichero').length, document.querySelectorAll('#paneles > *').length, "
                                                         "document.querySelector('#avance .barra').hidden, document.getElementById('informe').hidden]")  # el informe, oculto hasta el «fin» del dinámico
                resultado["din_modos"] = w.evaluate_js(pestanas_deshabilitadas)
                din_seguir.set()
                esperar(w, "document.querySelector('.dinamico .nota') !== null")
            resultado["informe_tras_din"] = informe_oculto()
            resultado["recompone_tras"]["din_fin"] = w.evaluate_js(RECOMPONE_A_LA_VISTA)
            resultado["fin_dinamico"] = [w.evaluate_js(ESTADO_FIN), titulo_nativo(hwnd), len(fuera)]  # al llegar el «fin»: terminado, con la línea del dinámico, el título y un parpadeo más
            resultado["din_veredicto"] = w.evaluate_js("""[document.querySelector('.resumen-fichero').textContent, document.querySelector('.resumen-fichero .titular').className,
                getComputedStyle(document.querySelector('.resumen-fichero'), '::before').content, document.getElementById('resumen').textContent]""")
            resultado["din_args"] = din_args
            # la sección sin el mapa de conexiones (que se mira más abajo): su <title> y sus textos también llevan los nombres hostiles
            resultado["din_seccion"] = w.evaluate_js("(() => { const c = document.querySelector('.dinamico').cloneNode(true); c.querySelectorAll('.mapa').forEach((e) => e.remove()); return c.textContent; })()")
            resultado["din_mapa"] = w.evaluate_js("[document.querySelectorAll('.dinamico .mapa-svg g.nodo').length, document.querySelectorAll('.dinamico .mapa-svg g.flecha').length, "
                                                  "document.querySelector('.dinamico .filas').firstElementChild.className]")
            resultado["din_estructura"] = w.evaluate_js("""[
                document.querySelectorAll('.dinamico a, .dinamico button, .dinamico input, .dinamico img, .dinamico script, .dinamico [onclick], .dinamico [href]').length,
                document.querySelectorAll('img').length, document.querySelectorAll('script').length, window.__xss,
                document.querySelector('.dinamico .huella').textContent, document.querySelector('.dinamico .huella').closest('a, button'),
                [...document.querySelectorAll('.dinamico .etq')].map(e => e.textContent),
                [...document.querySelectorAll('.dinamico details')].map(d => [d.querySelector('summary').textContent, d.open]),
                document.querySelector('.dinamico .nota').textContent]""")
            # Los indicadores: por host, [¿su nombre en rojo?, cuántos elementos en rojo lleva, sus líneas]; y lo que dice el resumen del bloque
            resultado["din_indicadores"] = w.evaluate_js("""[
                [...document.querySelectorAll('.dinamico .indicador')].map(i => [i.querySelector('strong').classList.contains('alarma'), i.querySelectorAll('.alarma').length,
                                                                                [...i.children].map(c => c.textContent)]),
                [...document.querySelectorAll('.dinamico .fila')].find(f => f.querySelector('.etq').textContent === 'Indicadores de la muestra').querySelector('summary').textContent,
                document.querySelectorAll('.dinamico .indicador img, .dinamico .indicador a, .dinamico .indicador script').length]""")
            # La guía de limpieza: sus pasos como texto (qué, técnica y cómo), el resumen y que no hay nada ejecutable dentro
            resultado["din_guia"] = w.evaluate_js("""[
                [...document.querySelectorAll('.dinamico .guia')].map(g => [...g.children].map(c => c.textContent)),
                [...document.querySelectorAll('.dinamico .fila')].find(f => f.querySelector('.etq').textContent === 'Guía de limpieza').querySelector('summary').textContent,
                document.querySelectorAll('.dinamico .guia img, .dinamico .guia a, .dinamico .guia script').length]""")
            resultado["din_despues"] = w.evaluate_js(f"[{todos_los_controles}, document.getElementById('resumen').textContent, document.getElementById('avance').hidden, "
                                                     "document.getElementById('actividad').textContent]")
            puente._hilo.join(10)
            assert not puente._hilo.is_alive() and not puente._ocupado
            # La casilla del dinámico queda fija: marcada, deshabilitada y con la nota visible
            resultado["din_fijo"] = w.evaluate_js("[document.getElementById('dinamico').disabled, document.getElementById('dinamico').checked, document.getElementById('segundos').disabled, document.getElementById('nota-dinamico').hidden]")

            # Sin Espacio aislado (dinamico.disponible dice que no) y con dinamico.analizar anotando si se llama: no se llama. El estático se hace entero y el dinámico sale «no disponible»,
            # que es una ausencia y no un fallo: ni cuadro de error ni círculo rojo, una línea neutra en el informe, en el recuadro y en la barra de estado, y el informe a la vista.
            # El veredicto (el del estático) cuenta en «No se pudo comprobar» que el dinámico no se ejecutó
            sin_llamar = []
            with mock.patch.object(analisis, "informes", motor_uno_ventana), mock.patch.object(dinamico, "disponible", lambda: (False, "MOTIVO-DE-PRUEBA")), \
                    mock.patch.object(dinamico, "analizar", lambda *args, **kwargs: sin_llamar.append(args)):
                w.evaluate_js("document.getElementById('analizar').click(); null")
                esperar(w, "document.getElementById('resumen').textContent.endsWith('análisis dinámico: no disponible en este equipo')")
                puente._hilo.join(10)
            assert not puente._hilo.is_alive() and not puente._ocupado
            resultado["nodisp"] = w.evaluate_js("""[document.getElementById('aviso').hidden, document.querySelector('.dinamico').textContent, document.getElementById('resumen').textContent,
                document.querySelector('.resumen-fichero').textContent, document.getElementById('informe').hidden]""")
            resultado["nodisp_fin"] = [w.evaluate_js(ESTADO_FIN), titulo_nativo(hwnd)]
            resultado["nodisp_controles"] = w.evaluate_js(todos_los_controles)
            resultado["nodisp_llamadas"] = list(sin_llamar)
            resultado["recompone_tras"]["nodisp"] = w.evaluate_js(RECOMPONE_A_LA_VISTA)
            # El aviso de arranque sin Espacio aislado va en el recuadro «Fichero», siempre a la vista (no en #avance, oculto hasta que se analiza), y la nota del fichero
            # elegido lo explica; con el Espacio aislado de vuelta, los dos vuelven a lo de siempre. pywebviewready se repite a mano: es lo que lanza la consulta al arrancar
            with mock.patch.object(dinamico, "disponible", lambda: (False, "MOTIVO-DE-PRUEBA")):
                w.evaluate_js("window.dispatchEvent(new Event('pywebviewready')); null")
                esperar(w, "!document.getElementById('sin-espacio').hidden")
            resultado["sin_espacio"] = w.evaluate_js("""[document.getElementById('sin-espacio').textContent, document.getElementById('sin-espacio').offsetParent !== null,
                (actualizarNotaDin(), document.getElementById('nota-dinamico').textContent)]""")
            w.evaluate_js("window.dispatchEvent(new Event('pywebviewready')); null")
            esperar(w, "document.getElementById('sin-espacio').hidden")
            resultado["sin_espacio_vuelta"] = w.evaluate_js("actualizarNotaDin(), document.getElementById('nota-dinamico').textContent")
            mandar({"tipo": "elegido", "nombre": "x.zip", "bytes": 5, "es_zip": True})
            w.evaluate_js("const c = document.getElementById('dinamico'); c.checked = true; c.dispatchEvent(new Event('change')); null")
            resultado["nota_zip_sin_clave"] = texto_de("#nota-dinamico")
            w.evaluate_js("const k = document.getElementById('clave'); k.value = 'infected'; k.dispatchEvent(new Event('input')); null")
            resultado["nota_zip_con_clave"] = texto_de("#nota-dinamico")
            # Con un zip con contraseña, al llegar el segundo fichero se avisa sin esperar a que acabe el estático; y «terminado» con dinamico:true no libera los controles
            w.evaluate_js("document.getElementById('segundos').value = '30'; null")
            w.evaluate_js("document.getElementById('analizar').click(); null")  # Python lo rechaza (la contraseña no es la del zip falso): solo interesa lo que recoge la página
            esperar(w, "document.getElementById('aviso').hidden === false")
            w.evaluate_js("document.getElementById('aviso-aceptar').click(); null")
            mandar({"tipo": "inicio", "partes": PARTES})
            for indice, nombre in enumerate(("uno.exe", "dos.dll")):
                mandar({"tipo": "parte", "indice": indice, "parte": "nombre", "valor": nombre})
            resultado["din_aviso_varios"] = w.evaluate_js("[document.getElementById('aviso-dinamico').hidden, document.getElementById('aviso-dinamico').textContent]")
            mandar({"tipo": "terminado", "ficheros": 2, "dinamico": True})
            resultado["din_terminado"] = w.evaluate_js(f"[{todos_los_controles}, document.getElementById('actividad').textContent, document.getElementById('resumen').textContent]")
            resultado["informe_din_terminado"] = informe_oculto()  # el estático ya acabó, pero con el dinámico en marcha el informe sigue sin enseñarse
            # La fase «error» (el zip de varios ficheros, otro Espacio aislado en marcha...): el texto en la sección y en el cuadro de error, y los controles libres; el estático se queda
            mandar({"tipo": "dinamico", "fase": "error", "texto": HOSTIL})
            resultado["informe_din_error"] = informe_oculto()  # y se enseña, con el estático y la sección «No se hizo»
            resultado["recompone_tras"]["din_error"] = w.evaluate_js(RECOMPONE_A_LA_VISTA)
            resultado["fin_din_error"] = w.evaluate_js(ESTADO_FIN)
            resultado["din_error"] = w.evaluate_js(f"[{todos_los_controles}, document.querySelector('.dinamico').textContent, document.getElementById('aviso').className, "
                                                   "document.getElementById('aviso-texto').textContent, document.getElementById('resumen').textContent, document.getElementById('avance').hidden]")
            w.evaluate_js("document.getElementById('aviso-aceptar').click(); null")
            resultado["din_inyecciones"] = w.evaluate_js("[window.__xss, document.querySelectorAll('img').length, document.querySelectorAll('script').length]")

            # El mapa de conexiones, con lo que mandaría Python en el «fin» (mapa.construir): un árbol, una inyección, un indicio y hosts de los tres riesgos, con los nombres de procesos y de
            # hosts hostiles. La página lo dibuja a mano (createElementNS, textContent) y lo colorea por clases: aquí se mira el DOM, los colores calculados en los dos temas y la CSP
            proceso_h = lambda i: f"a\"b'c<script>window.__xss=1<script>&amp;<img_src=x_onerror=window.__xss=2>{i}.exe"  # un nombre de fichero: sin barras, dos puntos ni espacios
            host_h = lambda i: f"a\"b'c</script><script>window.__xss=1</script>&amp;<img/src=x/onerror=window.__xss=2>{i}.example"

            def fila_h(host, urlhaus):
                return {"host": host, "motivo": None, "listas": None, "en_linea": {"URLhaus": {"estado": urlhaus, "detalle": urlhaus}, "ThreatFox": sin_figurar, "VirusTotal": sin_figurar}}

            indicadores_mapa = {"hosts": [fila_h(host_h(1), "malware"), fila_h(host_h(2), "visto antes"), fila_h(host_h(3), "no figura")], "recortado": False}
            informe_mapa = {**informe_hostil, "hosts_muestra": [host_h(1), host_h(2), host_h(3)], "procesos": [
                {"pid": "7100", "padre": proceso_h(1), "orden": f"INYECCIÓN: hilo remoto en {proceso_h(3)} (pid 7100) desde {proceso_h(1)} (pid 5460), inicio 0x1"},
                {"pid": "3300", "padre": proceso_h(2), "orden": f"INDICIO: abrió {proceso_h(4)} (pid 3300) con permiso de crear hilos (0x2)"},
                {"pid": "5460", "padre": "cmd.exe", "orden": dinamico.INVITADO_TRABAJO + "\\muestra\\" + proceso_h(1)}, {"pid": "6960", "padre": proceso_h(1), "orden": proceso_h(2) + " /x"}],
                "red": [{"protocolo": "DNS", "direccion": "intento", "proceso": proceso_h(2), "servidor": host_h(1) + " (A)"},
                        {"protocolo": "TCP", "direccion": "intento", "proceso": proceso_h(3), "servidor": host_h(2) + ":443 (x)"},
                        {"protocolo": "DNS", "direccion": "intento", "proceso": proceso_h(1), "servidor": host_h(3) + " (A)"}]}
            mapa_hostil = mapa.construir(informe_mapa, indicadores_mapa, veredicto.decidir({"nombre": "x"}, informe_mapa, indicadores_mapa, "ok"))
            assert mapa_hostil is not None and len(mapa_hostil["nodos"]) == 7 and len(mapa_hostil["aristas"]) == 6, mapa_hostil

            def fin_con_mapa(el_mapa, informe_=informe_mapa, indicadores_=indicadores_mapa):
                mensaje = {"tipo": "dinamico", "fase": "fin", "estado": "ok", "motivo": "", "carpeta": str(tmp / "res-mapa"), "informe": informe_, "indicadores": indicadores_, "limpieza": [],
                           "veredicto": None}
                mandar(mensaje if el_mapa is ... else {**mensaje, "mapa": el_mapa})  # ...: un «fin» sin la clave «mapa»

            # Qué hay en la sección y en qué orden (la clase de cada hijo de .filas; el mapa es el único «mapa»), y el texto de la fila de «Mapa de conexiones» cuando no hay dibujo
            lee_hijos = ("[...document.querySelectorAll('.dinamico .filas > *')].map((e) => e.classList.contains('mapa') ? 'mapa' : e.classList.contains('fila') ? "
                         "'fila:' + e.querySelector('.etq').textContent : e.className)")
            lee_mapa = """(() => {
                const caja = document.querySelector('.dinamico .mapa'), s = caja && caja.querySelector('svg.mapa-svg');
                const num = (e, a) => Number(e.getAttribute(a));
                return caja && {
                  titulo: caja.querySelector('.mapa-titulo').textContent,
                  svg: s && [s.namespaceURI, s.getAttribute('role'), s.getAttribute('aria-label'), s.getAttribute('viewBox'), num(s, 'width'), num(s, 'height'), s.parentElement.className],
                  nodos: s && [...s.querySelectorAll('g.nodo')].map((g) => [g.getAttribute('class'), g.firstElementChild.tagName, g.firstElementChild.textContent,
                      ...['x', 'y', 'width', 'height'].map((a) => num(g.querySelector('rect'), a)), [...g.querySelectorAll('text')].map((t) => [t.getAttribute('class'), t.textContent])]),
                  flechas: s && [...s.querySelectorAll('g.flecha')].map((g) => [g.getAttribute('class'), g.firstElementChild.textContent, g.querySelector('.trazo').getAttribute('d'),
                      g.querySelector('.punta').getAttribute('d')]),
                  leyenda: [...caja.querySelectorAll('.mapa-leyenda > span')].map((e) => e.textContent),
                  prohibidos: caja.querySelectorAll('a, img, script, foreignObject, image, use, style, link, iframe, object, embed, input, button').length,
                  en_linea: [...caja.querySelectorAll('*')].filter((e) => [...e.attributes].some((a) => a.name === 'style' || /^on/i.test(a.name) || a.name === 'href' || a.name === 'xlink:href')).length,
                  espacio: s ? [...s.querySelectorAll('*')].every((e) => e.namespaceURI === s.namespaceURI) : null,
                };
            })()"""
            estilos_mapa = """(() => {
                const s = document.querySelector('.dinamico .mapa-svg');
                const estilo = (selector, propiedades) => { const c = getComputedStyle(s.querySelector(selector)); return propiedades.map((p) => c.getPropertyValue(p)); };
                return {
                  nodo: ['malicioso', 'sospechoso', 'sin-datos'].map((r) => estilo(`g.nodo.riesgo-${r} rect`, ['fill', 'stroke'])),
                  flecha: ['tipo-inyecta', 'tipo-indicio', 'tipo-lanza', 'tipo-conecta.riesgo-malicioso', 'tipo-conecta.riesgo-sospechoso', 'tipo-conecta.riesgo-sin-datos']
                      .map((c) => estilo(`g.flecha.${c} .trazo`, ['stroke', 'stroke-dasharray', 'stroke-width'])),
                  punta: ['tipo-inyecta', 'tipo-indicio', 'tipo-lanza'].map((c) => estilo(`g.flecha.${c} .punta`, ['fill', 'stroke'])),
                  texto: estilo('g.nodo text', ['fill']),
                  desplazable: getComputedStyle(s.parentElement).overflow,
                };
            })()"""
            resultado["mapa_nodos"], resultado["mapa_aristas"] = mapa_hostil["nodos"], mapa_hostil["aristas"]
            resultado["mapa_resumen"], resultado["mapa_ancho"], resultado["mapa_alto"] = mapa_hostil["resumen"], mapa_hostil["ancho"], mapa_hostil["alto"]
            w.evaluate_js("window.__v.length = 0; null")
            fin_con_mapa(mapa_hostil)
            resultado["mapa_hijos"] = w.evaluate_js(lee_hijos)
            resultado["mapa_dom"] = w.evaluate_js(lee_mapa)
            resultado["mapa_estilos_clasico"] = w.evaluate_js(estilos_mapa)
            w.evaluate_js('document.getElementById("tema").value = "wii"; document.getElementById("tema").dispatchEvent(new Event("change")); null')
            resultado["mapa_estilos_wii"] = w.evaluate_js(estilos_mapa)
            w.evaluate_js('document.getElementById("tema").value = "clasico"; document.getElementById("tema").dispatchEvent(new Event("change")); null')
            # Sin nada malicioso, el mapa va tras el resumen (Estado, carpeta e informe) y antes de las listas
            informe_leve = {**informe_mapa, "hosts_muestra": [host_h(2)], "procesos": [informe_mapa["procesos"][2]], "red": [informe_mapa["red"][1]]}
            indicadores_leves = {"hosts": [indicadores_mapa["hosts"][1]], "recortado": False}
            mapa_leve = mapa.construir(informe_leve, indicadores_leves)
            assert mapa_leve is not None and all(n["riesgo"] != "malicioso" for n in mapa_leve["nodos"]) and any(n["riesgo"] == "sospechoso" for n in mapa_leve["nodos"]), mapa_leve
            fin_con_mapa(mapa_leve, informe_leve, indicadores_leves)
            resultado["mapa_leve_hijos"] = w.evaluate_js(lee_hijos)
            # Sin dibujo: nada que dibujar (None), Python no pudo (False) y un «fin» sin la clave «mapa»; sin informe legible, ni línea
            resultado["mapa_otros"] = {}
            for nombre_, valor_ in (("nada", None), ("fallo", False), ("sin_clave", ...)):
                fin_con_mapa(valor_)
                resultado["mapa_otros"][nombre_] = [w.evaluate_js(lee_hijos), w.evaluate_js("[...document.querySelectorAll('.dinamico .fila')].filter((f) => f.querySelector('.etq').textContent === 'Mapa de conexiones').map((f) => f.querySelector('.val').textContent)")]
            mandar({"tipo": "dinamico", "fase": "fin", "estado": "ok", "motivo": "", "carpeta": str(tmp / "res-mapa"), "informe": None, "indicadores": None, "limpieza": None, "veredicto": None, "mapa": None})
            resultado["mapa_sin_informe"] = w.evaluate_js(lee_hijos)
            # Un mapa con otra forma de la esperada no tira la sección: «no se pudo mostrar», y las filas de al lado siguen
            resultado["mapa_raros"] = []
            for raro in ({"nodos": "x", "aristas": [], "ancho": 1, "alto": 1}, {**mapa_hostil, "ancho": "1 0 0 1"}, {**mapa_hostil, "nodos": [{**mapa_hostil["nodos"][0], "x": "5"}, *mapa_hostil["nodos"][1:]]},
                         {**mapa_hostil, "aristas": [{**mapa_hostil["aristas"][0], "ruta": [[0, 0], [1, 1]]}]}, {**mapa_hostil, "aristas": [{**mapa_hostil["aristas"][0], "ruta": "M0 0"}]}, [1, 2], 7, "x"):
                fin_con_mapa(raro)
                resultado["mapa_raros"].append([w.evaluate_js(lee_hijos), w.evaluate_js("document.querySelector('.dinamico .mapa') && document.querySelector('.dinamico .mapa').textContent"),
                                                w.evaluate_js("document.querySelectorAll('.dinamico .mapa-svg').length")])
            # Un mapa sin «resumen» y con un riesgo y un tipo de flecha que no existen (ni «__proto__»): el resumen sale de los nodos y lo desconocido, sin color
            raro = {**mapa_hostil, "resumen": 5, "nodos": [{**n, "riesgo": "__proto__" if i == 0 else "constructor" if i == 1 else n["riesgo"], "tipo": "toString"} for i, n in enumerate(mapa_hostil["nodos"])],
                    "aristas": [{**a, "tipo": "__proto__", "riesgo": "constructor"} for a in mapa_hostil["aristas"]]}
            fin_con_mapa(raro)
            resultado["mapa_desconocidos"] = w.evaluate_js("""[document.querySelector('.dinamico .mapa-svg').getAttribute('aria-label'),
                [...document.querySelectorAll('.dinamico .mapa-svg g.nodo')].slice(0, 3).map((g) => g.getAttribute('class')),
                [...new Set([...document.querySelectorAll('.dinamico .mapa-svg g.flecha')].map((g) => g.getAttribute('class')))]]""")
            resultado["mapa_csp"] = w.evaluate_js("[window.__v, window.__xss, document.querySelectorAll('img').length, document.querySelectorAll('script').length]")
            w.evaluate_js("const c = document.getElementById('dinamico'); c.checked = false; c.dispatchEvent(new Event('change')); null")  # sin marcar para lo que sigue

            # La actualización, con un actualizador falso que se queda a medias: barra, texto y controles bloqueados
            act_dentro, act_seguir = threading.Event(), threading.Event()
            act_recibido = []

            def actualizar_lento(sin_circl=False, pendientes=None, evento=None):
                act_recibido.append(sin_circl)
                evento({"estado": "comprobando"})
                evento({"estado": "descargando", "nombre": "CIRCL", "motivo": "no hay copia", "tamano": 2_000_000, "indice": 0, "total": 2})
                evento({"estado": "progreso", "nombre": "CIRCL", "recibidos": 1_000_000, "tamano": 2_000_000, "indice": 0, "total": 2})
                act_dentro.set()
                assert act_seguir.wait(30)
                evento({"estado": "hecho", "nombre": "CIRCL", "indice": 0, "total": 2})
                evento({"estado": "hecho", "nombre": "reglas", "indice": 1, "total": 2})

            with mock.patch.object(actualiza, "actualizar", actualizar_lento):
                w.evaluate_js("document.getElementById('actualizar').click(); null")
                assert act_dentro.wait(30)
                resultado["act_visible"] = w.evaluate_js("!document.getElementById('actualizacion').hidden")
                resultado["act_texto"] = texto_de("#actividad-actualiza")
                resultado["act_barra"] = w.evaluate_js("document.getElementById('relleno-actualiza').style.width")
                resultado["act_botones"] = w.evaluate_js("['elegir', 'actualizar', 'analizar', 'clave', 'sinred', 'sincircl', 'dinamico'].map(id => document.getElementById(id).disabled)")
                resultado["act_modos"] = w.evaluate_js(pestanas_deshabilitadas)
                resultado["act_sincircl"] = list(act_recibido)
                act_seguir.set()
                esperar(w, "document.getElementById('actualizacion').hidden === true")
            resultado["act_estado"] = texto_de("#resumen")
            resultado["act_botones_fin"] = w.evaluate_js("['elegir', 'actualizar', 'analizar', 'clave', 'sinred', 'sincircl', 'dinamico'].map(id => document.getElementById(id).disabled)")
            resultado["act_modos_fin"] = w.evaluate_js(pestanas_deshabilitadas)  # y con fichero elegido, las dos libres otra vez

            # Contraseña mala de un zip, con el motor de verdad: el aviso de error, sin ventana modal
            entregar(zip_mala)
            soltar_en_bruto(w, zip_mala, nodo)
            esperar(w, "document.getElementById('nombre').textContent == 'mala.zip'")
            resultado["clave_visible_zip"] = w.evaluate_js("!document.getElementById('campo-clave').hidden")
            # La contraseña del zip y «Sin red» son de las dos pestañas: con un zip elegido (desde Analizar, que se queda abierta) se ven en Analizar y en Recomponer
            resultado["modos_zip"] = w.evaluate_js(ESTADO_MODOS)
            w.evaluate_js("document.getElementById('modo-recomponer').click(); null")
            resultado["modos_zip_recomponer"] = w.evaluate_js(ESTADO_MODOS)
            w.evaluate_js("document.getElementById('modo-analizar').click(); null")
            antes = len(fuera)
            w.evaluate_js("document.getElementById('clave').value = 'mala'; document.getElementById('analizar').click(); null")
            esperar(w, "document.getElementById('aviso').hidden === false")
            resultado["fin_error_real"] = [w.evaluate_js(ESTADO_FIN), titulo_nativo(hwnd), fuera[antes:]]  # el error de verdad, de Python: círculo rojo, título de error y un parpadeo
            resultado["error_texto"] = texto_de("#aviso-texto")
            resultado["error_tipo"] = w.evaluate_js("document.getElementById('aviso').className")
            resultado["informe_tras_error"] = texto_de("#paneles")
            resultado["error_cuadro"] = cuadro()
            resultado["botones_tras_error"] = w.evaluate_js("['elegir', 'actualizar', 'analizar', 'clave', 'sinred', 'sincircl', 'dinamico'].map(id => document.getElementById(id).disabled)")
            resultado["violaciones_nuevas"] = w.evaluate_js("window.__v")

            # Cerrar la ventana a medias de un análisis: el hilo se queda esperando al motor, y se suelta después de cerrar
            entregar(notepad)
            soltar_en_bruto(w, notepad, nodo)
            esperar(w, "document.getElementById('nombre').textContent == 'notepad.exe'")
            resultado["avance_tras_elegir"] = w.evaluate_js("document.getElementById('avance').hidden")  # elegir otro fichero quita el «Análisis terminado» del anterior
            with mock.patch.object(analisis, "informes", motor_de_la_ventana):
                w.evaluate_js("document.getElementById('analizar').click(); null")
                assert bloqueado.wait(30)
                esperar(w, "document.getElementById('actividad').textContent.includes('notepad.exe')")
                resultado["fin_otro_analisis"] = [w.evaluate_js(ESTADO_FIN)[:4], titulo_nativo(hwnd)]  # y al empezar otro, el recuadro «en curso» y el título «remAny»
                resultado["informe_durante"] = [informe_oculto(), w.evaluate_js("!document.getElementById('avance').hidden")]  # con el análisis a medias, de verdad: solo el recuadro de progreso
                resultado["modos_analizando"] = w.evaluate_js(ESTADO_MODOS)  # y las pestañas deshabilitadas
            # ...con un proceso de herramienta en marcha (un python que duerme 60 s, lanzado por la misma _lanzar que usa capa): cerrar la ventana tiene que matarlo
            resultado["dormir"] = []
            resultado["hilo_dormir"] = threading.Thread(
                target=lambda: resultado["dormir"].append(herramientas._lanzar([sys.executable, "-c", "import time; time.sleep(60)"], 120)), daemon=True)
            resultado["hilo_dormir"].start()
            limite = time.monotonic() + 15
            while not herramientas._en_marcha and time.monotonic() < limite:
                time.sleep(0.05)
            (resultado["dormir_proceso"],) = herramientas._en_marcha

            # Una página hostil manda el mensaje en bruto [nombre, parámetros en JSON, id] sin pasar por window.pywebview.api
            for nombre, parametros in (("_privado", "[]"), ("version.__globals__.update", '[{"__version__": "cambiada desde la página"}]'), ("_soltar", "[{}]"),
                                       ("_fijar", json.dumps([notepad]))):
                en_bruto(w, nombre, parametros)
            # ...y un script en línea sin nonce y una petición de red: la CSP tiene que cortar las dos antes de que salga nada (127.0.0.1:9 no escucha nadie)
            w.evaluate_js("""
                window.__violaciones = [];
                document.addEventListener('securitypolicyviolation', e => window.__violaciones.push(e.violatedDirective));
                const s = document.createElement('script'); s.textContent = 'window.__ejecutado = true'; document.body.appendChild(s);
                fetch('http://127.0.0.1:9/').catch(() => {});
                null
            """)
            time.sleep(1.5)  # que les dé tiempo a llegar (comprobar que algo NO pasa obliga a esperar)
            resultado["violaciones"] = w.evaluate_js("window.__violaciones")
            resultado["ejecutado"] = w.evaluate_js("window.__ejecutado === true")
            resultado["elegido_tras_hostil"] = puente._elegido

            # pywebview no debe haber abierto ningún puerto: todo socket TCP o UDP de este proceso saldría en netstat con su PID al final
            resultado["sockets"] = [linea for linea in subprocess.run(["netstat", "-ano"], capture_output=True, text=True).stdout.splitlines()
                                    if linea.split()[-1:] == [str(os.getpid())]]
        except BaseException:
            resultado["error"] = traceback.format_exc()
        finally:
            w.destroy()  # con el análisis de notepad.exe sin terminar

    def cortar():
        print(f"FALLO: la prueba de humo no terminó en {LIMITE} s (¿WebView2 no arranca?)", flush=True)
        os._exit(1)

    # main() configura el registro (a un fichero de tmp, no al de remany-datos) y engancha las excepciones sin capturar: se guarda lo de antes para dejarlo como estaba
    nivel_antes, ganchos_antes = registro.level, (sys.excepthook, threading.excepthook)
    manejadores_antes = {nombre: list(logging.getLogger(nombre).handlers) for nombre in ("remany", "pywebview")}
    CLAVES_FALSAS = {"REMANY_ABUSECH_KEY": "abuse-clave-falsa-0123456789", "REMANY_VT_KEY": "vt-clave-falsa-9876543210"}
    vigilante = threading.Timer(LIMITE, cortar)
    vigilante.start()
    try:
        with mock.patch.object(ventana.Puente, "_privado", lambda self: privado.append("llamado"), create=True), mock.patch.object(ventana, "Puente", PuenteDeLaPrueba), \
                mock.patch.object(ventana, "REGISTRO", tmp / "registro" / "remany-ventana.log"), mock.patch.dict(os.environ, CLAVES_FALSAS):
            ventana.main(comprobar, hidden=True)  # vuelve cuando comprobar() cierra la ventana
    finally:
        vigilante.cancel()
    manejador_real = next(h for h in registro.handlers if h not in manejadores_antes["remany"])

    assert "error" not in resultado, resultado["error"]
    assert resultado["pie"] == f"Versión {__version__}", resultado  # el puente contestó desde dentro de la CSP
    assert resultado["api"] == ["actualizar", "analizar", "elegir", "estado_dinamico", "recomponer", "version"], resultado  # lo único que la página ve del puente
    assert resultado["tema_inicial"] == ["clasico", "clasico"], resultado
    assert resultado["tema_wii"] == ["wii", "wii"], resultado
    assert privado == [] and ventana.__version__ == __version__, (privado, ventana.__version__)  # la página no llegó a nada más que a lo expuesto
    assert resultado["falso_elegido"] is None and resultado["falso_visible"] is False, resultado  # el drop de mentira no fijó nada
    assert resultado["falso_aviso"] is False and "No se pudo leer la ruta" in resultado["falso_texto"], resultado  # el aviso sale en el cuadro de mensaje de la página, no en un popup
    assert resultado["falso_cuadro"] == ["remAny", "rechazado", "aviso-aceptar", True, '"!"'], resultado  # título, tipo, el foco en «Aceptar», lo de detrás inert y el icono de aviso
    assert resultado["cuadro_al_elegir"] == [True, False], resultado  # elegir un fichero cierra el cuadro y lo de detrás deja de ser inert
    assert resultado["elegido"] == en_disco and resultado["nombre_mostrado"] == EN_DISCO, resultado  # el nombre llegó como dato: el literal
    assert resultado["tamano_mostrado"] == "10 bytes" and resultado["clave_visible"] is False, resultado
    assert resultado["resumen"] == "Terminado: 4 ficheros analizados; veredicto: 2 maliciosos, 1 sospechoso, 1 sin indicios", resultado
    # El final del análisis se nota. El HWND de pywebview es de una ventana de este proceso, con el título «remAny»
    assert resultado["hwnd"] == [True, True, "remAny"], resultado
    TERMINADO = re.compile(r"Análisis terminado en \d+ s")

    def comprobar_fin(estado, fallo, linea_din=""):
        """El recuadro «Análisis terminado» (ver ESTADO_FIN): visible, sin lo de «en curso», con el círculo (verde ✓ o rojo ✕), el titular con el tiempo y, si la hay, la línea del dinámico."""
        oculto, titulo, en_curso_oculto, fin_oculto, titular, din_oculta, din, circulo, fondo, color = estado
        assert (oculto, titulo, en_curso_oculto, fin_oculto) == (False, "Análisis terminado", True, False), estado
        assert re.fullmatch(r"Análisis terminado con error en \d+ s" if fallo else TERMINADO.pattern, titular), estado
        assert (din_oculta, din) == ((False, linea_din) if linea_din else (True, "")), estado
        assert circulo == ('"✕"' if fallo else '"✓"') and (ROJO if fallo else VERDE) in fondo and color == ("rgb(204, 0, 0)" if fallo else "rgb(42, 125, 30)"), estado

    comprobar_fin(resultado["fin_real"], False)  # el «terminado» de verdad, de Python: círculo verde
    titulo_fin, fuera_fin = resultado["fin_real_fuera"]
    assert titulo_fin == ventana.TITULO_FIN == "remAny — análisis terminado", resultado  # el título de la ventana de Windows
    parpadeo_real = ("parpadeo", resultado["hwnd_valor"], 0xF, ctypes.sizeof(ventana._FLASHWINFO))
    assert fuera_fin == [parpadeo_real], resultado  # una vez, con el HWND de la ventana y FLASHW_ALL | FLASHW_TIMERNOFG
    assert resultado["fin_inicio"] == [False, "Análisis en curso", False, True], resultado  # empieza otro: vuelve «en curso»
    comprobar_fin(resultado["fin_terminado"], False)
    comprobar_fin(resultado["fin_dinamico"][0], False, "Análisis dinámico terminado")  # tras un dinámico «fin»: con su línea
    assert resultado["fin_durante_din"] == [[False, "Análisis en curso", False, True], "remAny", 1], resultado  # durante el dinámico, ni título de fin ni otro parpadeo
    assert resultado["fin_dinamico"][1:] == [ventana.TITULO_FIN, 2], resultado  # y al acabar, el título y el segundo parpadeo
    comprobar_fin(resultado["fin_din_error"], True, "Análisis dinámico: no realizado")  # la fase «error» del dinámico: círculo rojo
    estado_nodisp, titulo_nodisp = resultado["nodisp_fin"]
    comprobar_fin(estado_nodisp, False, "Análisis dinámico: no disponible en este equipo")  # sin Espacio aislado no es un fallo: círculo VERDE, con su línea neutra
    assert titulo_nodisp == ventana.TITULO_FIN, resultado  # y el título de fin, no el de error
    estado_error, titulo_error, fuera_error = resultado["fin_error_real"]
    comprobar_fin(estado_error, True)  # el «error» de verdad, de Python: círculo rojo, sin línea del dinámico
    assert titulo_error == ventana.TITULO_ERROR == "remAny — error" and fuera_error == [parpadeo_real], resultado
    assert resultado["avance_tras_elegir"] is True and resultado["fin_otro_analisis"] == [[False, "Análisis en curso", False, True], "remAny"], resultado
    assert resultado["pestanas"] == ["uno.txt", "azorult.exe", HOSTIL, "nota.jpg"], resultado
    assert resultado["seleccion_inicial"] == ["true", "false", "false", "false"] and resultado["visible"] == 1, resultado  # una pestaña por fichero, la primera abierta
    assert resultado["resumen_uno"].startswith("Veredicto: Sin indicios") and "0,03" in resultado["resumen_uno"], resultado
    for trozo in ("Sin indicios no es una garantía de que sea seguro", "Notas (no cambian el veredicto):", "CIRCL-CONOCIDO: ", "No se pudo comprobar:", "consulta en línea de la huella: omitida (sin red)"):
        assert trozo in resultado["resumen_uno"], (trozo, resultado["resumen_uno"])
    assert resultado["ember_uno"] == "3%", resultado  # la barra de EMBER, redondeada
    assert "468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e" in resultado["panel_uno"], resultado
    assert "válida" in resultado["panel_uno"] and "sin amenazas" in resultado["panel_uno"] and "sin coincidencias" in resultado["panel_uno"], resultado
    assert "Microsoft Visual C/C++" in resultado["panel_uno"] and ".text" in resultado["panel_uno"], resultado
    assert resultado["resumen_azorult"].startswith("Veredicto: MALICIOSO") and "Sin indicios no es una garantía" not in resultado["resumen_azorult"], resultado
    assert "MB: MalwareBazaar lo tiene como malware" in resultado["resumen_azorult"] and "Prueba: Defender: TrojanSpy:MSIL/AgentTesla.SP!MTB" in resultado["resumen_azorult"], resultado
    # El aviso amarillo del resumen: icono verde «✓» sin señales y rojo «!» con ellas; el titular, #2a7d1e el limpio y #c00 en negrita el de alarma; y los bloques verdes #2bd23a de EMBER
    assert (resultado["icono_uno"], resultado["icono_azorult"], resultado["icono_hostil"], resultado["icono_texto"]) == ('"✓"', '"!"', '"!"', '"!"'), resultado
    assert resultado["titular_uno"] == ["rgb(42, 125, 30)", "700"] and resultado["titular_azorult"] == ["rgb(204, 0, 0)", "700"], resultado
    assert resultado["titular_texto"] == ["rgb(163, 82, 0)", "700"], resultado  # sospechoso: ámbar oscuro
    # La caja: rosa y borde rojo si es malicioso, crema y borde ámbar si es sospechoso, verde pálido si no hay indicios
    assert resultado["caja_uno"] == ["rgb(234, 246, 228)", "rgb(169, 212, 156)"] and resultado["caja_azorult"] == ["rgb(255, 233, 230)", "rgb(226, 154, 148)"], resultado
    assert resultado["caja_texto"] == ["rgb(255, 241, 209)", "rgb(229, 178, 93)"] and resultado["caja_hostil"] == resultado["caja_azorult"], resultado
    # Una línea por regla y por cosa sin comprobar, ningún elemento que no sea texto (ni con datos hostiles) y el nombre de cada regla en el color de su nivel
    clase_de_nivel = {"malicioso": "alarma", "sospechoso": "sospecha", "nota": "apagado"}
    for nombre, informe in (("uno", notepad_falso()), ("azorult", azorult_falso()), ("hostil", hostil_falso()), ("texto", texto_falso())):
        v = informe["veredicto"]
        assert resultado[f"estructura_{nombre}"] == [len(v["reglas"]) + len(v["no_comprobado"]), 0, [clase_de_nivel[r["nivel"]] for r in v["reglas"]]], (nombre, resultado[f"estructura_{nombre}"], v)
    assert resultado["colores_uno"] == [None, "rgb(42, 125, 30)", "rgb(128, 128, 128)"], resultado  # alarma, limpio, no comprobado
    assert resultado["colores_azorult"] == ["rgb(204, 0, 0)", "rgb(42, 125, 30)", "rgb(128, 128, 128)"], resultado
    assert "rgb(43, 210, 58)" in resultado["bloques_uno"] and "rgb(43, 210, 58)" in resultado["bloques_azorult"] and resultado["bloques_texto"] is None, resultado
    assert "EMBER-ALTO: " not in resultado["resumen_uno"] and "EMBER-ALTO: EMBER2024 puntúa por encima del umbral" in resultado["resumen_azorult"], resultado  # 0,03 no salta; 0,93 sí
    assert "Prueba: EMBER2024: 0,93 (umbral 0,63; falsos positivos medidos con él: 1,02 %)" in resultado["resumen_azorult"], resultado
    assert "la raya marca el umbral, 0,63" in resultado["resumen_uno"] and "la raya marca el umbral, 0,63" in resultado["resumen_azorult"], resultado  # la barra dice dónde está el umbral
    assert "umbral 0,63)" in resultado["panel_uno"] and not any("sin calibrar" in resultado[f"{k}_{n}"] for k in ("resumen", "panel") for n in ("uno", "azorult", "hostil", "texto")), resultado
    for nombre in ("uno", "azorult", "hostil"):  # la raya del umbral: puesta por CSSOM (la CSP no deja style=""), roja, de 2px, y en el 63 % del relleno
        propiedad, posicion, color, ancho, desvio, pista = resultado[f"raya_{nombre}"]
        assert (propiedad, posicion, color, ancho) == ("0.63", "absolute", "rgb(204, 0, 0)", "2px") and abs(desvio) < 0.5 and pista > 100, (nombre, resultado[f"raya_{nombre}"])
    assert resultado["raya_texto"] is None, resultado  # un no-PE no tiene barra
    assert resultado["pestana_activa"][0] == "rgb(252, 252, 254)" and "rgb(248, 179, 58)" in resultado["pestana_activa"][1], resultado  # la activa, blanca y con la línea naranja arriba
    assert resultado["pestana_inactiva"][0] != "rgb(252, 252, 254)" and resultado["pestana_inactiva"][1] == "none", resultado
    assert "MalwareBazaar" in resultado["resumen_azorult"] and "Microsoft Defender" in resultado["resumen_azorult"], resultado
    assert "0,93" in resultado["resumen_azorult"] and resultado["ember_azorult"] == "93%", resultado
    assert resultado["resumen_hostil"].startswith("Veredicto: MALICIOSO") and "Prueba:" in resultado["resumen_hostil"] and HOSTIL[:60] in resultado["resumen_hostil"], resultado  # lo hostil, como texto
    assert resultado["ember_hostil"] == "50%" and HOSTIL in resultado["panel_hostil"], resultado  # el texto hostil se pinta como texto
    assert resultado["resumen_texto"].startswith("Veredicto: SOSPECHOSO") and "EXTENSION: La extensión no corresponde al contenido" in resultado["resumen_texto"], resultado
    assert "no es un ejecutable de Windows" in resultado["panel_texto"] and resultado["ember_texto"] is None, resultado  # no-PE: ni EMBER ni estático
    assert resultado["botones"] == [False] * 6 + [True] and resultado["avance_oculto"] is False, resultado  # al terminar se vuelve a poder todo, y el recuadro se queda como «Análisis terminado»
    assert resultado["dos_pestanas"] == [["uno.txt", "true"], [HOSTIL, "false"]] and resultado["dos_visible"] == "uno.txt", resultado  # dos miembros: dos pestañas, la primera abierta
    assert resultado["dos_tras_clic"] == [["uno.txt", "false"], [HOSTIL, "true"]] and resultado["dos_visible_tras_clic"] == HOSTIL and resultado["dos_visibles"] == 1, resultado
    # Los veredictos que no tienen la forma esperada: el resumen lo dice y nada más; con una forma buena y un nivel hostil, el nombre sale sin color y todo como texto
    no_se_pudo = "no se pudo mostrar (datos inesperados)"
    assert [r[0] for r in resultado["raros_veredicto"][:4]] == [no_se_pudo] * 4 and [r[1:] for r in resultado["raros_veredicto"][:4]] == [[[], 0]] * 4, resultado["raros_veredicto"]
    texto_raro, clases_raras, elementos_raros = resultado["raros_veredicto"][4]
    assert texto_raro.startswith("Veredicto: MALICIOSO") and texto_raro.count(HOSTIL) == 6 and clases_raras == ["apagado", "apagado", ""] and elementos_raros == 0, resultado["raros_veredicto"][4]
    assert resultado["raros_estado"] == "Terminado: 5 ficheros analizados; no se pudo leer el veredicto", resultado  # y la barra de estado no inventa una cuenta
    assert HOSTIL in resultado["dos_panel_hostil"], resultado  # con los estados también hostiles, el panel los enseña como texto
    iconos = {"rechazado": ("remAny", '"!"'), "aviso": ("remAny", '"i"'), "error": ("remAny — Error", '"×"')}  # el título y el ::before del círculo de cada cuadro
    for tipo, (titulo_cuadro, icono) in iconos.items():
        abierto, texto_cuadro, oculto, cerrado = resultado["cuadros"][tipo]
        assert abierto == [titulo_cuadro, tipo, "aviso-aceptar", True, icono] and texto_cuadro == HOSTIL and oculto is False, (tipo, resultado["cuadros"][tipo])
        assert cerrado == [True, False, False, ""], (tipo, cerrado)  # «Aceptar» lo cierra, lo de detrás deja de ser inert y el texto se vacía
    assert resultado["cuadro_escape"] == [True, False], resultado  # Escape también lo cierra
    assert resultado["inyecciones"] == [None, 1, 0], resultado  # ni el script ni la imagen del nombre hostil existen: solo el script de la página
    assert resultado["motor"] == [en_disco, None, True], resultado  # la ruta elegida por Python; sin clave (vacía) y con el interruptor de la página
    assert resultado["rec_propuesta"] == [[[True, HOSTIL]], "Propuesta: SIN VERIFICAR", 0], resultado["rec_propuesta"]  # una casilla, marcada, solo del componente con evidencias; sin HTML
    assert resultado["rec_resultado"] == ["SIN VERIFICAR", [str(tmp / "salida.zip"), str(tmp / "salida.json")], 0], resultado["rec_resultado"]  # las rutas, como texto
    assert resultado["rec_botones"] == [False, True] and resultado["rec_pedidos"] == [(en_disco, None, [HOSTIL], True)], resultado  # se confirmó con lo marcado; el botón de confirmar se esconde
    # Las pestañas «Analizar» y «Recomponer» (ESTADO_MODOS: cuál está abierta, cuáles deshabilitadas y qué tiene caja en pantalla, no solo qué lleva el atributo hidden)
    CON_FICHERO ={"dinamico", "campo-segundos", "analizar", "nota-dinamico", "sinred"}  # Analizar con un fichero elegido y sin informe todavía
    SOLO_RECOMPONER = {"sinred", "recompone"}  # Recomponer: lo común (la contraseña, si es un zip, y «Sin red») y la recomposición; ni controles de análisis ni progreso ni informe
    assert resultado["modos_inicial"] == resultado["modos_inicial_clic"] == modos(False, (False, True)), resultado  # al abrir: Analizar abierta y Recomponer deshabilitada (pulsarla no hace nada)
    assert resultado["modos_tras_actualizar"] == modos(False, (False, True)), resultado  # una tarea que acaba sin fichero elegido no habilita Recomponer
    assert resultado["modos_tras_elegir"] == modos(False, a_la_vista=CON_FICHERO), resultado  # con fichero se puede usar sin haber analizado; sigue abierta Analizar
    assert resultado["modo_recomponer"] == modos(True, a_la_vista=SOLO_RECOMPONER), resultado  # sin analizar: el panel de recomposición a la vista y los controles de análisis, no
    assert resultado["rec_en_curso"] == modos(True, (True, True), SOLO_RECOMPONER), resultado  # con la propuesta a medias, las dos pestañas deshabilitadas
    assert resultado["rec_tras_tarea"] == modos(True, a_la_vista=SOLO_RECOMPONER), resultado
    assert resultado["rec_reinicio"] == ["Listo para proponer: remAny no quita nada hasta que lo confirmes.", 0, True, 0, [False, True, True]], resultado  # elegir otro fichero reinicia el panel...
    assert resultado["modo_tras_otro"] == modos(True, a_la_vista=SOLO_RECOMPONER), resultado  # ...y se queda en la pestaña en que estaba
    assert resultado["modos_vuelta_sin_analizar"] == resultado["modos_tras_elegir"], resultado  # al volver a Analizar, todo como antes de pasar a Recomponer
    assert resultado["modos_tras_analisis"] ==modos(False, a_la_vista=CON_FICHERO | {"avance", "informe"}), resultado  # con el análisis terminado, la recomposición no sale sola
    assert resultado["modos_recomponer_tras_analisis"] == modos(True, a_la_vista=SOLO_RECOMPONER), resultado  # Recomponer esconde los controles de análisis, el progreso y el informe
    assert resultado["modos_vuelta"] == resultado["modos_tras_analisis"], resultado  # y Analizar lo devuelve todo
    assert resultado["recompone_tras"] == {fin: [False, True] for fin in ("estatico", "din_fin", "din_error", "nodisp")}, resultado  # ningún final de análisis enseña la recomposición
    assert resultado["din_modos"] == [True, True] and resultado["act_modos"] == [True, True] and resultado["act_modos_fin"] == [False, False], resultado  # deshabilitadas en el dinámico y la actualización
    assert resultado["modos_analizando"] == modos(False, (True, True), CON_FICHERO | {"avance"}), resultado  # y durante el análisis estático
    assert resultado["modos_zip"] == modos(False, a_la_vista=CON_FICHERO | {"campo-clave", "informe"}), resultado  # un zip elegido desde Analizar: se queda en Analizar...
    assert resultado["modos_zip_recomponer"] == modos(True, a_la_vista=SOLO_RECOMPONER | {"campo-clave"}), resultado  # ...y la contraseña y «Sin red» se ven en las dos
    assert [resultado["disposicion_analizar"], resultado["disposicion_recomponer"], resultado["disposicion_informe"]] == [[True, "190px"], [False, "86px"], [False, "86px"]], resultado  # ver DISPOSICION
    assert resultado["ventana_baja"] == [True, True], resultado  # en la ventana más baja, con más contenido que alto, las pestañas siguen al alcance (arriba del cuerpo, que se desplaza)
    assert resultado["modos_estilo_wii"] == ["rgb(59, 59, 59)", "rgb(170, 170, 170)", "4px", "solid"], resultado  # Wii: la abierta (#3b3b3b), la deshabilitada en gris (#aaa), el hueco de las del informe y la línea de abajo
    assert resultado["modos_estilo_clasico"] == ["rgb(0, 0, 0)", "rgb(172, 170, 159)", "2px", "solid"], resultado  # Clásico: negra, la deshabilitada en gris (#acaa9f), el hueco y la línea de abajo del contenedor
    # El análisis dinámico de punta a punta
    BLOQUEADOS = [True] * 8
    assert resultado["din_inicial"] == [[False] * 6 + [True, False], False], resultado  # fija y marcada: los segundos libres y la nota visible
    assert resultado["din_marcado"][:2] == [False, False] and "Espacio aislado" in resultado["din_marcado"][2] and "sin red" in resultado["din_marcado"][2], resultado
    durante = resultado["din_durante"]
    assert durante[0] == BLOQUEADOS and durante[2] is True and "Análisis dinámico: ejecutando la muestra" in durante[1] and re.search(r"— \d+:\d\d$", durante[1]), durante
    assert re.fullmatch(r"ejecutando la muestra.* — \d+:\d\d", durante[3]) and durante[4].endswith("análisis dinámico en curso…"), durante  # el cronómetro, arriba y en la sección
    assert durante[5] == 1 and durante[6] == 2, durante  # el informe estático ya pintado (un panel) y la sección del dinámico tras él
    assert durante[7] is True, durante  # la barra de partes del estático no se enseña: no mide nada del dinámico, solo vale el cronómetro
    assert durante[8] is True and resultado["informe_tras_din"] is False, resultado  # el informe, oculto mientras corre el Espacio aislado y a la vista cuando llega el «fin» del dinámico
    assert resultado["din_args"] == [[en_disco, None, 45]], resultado  # la ruta es la elegida; sin contraseña; y los segundos de la página
    # El veredicto del fichero: sin indicios mientras corre el Espacio aislado y, al llegar el «fin», malicioso (el host hostil, que un servicio da por malware) con lo dinámico
    veredicto_din, titular_din, icono_din, barra_din = resultado["din_veredicto"]
    assert resultado["din_veredicto_antes"] == "Veredicto: Sin indicios", resultado
    assert veredicto_din.startswith("Veredicto: MALICIOSO") and "RED-MALWARE: " in veredicto_din and "RED-VISTA: " in veredicto_din and "visto.example (URLhaus: estuvo en URLhaus" in veredicto_din, veredicto_din
    assert "análisis dinámico: terminó con «tiempo agotado»; puede faltar lo que hizo la muestra" in veredicto_din and "análisis dinámico (Espacio aislado): no se ejecutó" not in veredicto_din, veredicto_din
    assert titular_din == "titular alarma" and icono_din == '"!"', resultado
    assert barra_din == "Terminado: 1 fichero analizado; veredicto: 1 malicioso; análisis dinámico: tiempo agotado", resultado  # la barra de estado también usa el veredicto nuevo
    seccion = resultado["din_seccion"]
    assert "tiempo agotado (" + HOSTIL + ")" in seccion and str(tmp / "res-din-real") in seccion and "Noriben_t.txt" in seccion, seccion
    for trozo in ("1 de la muestra (de 9 en total)", "1 de la muestra (de 8 en total)", "2 de la muestra (de 7 en total)", "1 de la muestra (de 6 en total)", "6056", "RegSetValue", "TCP Send",
                  "recortado", "Lo ha escrito la máquina aislada que ejecutó la muestra: datos no fiables"):
        assert trozo in seccion, (trozo, seccion)
    assert seccion.count(HOSTIL) == 22, seccion.count(HOSTIL)  # motivo, orden y padre, proceso y ruta de ficheros, ruta y dato del registro, proceso y servidor de red, el host de los indicadores y sus datos, y la guía: todo como TEXTO (22 tras la guía)
    indicadores = resultado["din_indicadores"]
    assert len(indicadores[0]) == 3 and [i[0] for i in indicadores[0]] == [True, False, False], indicadores  # en rojo solo el host con malware según un servicio; «visto antes» no
    assert [i[1] for i in indicadores[0]] == [2, 0, 0], indicadores  # el nombre y la línea de URLhaus en rojo; el resto, no
    assert indicadores[0][0][2][0] == HOSTIL and "EL HOST FIGURA en 3 entradas" in indicadores[0][0][2][1], indicadores  # el host y sus listas, como texto
    assert "estuvo en URLhaus" in indicadores[0][1][2][3] and "no disponible" in indicadores[0][1][2][2], indicadores  # «visto antes» sin alarma, y la lista que falta
    assert "no se consulta" in indicadores[0][2][2][1] and HOSTIL in indicadores[0][2][2][1], indicadores  # la IP privada, sin consultar y con su motivo
    assert indicadores[1] == "3 hosts — 1 con malware según algún servicio", indicadores
    assert indicadores[2] == 0, indicadores  # dentro de los indicadores, ni imágenes, ni enlaces, ni scripts
    assert resultado["din_guia"] == [[[HOSTIL, HOSTIL, HOSTIL]], "1 paso", 0], resultado  # qué, técnica y cómo como texto; ni imágenes, enlaces ni scripts
    (enlaces, imagenes, scripts, xss, huella, dentro_de_enlace, etiquetas, plegables, pie) = resultado["din_estructura"]
    assert enlaces == 0 and imagenes == 0 and scripts == 1 and xss is None, resultado["din_estructura"]  # ni enlaces, botones, campos ni imágenes ni scripts: solo el de la página
    assert huella == str(tmp / "res-din-real") and dentro_de_enlace is None, resultado["din_estructura"]  # la carpeta es un texto, no se puede abrir desde aquí
    assert etiquetas == ["Estado", "Carpeta de resultados", "Informe completo", "Procesos", "Ficheros", "Registro", "Red", "Hosts (todo el sistema)", "Indicadores de la muestra", "Guía de limpieza", "Recortado"], etiquetas
    assert [p[1] for p in plegables] == [True] * 7, plegables  # con pocas entradas (la de cada sección, los hosts, los indicadores y la guía), abiertos
    assert pie == "Lo ha escrito la máquina aislada que ejecutó la muestra: datos no fiables", pie
    despues = resultado["din_despues"]
    assert despues[0] == [False] * 6 + [True, False] and despues[1].endswith("; análisis dinámico: tiempo agotado") and despues[2] is False and despues[3] == "", despues  # libre otra vez, con la casilla fija y los segundos activos
    assert resultado["din_fijo"] == [True, True, False, False], resultado
    assert "como un fichero suelto" in resultado["nota_zip_sin_clave"] and "propio .zip" in resultado["nota_zip_sin_clave"], resultado
    assert "se abre dentro" in resultado["nota_zip_con_clave"] and "solo se admite un fichero" in resultado["nota_zip_con_clave"], resultado
    assert resultado["din_aviso_varios"][0] is False and "varios ficheros" in resultado["din_aviso_varios"][1] and "no se lanzará" in resultado["din_aviso_varios"][1], resultado
    assert resultado["din_terminado"][0] == BLOQUEADOS and resultado["din_terminado"][1].startswith("Análisis dinámico: comprobando") and \
        resultado["din_terminado"][2].endswith("análisis dinámico en curso…"), resultado  # «terminado» con dinamico:true no libera nada
    error = resultado["din_error"]
    assert error[0] == [False] * 6 + [True, False] and "No se hizo" in error[1] and HOSTIL in error[1] and error[2:4] == ["error", HOSTIL] and error[4].endswith("análisis dinámico: no realizado") and error[5] is False, error
    assert resultado["din_inyecciones"] == [None, 0, 1], resultado  # ni el script ni la imagen del texto hostil existen
    # El mapa de conexiones en la ventana real, con lo que construye mapa.construir de nombres hostiles. El de lo hostil de arriba (informe_hostil) también llega: la raíz sale maliciosa por el veredicto
    assert resultado["din_mapa"] == [6, 1, "mapa"], resultado["din_mapa"]  # sus seis nodos y su flecha, y primero en la sección porque la muestra es maliciosa
    nodos, aristas, mapa_dom = resultado["mapa_nodos"], resultado["mapa_aristas"], resultado["mapa_dom"]
    assert resultado["mapa_hijos"][0] == "mapa" and resultado["mapa_hijos"].count("mapa") == 1, resultado["mapa_hijos"]  # algún nodo es malicioso: lo primero de la sección
    assert resultado["mapa_hijos"][1:4] == ["fila:Estado", "fila:Carpeta de resultados", "fila:Informe completo"] and mapa_dom["titulo"] == "Mapa de conexiones", resultado["mapa_hijos"]
    espacio, rol, etiqueta_aria, caja_vista, ancho_svg, alto_svg, contenedor = mapa_dom["svg"]
    assert (espacio, rol, contenedor) == ("http://www.w3.org/2000/svg", "img", "mapa-caja") and mapa_dom["espacio"] is True, mapa_dom["svg"]
    assert etiqueta_aria == f"Mapa de conexiones: {resultado['mapa_resumen']}" and resultado["mapa_resumen"] == "4 procesos, 3 hosts, 4 maliciosos, 2 sospechosos", etiqueta_aria
    assert caja_vista == f"0 0 {resultado['mapa_ancho']} {resultado['mapa_alto']}" and (ancho_svg, alto_svg) == (resultado["mapa_ancho"], resultado["mapa_alto"]), mapa_dom["svg"]  # viewBox: se escala
    assert len(mapa_dom["nodos"]) == len(nodos) == 7 and len(mapa_dom["flechas"]) == len(aristas) == 6, (len(mapa_dom["nodos"]), len(mapa_dom["flechas"]))
    # cada nodo: su clase de tipo y de riesgo, su <title> (el nombre completo y el detalle, literales), la caja donde la puso Python y sus dos textos (la etiqueta recortada y el detalle)
    for (clase, titulo_tag, titulo, x, y, ancho, alto, textos), n in zip(mapa_dom["nodos"], nodos):
        assert clase == f"nodo {n['tipo']} riesgo-{n['riesgo'].replace(' ', '-')}" and titulo_tag == "title", (clase, n)
        assert titulo == "\n".join(t for t in (n["completo"], n["detalle"]) if t) and [x, y, ancho, alto] == [n["x"], n["y"], n["ancho"], n["alto"]], (titulo, n)
        assert textos == [[None, n["etiqueta"]], ["det", n["detalle"]]] and len(n["etiqueta"]) < len(n["completo"]), (textos, n)
    assert any("window.__xss=1" in n[2] and "</script>" in n[2] for n in mapa_dom["nodos"])  # el texto hostil, tal cual, en el título
    # cada flecha: sus clases (tipo y riesgo), su <title> (de qué a qué y con qué protocolos) y un trazo con los mismos números que la ruta de Python
    verbos = {"lanza": "lanza a", "inyecta": "inyecta en", "indicio": "abre con permiso para inyectar en", "conecta": "contacta con"}
    etiquetas = {n["id"]: n["etiqueta"] for n in nodos}
    for (clase, titulo, trazo, punta), a in zip(mapa_dom["flechas"], aristas):
        assert clase == f"flecha tipo-{a['tipo']} riesgo-{a['riesgo'].replace(' ', '-')}", (clase, a)
        assert titulo == f"{etiquetas[a['de']]} {verbos[a['tipo']]} {etiquetas[a['a']]}" + (f" ({', '.join(a['protocolos'])})" if a["protocolos"] else ""), (titulo, a)
        assert [float(c) for c in re.findall(r"-?\d+(?:\.\d+)?", trazo)] == [c for punto in a["ruta"] for c in punto] and trazo.startswith("M") and punta.startswith("M") and punta.endswith("Z"), (trazo, a)
    assert sorted((a["tipo"], a["riesgo"]) for a in aristas) == [("conecta", "malicioso"), ("conecta", "sin datos"), ("conecta", "sospechoso"), ("indicio", "sospechoso"), ("inyecta", "malicioso"),
                                                                 ("lanza", "sin datos")], aristas
    assert mapa_dom["leyenda"] == ["malicioso", "sospechoso", "sin datos", "lanza", "inyección", "indicio (apertura sospechosa)", "conexión, del color del host"], mapa_dom["leyenda"]
    # nada que se ejecute ni se cargue, ni nada en línea: ni enlaces, imágenes, scripts, foreignObject, estilos o manejadores
    assert mapa_dom["prohibidos"] == 0 and mapa_dom["en_linea"] == 0, mapa_dom
    assert resultado["mapa_csp"] == [[], None, 0, 1], resultado["mapa_csp"]  # ni una violación de la CSP, ni el script ni la imagen de los nombres hostiles, y solo el script de la página
    # Los colores, calculados por el CSS de cada tema: tres riesgos, tres colores (borde y fondo); las flechas, del color del riesgo; la inyección discontinua y el indicio punteado
    for tema_, estilos in (("clásico", resultado["mapa_estilos_clasico"]), ("wii", resultado["mapa_estilos_wii"])):
        fondos, bordes = [fondo for fondo, _ in estilos["nodo"]], [borde for _, borde in estilos["nodo"]]
        assert len(set(fondos)) == len(set(bordes)) == 3 and all(c.startswith("rgb") for c in fondos + bordes), (tema_, estilos["nodo"])
        inyecta, indicio, lanza, conecta_malo, conecta_sospechoso, conecta_sin_datos = estilos["flecha"]
        assert [inyecta[0], indicio[0], conecta_malo[0], conecta_sospechoso[0], conecta_sin_datos[0]] == [bordes[0], bordes[1], bordes[0], bordes[1], bordes[2]], (tema_, estilos["flecha"])
        assert lanza[0] not in bordes and lanza[0].startswith("rgb"), (tema_, lanza)  # la flecha «lanza», gris propio
        assert inyecta[1] != "none" and indicio[1] != "none" and inyecta[1] != indicio[1], (tema_, inyecta, indicio)  # discontinua y punteada
        assert lanza[1] == conecta_malo[1] == conecta_sospechoso[1] == conecta_sin_datos[1] == "none", (tema_, estilos["flecha"])  # las demás, continuas
        assert [punta[0] for punta in estilos["punta"]] == [bordes[0], bordes[1], lanza[0]] and all(punta[1] == "none" for punta in estilos["punta"]), (tema_, estilos["punta"])
        assert estilos["desplazable"] == "auto" and estilos["texto"][0].startswith("rgb"), (tema_, estilos)  # se desplaza si es grande
    assert resultado["mapa_estilos_clasico"] != resultado["mapa_estilos_wii"], "cada tema, sus colores"
    # Sin nada malicioso, tras el resumen y antes de las listas; sin dibujo, la línea de siempre; un «fin» sin la clave, sin línea; sin informe legible, tampoco
    assert resultado["mapa_leve_hijos"][:5] == ["fila:Estado", "fila:Carpeta de resultados", "fila:Informe completo", "mapa", "fila:Procesos"], resultado["mapa_leve_hijos"]
    assert resultado["mapa_otros"]["nada"][1] == ["La muestra no intentó conectarse ni inyectar en otros procesos"] and \
        resultado["mapa_otros"]["nada"][0][:4] == ["fila:Estado", "fila:Carpeta de resultados", "fila:Informe completo", "fila:Mapa de conexiones"], resultado["mapa_otros"]
    assert resultado["mapa_otros"]["fallo"][1] == ["no se pudo preparar (la traza está en el registro de remAny)"] and resultado["mapa_otros"]["sin_clave"][1] == [], resultado["mapa_otros"]
    assert "mapa" not in resultado["mapa_otros"]["fallo"][0] and "mapa" not in resultado["mapa_otros"]["nada"][0] and "fila:Mapa de conexiones" not in resultado["mapa_otros"]["sin_clave"][0]
    assert resultado["mapa_sin_informe"] == ["fila:Estado", "fila:Carpeta de resultados", "fila:Noriben"], resultado["mapa_sin_informe"]
    for (hijos_, texto_, dibujos), raro in zip(resultado["mapa_raros"], range(8)):  # datos con otra forma: el bloque con su aviso, sin dibujo, y las filas de al lado siguen
        assert "mapa" in hijos_ and "fila:Procesos" in hijos_ and "no se pudo mostrar (datos inesperados)" in texto_ and dibujos == 0, (raro, hijos_, texto_, dibujos)
    assert len(resultado["mapa_raros"]) == 8
    etiqueta_desconocida, clases_nodos, clases_flechas = resultado["mapa_desconocidos"]
    assert etiqueta_desconocida == "Mapa de conexiones: 7 nodos" and clases_nodos[:2] == ["nodo proceso riesgo-sin-datos"] * 2 and clases_flechas == ["flecha tipo-conecta riesgo-sin-datos"], resultado["mapa_desconocidos"]
    assert resultado["informe_din_terminado"] is True and resultado["informe_din_error"] is False, resultado  # «terminado» con dinamico:true no enseña el informe; la fase «error» del dinámico, sí
    # El informe solo está a la vista cuando acaba el análisis: oculto al abrir la ventana; de «inicio» al final, oculto (también el de un análisis anterior que estaba a la vista); al acabar, a la vista
    assert (resultado["informe_inicial"], resultado["informe_fin"]) == (True, False), resultado
    assert (resultado["informe_inicio"], resultado["informe_partes"], resultado["informe_terminado"]) == (True, True, False), resultado
    assert resultado["informe_durante"] == [True, True], resultado  # con un análisis de verdad a medias: el informe oculto y solo el recuadro de progreso a la vista
    assert resultado["informe_error"] == [True, False], resultado  # un error sin ningún fichero analizado: basta el cuadro de error; con alguno, se enseña lo que haya
    # Sin Espacio aislado (dinamico.disponible falso): dinamico.analizar no se llamó, y es una ausencia y no un fallo
    cuadro_oculto, seccion_nodisp, barra_nodisp, veredicto_nodisp, informe_oculto_nodisp = resultado["nodisp"]
    assert resultado["nodisp_llamadas"] == [] and cuadro_oculto is True and informe_oculto_nodisp is False, resultado  # ni se llamó, ni cuadro de error; el informe, a la vista
    assert "Estado" in seccion_nodisp and "MOTIVO-DE-PRUEBA" in seccion_nodisp and "no disponible en este equipo: no disponible" not in seccion_nodisp, seccion_nodisp  # la línea neutra, con el motivo una sola vez
    assert barra_nodisp == "Terminado: 1 fichero analizado; veredicto: 1 sin indicios; análisis dinámico: no disponible en este equipo", barra_nodisp  # y la de la barra de estado
    assert "Veredicto: Sin indicios" in veredicto_nodisp and "análisis dinámico (Espacio aislado): no se ejecutó" in veredicto_nodisp, veredicto_nodisp  # el veredicto lo cuenta en «No se pudo comprobar»
    assert resultado["nodisp_controles"] == [False] * 6 + [True, False], resultado  # y todo queda libre
    texto_sin, visible_sin, nota_sin = resultado["sin_espacio"]
    assert texto_sin == "Análisis dinámico no disponible en este equipo: MOTIVO-DE-PRUEBA" and visible_sin is True, resultado["sin_espacio"]  # a la vista sin analizar nada
    assert nota_sin.startswith("Este equipo no tiene Espacio aislado"), nota_sin  # y la nota no promete ejecutar la muestra
    assert resultado["sin_espacio_vuelta"].startswith("La muestra se EJECUTA"), resultado["sin_espacio_vuelta"]  # con el Espacio aislado, la nota de siempre
    assert resultado["act_visible"] is True and resultado["act_texto"] == "CIRCL: 1 MB de 2 MB" and resultado["act_barra"] == "25%", resultado
    assert resultado["act_botones"] == [True] * 7 and resultado["act_sincircl"] == [False], resultado  # durante la actualización no se toca nada
    assert resultado["act_estado"] == "Actualización terminada" and resultado["act_botones_fin"] == [False] * 6 + [True], resultado
    assert resultado["clave_visible_zip"] is True and resultado["error_texto"] == "contraseña incorrecta" and resultado["error_tipo"] == "error", resultado
    assert "Preparando" not in resultado["informe_tras_error"] and "No se pudo hacer el análisis" in resultado["informe_tras_error"], resultado
    assert resultado["error_cuadro"] == ["remAny — Error", "error", "aviso-aceptar", True, '"×"'], resultado  # el error del motor de verdad, en el cuadro rojo
    assert resultado["botones_tras_error"] == [False] * 6 + [True], resultado
    assert resultado["violaciones_nuevas"] == [], resultado  # nada de lo anterior rozó la CSP
    assert resultado["ejecutado"] is False and set(resultado["violaciones"]) == {"script-src-elem", "connect-src"}, resultado
    assert resultado["elegido_tras_hostil"] == notepad, resultado  # las llamadas en bruto a _soltar y _fijar no cambiaron nada
    assert resultado["sockets"] == [], resultado["sockets"]  # sin servidor HTTP
    assert not any(h[0] == "pitido" for h in fuera), fuera  # ningún análisis de la ventana real duró 20 s
    assert webview.renderer == "edgechromium"  # la ventana real corrió en WebView2, no en MSHTML
    # El puente ante llamadas en bruto que no encajan: siempre un rechazo (sin isError, que es por donde pywebview manda la traza) y sin rutas del equipo
    for i, (nombre, parametros, motivo) in enumerate(llamadas_raras):
        respuesta = resultado["raras"][f"c{i}"]
        assert list(respuesta) == ["value"] and json.loads(respuesta["value"]) == {"ok": False, "motivo": motivo}, (nombre, parametros, respuesta)
        assert not re.search(r"Traceback|File \\|site-packages|venvs|\.py|[A-Za-z]:\\|Users|" + re.escape(Path.home().name), json.dumps(respuesta)), (nombre, parametros, respuesta)
    assert json.loads(resultado["raras"]["version"]["value"]) == __version__ and "isError" not in resultado["raras"]["version"]  # y una llamada buena, en bruto, sigue contestando
    # Cerrar es cerrar: el proceso de herramienta que había en marcha (como si fuera capa) murió con la ventana, y _lanzar volvió en segundos y no a los 60 s
    resultado["hilo_dormir"].join(20)
    assert not resultado["hilo_dormir"].is_alive() and resultado["dormir"] and resultado["dormir"][0][0] != 0, resultado["dormir"]
    assert resultado["dormir_proceso"].poll() is not None and herramientas._en_marcha == set() and herramientas._cortado is True
    herramientas._cortado = False
    assert dinamico._cortado is True and dinamico._instancia is None  # el mismo cierre llamó a dinamico.cortar(): sin Espacio aislado en marcha, solo cierra la puerta
    dinamico._cortado = False
    # El registro: existe, tiene la traza de las llamadas que no encajaban (no la página), el motor elegido y ninguna clave
    texto_log = (tmp / "registro" / "remany-ventana.log").read_text(encoding="utf-8")
    assert f"INFO remany [MainThread] remAny {__version__}: arranca la ventana" in texto_log and "pywebview eligió el motor edgechromium" in texto_log, texto_log
    assert "la página llamó a analizar con argumentos que no encajan (5 posicionales)" in texto_log and "Traceback" in texto_log, texto_log
    assert not any(clave in texto_log for clave in CLAVES_FALSAS.values()), texto_log
    assert sys.excepthook is not ganchos_antes[0] and threading.excepthook is not ganchos_antes[1]  # main() enganchó las excepciones sin capturar
    # La ventana ya está cerrada y el análisis de notepad.exe sigue esperando al motor: soltarlo no puede petar ni colgar nada
    (puente_real,) = instancias
    assert puente_real._hilo.is_alive() and puente_real._ocupado
    bloqueo.set()
    puente_real._hilo.join(10)
    # (en errores quedan los INFO del arranque y los avisos de las llamadas que no encajaban; un ERROR o CRITICAL sería un fallo)
    assert not puente_real._hilo.is_alive() and not puente_real._ocupado, errores.lineas
    assert not [linea for linea in errores.lineas if not linea.startswith(("INFO ", "WARNING la página llamó a "))], errores.lineas
    errores.lineas.clear()
    manejador_real.close()
    for nombre, antes in manejadores_antes.items():
        logging.getLogger(nombre).handlers[:] = antes
    registro.setLevel(nivel_antes)
    sys.excepthook, threading.excepthook = ganchos_antes

    # 5. Sin WebView2 de verdad (en un Python aparte): pywebview cree que falta .NET 4.6.2, elige MSHTML y remAny no abre la ventana ni carga la página
    guion = tmp / "sin_webview2.py"
    guion.write_text('''
import json, sys, winreg
from pathlib import Path

# pywebview decide el motor al importar webview.platforms.winforms (_is_chromium): con un .NET anterior a 4.6.2 (Release 394802) lo da por no disponible
consultar = winreg.QueryValueEx
winreg.QueryValueEx = lambda clave, nombre: (0, winreg.REG_DWORD) if nombre == "Release" else consultar(clave, nombre)
import webview.platforms.mshtml as mshtml
mshtml._set_ie_mode = lambda: None  # lo que pywebview escribiría en HKCU al elegir MSHTML: aquí no se toca el registro
import webview
from remany import ventana

ventana.REGISTRO = Path(sys.argv[1])
ventana.migrar_datos = lambda: None  # la migración de la carpeta de datos es otro asunto (test_migracion): este test no mueve la tuya
avisos = []
ventana.aviso_nativo = lambda titulo, texto: avisos.append([titulo, texto])  # nunca un cuadro de verdad
ventana.main(hidden=True)
w = webview.windows[0]
print("RESULTADO" + json.dumps({"avisos": avisos, "renderer": webview.renderer, "formulario": w.native is not None, "cargada": w.events.loaded.is_set(), "mostrada": w.events.shown.is_set()}))
''', encoding="utf-8")
    sin_log = tmp / "sin_webview2.log"
    r = subprocess.run([sys.executable, "-I", str(guion), str(sin_log)], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, (r.returncode, r.stdout[-2000:], r.stderr[-2000:])
    salida = json.loads(next(linea for linea in r.stdout.splitlines() if linea.startswith("RESULTADO"))[len("RESULTADO"):])
    assert salida["renderer"] == "mshtml", salida  # el montaje es el bueno: pywebview eligió de verdad MSHTML...
    assert salida["avisos"] == [["remAny", ventana.TEXTO_SIN_WEBVIEW2]], salida  # ...y remAny paró con el cuadro nativo
    assert salida["formulario"] is False and salida["cargada"] is False and salida["mostrada"] is False, salida  # ni formulario, ni página, ni ventana
    assert "MSHTML is deprecated" in r.stderr  # el aviso que pywebview daba solo, y que hasta ahora nadie veía
    registro_sin = sin_log.read_text(encoding="utf-8")
    assert "pywebview eligió el motor mshtml" in registro_sin and "sin WebView2 no se abre la ventana" in registro_sin, registro_sin
finally:
    for parche in parches_fuera:
        parche.stop()
    # configurar_registro dejó abierto tmp/registro/remany-ventana.log (en los loggers remany y pywebview), y Windows no borra un fichero abierto:
    # sin cerrarlo, rmtree fallaba en silencio y quedaba una carpeta remany-test-ventana-* en TEMP por cada ejecución
    for nombre in ("remany", "pywebview"):
        for manejador in logging.getLogger(nombre).handlers[:]:
            if Path(getattr(manejador, "baseFilename", "")).is_relative_to(tmp):
                manejador.close()
                logging.getLogger(nombre).removeHandler(manejador)
    shutil.rmtree(tmp, ignore_errors=True)

print("OK")
