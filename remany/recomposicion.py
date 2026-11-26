"""Recomposición (experimental, rama A: sin red obligatoria y determinista): una copia de un fichero o zip sin lo malicioso.

Es un paso aparte del análisis, solo se ejecuta cuando el usuario lo pide, y nunca cambia el veredicto del análisis.
Hace cuatro cosas: quitar componentes enteros de un zip (solo los que el usuario nombra), recortar la zona de firma de un PE
cuando lleva bytes que no son del certificado, quitar las macros de un documento de Office moderno (documentos.desarmar) y, si se pide
(abrir), tratar un ejecutable como el paquete de los ejecutables que lleva dentro a la vista (incrustados.buscar).
Las evidencias salen del motor común (analisis), medidas sobre los bytes que se quedan.
"""
import contextlib
import hashlib
import json
import secrets
import shutil
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

import pefile
import pyzipper
from magika import Magika

from remany import analisis, documentos, estatico, herramientas, identificacion, incrustados, instaladores, listas, pdf, veredicto

SEGURIDAD = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
NOTA = "la recomposición no cambia el veredicto del análisis"
# El motivo de lo que quita --solo-verificados (en la ventana, «Solo lo verificado»): sin malware a la vista, pero sin la firma de su fabricante que lo garantice
SIN_VERIFICAR_FUERA = "no está verificado por la firma de su fabricante: fuera por --solo-verificados («Solo lo verificado»)"
# Un paquete con malware (2026-11-26, banco de juegos: en 27 de 30 juegos falsos recompuestos sin «Solo lo verificado» se iba el envoltorio y se quedaba todo lo de
# dentro, el malware también, porque ninguna pieza lo delataba por sí sola: el paquete entero estaba en MalwareBazaar). Si algo del paquete es malware, de lo que
# no está verificado por su firma solo se quedan los datos que no se ejecutan solos (texturas, sonido, textos: identificacion.a_fondo) y sin evidencias
CON_MALWARE_FUERA = "el paquete lleva malware y esto no está firmado por su fabricante y se ejecuta o lleva código: fuera"
# Y lo que no es de ningún formato que se reconozca (Magika: «unknown»): en un mod de SilentNet, su carga cifrada (assets/wsoezfax.tmp) se quedaba como «datos»
CON_MALWARE_DESCONOCIDO = "el paquete lleva malware y esto no es de ningún formato de datos conocido (como una carga cifrada): fuera"
# Sin red, lo verificado no se contrasta por su huella: medido el 2026-11-17 con evaluar_recomposicion.py, un Amadey firmado con un certificado válido
# («Global Microtrading PTE. LTD», de GoGetSSL) salió VERIFICADO en la VM sin red; conectado, MalwareBazaar y VirusTotal (41 de 71) lo habrían parado
AVISO_SIN_RED = ("sin red no se ha consultado la huella de lo verificado: un programa malicioso firmado con un certificado válido (comprado o robado) "
                 "saldría igual de verificado; repite sin --sin-red para contrastarlo con MalwareBazaar, CIRCL y VirusTotal")
PARTES = ("pe", "firma", "defender", "yara", "ember")  # lo único que _evidencias y _ficha leen del estático del motor: capa y DIE no se usan, EMBER2024 solo propone (_sospechas) y la suplantación se recalcula allí
ENVOLTORIO = "el envoltorio no se conserva: queda fuera"  # con --abrir, el fichero de entrada; _ficha le añade «sin evidencias» si no las tiene
# Rama B, recomponer ejecutando: la clave del zip donde el invitado deja lo soltado (invitado/analiza.py, CLAVE_SOLTADOS) y lo que se lee de él
CLAVE_SOLTADOS = b"infected"
TOPE_SOLTADOS = 300
TOPE_SOLTADO = 512 * 1024 ** 2
MAQUINAS = {"sandbox": "el Espacio aislado", "vm": "la VM"}
_SOLTADO_ANTES = {}  # lo último que soltó una ejecución (_soltados): llave (huella, clave, máquina), piezas y nota
CLAVE_POR_DEFECTO = "infected"  # la de siempre para muestras de malware; se usa si la entrada no era un zip con contraseña


class ErrorRecomposicion(Exception):
    """Algo que el usuario puede arreglar (un nombre que no existe, una salida que ya existe, una contraseña mala): el mensaje sale tal cual."""


class AbrirNoAplica(ErrorRecomposicion):
    """«abrir» no tiene sentido con esta entrada (un zip con varios ficheros, o algo sin ejecutables dentro): la ventana, que lo marca por defecto, recompone
    entonces sin abrir y lo dice con `corto` (en palabras de la ventana, sin las opciones de la terminal); la terminal enseña el mensaje entero como error,
    porque ahí se pidió a propósito."""

    def __init__(self, mensaje, corto):
        super().__init__(mensaje)
        self.corto = corto


class ContenedorCifrado(ErrorRecomposicion):
    """El contenedor (un 7z o RAR) va cifrado con su propia contraseña y no se dio, o no es esa: la ventana la pide con un campo; la terminal, con
    --clave-contenedor."""


def _limpia(zona):
    """Zona de firma sin nada fuera de los certificados. Hasta 7 bytes de relleno es la alineación a 8 de los fabricantes."""
    return zona["tras"] == 0 and zona["dentro"] == 0 and zona["relleno"] <= 7


NO_PE = "no es un ejecutable de Windows (PE)"
# «SIN CAMBIOS» de lo que remAny no sabe desarmar (2026-11-23): un script, un acceso directo... no son ni un ejecutable ni un documento, así que se quedan tal cual, y eso no
# puede sonar a «está limpio» (antes: «no hay nada que quitar ni recortar», también con un .js descargador)
SIN_DESARMAR = ("remAny no sabe desarmar este tipo de fichero (no es un ejecutable de Windows, ni un documento de Office ni un PDF: un script, un acceso directo...): que no haya "
                "cambios no quiere decir que sea seguro; lo que dice algo es el veredicto del análisis")


def recortar_firma(datos):
    """(bytes recortados, motivo) de un PE con bytes de más en la zona de firma incrustada; (None, motivo) si no hay nada que recortar o no se puede.

    La tabla de certificados, su entrada del directorio de datos y el CheckSum quedan fuera del hash Authenticode: reescribirlos
    no rompe la firma, y lo que el atacante pegó en esa zona (detrás de la tabla, en un hueco o como relleno dentro del certificado) sí se va.
    """
    try:
        pe = pefile.PE(data=datos, fast_load=True)
    except pefile.PEFormatError:
        return None, NO_PE
    entrada = pe.OPTIONAL_HEADER.DATA_DIRECTORY[SEGURIDAD]
    zona = estatico._zona_firma(datos, entrada)
    if zona is None:
        return None, "sin firma incrustada"
    if zona["tras"] < 0:
        return None, "no recuperable: la zona de firma se sale del fichero"
    if _limpia(zona):
        return None, "zona de firma limpia"

    offset, fin = entrada.VirtualAddress, entrada.VirtualAddress + entrada.Size
    tabla, pos = bytearray(), offset
    while pos + 8 <= fin:  # los mismos pasos que _zona_firma
        largo = int.from_bytes(datos[pos:pos + 4], "little")
        if largo < 8 or pos + largo > fin:
            break
        siguiente = (pos + largo + 7) & ~7
        certificado = datos[pos + 8:pos + largo]
        relleno = estatico._relleno_certificado(certificado)
        if relleno > 7:
            der = certificado[:len(certificado) - relleno]
            alineado = der + b"\0" * (-(8 + len(der)) % 8)
            # La alineación a 8 va DENTRO del certificado (dwLength múltiplo de 8), como firma signtool: así sale idéntico al original (medido el 2026-11-17:
            # los 40 firmados del banco de evaluar_recomposicion.py lo llevan así). Se conservan la revisión y el tipo
            tabla += struct.pack("<I", 8 + len(alineado)) + datos[pos + 4:pos + 8] + alineado
        else:
            # Hasta 7 bytes es relleno de alineación del fabricante: se deja tal cual para que el resultado sea idéntico al original
            tabla += datos[pos:min(siguiente, fin)]
        pos = siguiente
    if not tabla:
        return None, "no recuperable: la tabla no tiene ningún certificado legible"
    if zona["tras"] == 0 and tabla == datos[offset:fin]:
        return None, "zona de firma sin nada que recortar"

    nuevo = bytearray(datos[:offset]) + tabla
    struct.pack_into("<I", nuevo, entrada.get_file_offset() + 4, len(tabla))  # Size del directorio de seguridad
    # El CheckSum se calcula con la tabla ya recortada; su campo está a 0x40 de la cabecera opcional, igual en PE32 y PE32+
    suma = pefile.PE(data=bytes(nuevo), fast_load=True).generate_checksum()
    struct.pack_into("<I", nuevo, pe.OPTIONAL_HEADER.get_file_offset() + 0x40, suma)
    partes = [f"{n} {texto}" for n, texto in ((zona["tras"], "tras la tabla"), (zona["dentro"], "de hueco"), (zona["relleno"], "de relleno")) if n > 0]
    return bytes(nuevo), f"{len(datos) - len(nuevo)} bytes fuera de la zona de firma ({', '.join(partes)})"


def _nombre_peligroso(nombre):
    """El nombre dentro del zip es del atacante: una ruta absoluta, con unidad o con «..» se escribiría fuera de la carpeta de destino al extraerlo."""
    ruta = PureWindowsPath(nombre)
    return bool(ruta.drive or ruta.root or ".." in ruta.parts)


def _tamano(datos):
    """Bytes de unos bytes o de un identificacion.Grande."""
    return datos.tamano if isinstance(datos, identificacion.Grande) else len(datos)


def _evidencias(nombre, informe):
    """([evidencias], [lo que no se pudo comprobar]) del informe del motor común de unos bytes. Evidencia = un servicio o regla dice que es malo."""
    e = informe["estatico"]
    evidencias, sin_comprobar = [], []
    # EMBER2024 y capa NO deciden a propósito: EMBER solo da «sospechoso» (no es una prueba; veredicto.EMBER_UMBRAL) y una capacidad (capa) no es una prueba de que sea malicioso
    if informe["identificacion"].get("sin_abrir"):  # un repack de un juego: lo de dentro no se ha mirado (identificacion.sin_abrir)
        sin_comprobar.append("lo de dentro: " + informe["identificacion"]["sin_abrir"])
    lista = informe["identificacion"]["malwarebazaar"]  # None si falta la lista; si no, [está, fecha]
    if lista is None:
        sin_comprobar.append("lista local de MalwareBazaar")
    elif lista[0]:
        evidencias.append(f"MalwareBazaar (lista local del {lista[1]}): malware conocido")
    if e["yara"] is None:
        sin_comprobar.append("YARA")
    elif e["yara"]:
        evidencias.append("YARA: " + ", ".join(f"{regla} ({descripcion})" if descripcion else regla for regla, descripcion in e["yara"]))
    antivirus = e["defender"]
    if antivirus["estado"] == "DETECTADO":
        evidencias.append(f"Defender: {antivirus['detalle']}")
    elif antivirus["estado"] not in ("sin amenazas", "no aplica"):  # «no aplica»: un fichero de datos de un paquete (analisis.DATOS_DE_PAQUETE), que no se escanea
        sin_comprobar.append(f"Defender ({antivirus['estado']})")
    firma = e["firma"]
    if firma is not None and firma.get("serie"):
        # Una firma válida de un certificado que firma malware no verifica nada: es justo el caso del malware firmado (visto con evaluar_recomposicion.py)
        hallado = listas.en_cscb(firma["serie"], firma.get("emisor", ""))
        if hallado is None:
            sin_comprobar.append("lista de certificados que firman malware (CSCB)")
        elif hallado[0]:
            evidencias.append(f"certificado de firma en la lista de MalwareBazaar de certificados que firman malware (CSCB): {hallado[0]}; lista del {hallado[1]}")
    if e["pe"] is not None and not _firma_valida(e["firma"]):
        # Sin zona de firma: esos avisos son los que disparan el recorte, no la propuesta de quitar el componente.
        # Con una firma VÁLIDA no cuentan como evidencia (van a _sospechas): que la empresa de los datos de versión no sea quien firma es lo normal en
        # filiales, compras y empaquetadores (Android Studio dice «JetBrains» y firma Google; ovftool dice «VMware» y firma Broadcom), y quitaba lo verificado
        evidencias += [f"suplantación: {aviso}" for aviso in estatico.suplantacion({**e["pe"], "zona_firma": None}, e["firma"])]
    if _nombre_peligroso(nombre):
        evidencias.append("nombre peligroso dentro del zip (ruta absoluta, con unidad o con «..»)")
    if informe["en_linea"] is None:  # el motor no consulta con sin_red
        sin_comprobar.append("consultas por huella (--sin-red)")
    else:
        for servicio, resultado in informe["en_linea"].items():
            if resultado["estado"] == "malware":
                evidencias.append(f"{servicio}: {resultado['detalle']}")
            elif resultado["estado"] in ("sin clave", "límite", "error"):
                sin_comprobar.append(f"{servicio} ({resultado['estado']})")
    return evidencias, sin_comprobar


def _firma_valida(firma):
    return firma is not None and firma["estado"] == "válida"


def _sospechas(informe):
    """([sospechas], [lo que no se pudo comprobar]). Una sospecha (EMBER2024 por encima de su umbral, o un aviso de suplantación en un fichero con firma
    válida) entra en la propuesta de quitar pero no es una evidencia: no decide nada por su cuenta, no cambia el estado de un fichero suelto ni quita lo
    verificado por su firma."""
    e = informe["estatico"]
    sospechas = []
    if e["pe"] is not None and _firma_valida(e["firma"]):
        sospechas += [f"suplantación (con firma válida): {aviso}" for aviso in estatico.suplantacion({**e["pe"], "zona_firma": None}, e["firma"])]
    alto = veredicto._ember_alto(informe, None, None)
    if alto:
        return sospechas + [alto], []
    estado = (e.get("ember") or {}).get("estado")
    return sospechas, ([] if estado in (None, "ok", "no aplica", "no pedido") else [f"EMBER2024 ({estado})"])


def _malware(evidencias):
    """La evidencia de que algo es malware (la lista de MalwareBazaar, YARA, Defender, un certificado de los que firman malware, un servicio en línea), o None. No
    cuentan la suplantación ni el nombre peligroso (avisos que da también algo legítimo: una DLL de Unity sin firma que dice «Microsoft») ni lo que Defender llama
    herramienta o programa no deseado (un crack: veredicto.TIPOS_DEFENDER_HERRAMIENTA)."""
    for evidencia in evidencias:
        if evidencia.startswith(("suplantación", "nombre peligroso")):
            continue
        if evidencia.startswith("Defender: ") and evidencia[10:].split(":", 1)[0].strip().lower() in veredicto.TIPOS_DEFENDER_HERRAMIENTA:
            continue
        return evidencia
    return None


def _codigo(nombre, datos, magika):
    """(si se ejecuta o lleva código, si no es de ningún formato conocido) de un componente. Código: identificacion.a_fondo (un ejecutable, un script con su extensión,
    un .class, un documento, un comprimido); desconocido: Magika no sabe qué es («unknown»: lo cifrado o comprimido sin cabecera). De uno que no cabe en memoria se
    miran sus primeros bytes."""
    if isinstance(datos, identificacion.Grande):
        with datos.abrir() as f:
            datos = f.read(64 * 1024)
    tipo = magika.identify_bytes(datos).output
    return identificacion.a_fondo(nombre, datos, tipo), str(tipo.label) == "unknown"


def _decidir(nombre, antes, quitado):
    """(decisión, bytes que se quedan, motivo, nombre con el que se quedan) de un componente: quitado si lo pidió el usuario; si no, un documento de Office
    sin sus macros (cambia de extensión: .docm -> .docx) o un ejecutable con la zona de firma recortada, si sobraba algo."""
    if quitado:
        return "quitado", antes, "lo quitaste tú", nombre
    documento = documentos.desarmar(antes, nombre) or pdf.desarmar(antes, nombre)  # un documento de Office (moderno o antiguo) o un PDF
    if documento is not None:
        sin_macros, final, motivo = documento
        return ("conservado", antes, motivo, nombre) if sin_macros is None else ("desarmado", sin_macros, motivo, final)
    recortado, motivo = recortar_firma(antes)
    dentro = len(incrustados.buscar(antes)) + len(incrustados.codificados(antes)) + len(incrustados.cifrados(antes))
    if dentro:
        motivo += f"; lleva dentro {dentro} ejecutable{'s' if dentro > 1 else ''} a la vista o en base64: «remany recompone --abrir» los recompone por separado"
    return ("conservado", antes, motivo, nombre) if recortado is None else ("recortado", recortado, motivo, nombre)


def _ficha(nombre, antes, decision, final, motivo, queda_como, informe):
    """La ficha del componente para el informe y el manifiesto. El informe es el de los bytes finales, ya recortados o desarmados (o los quitados, para decir qué llevaban)."""
    quitado = decision == "quitado"
    if queda_como != nombre:
        motivo += f"; pasa a llamarse {queda_como.rpartition('/')[2]}"
    sha_final = informe["identificacion"]["sha256"]
    sha_antes = sha_final if final is antes else hashlib.sha256(antes).hexdigest()  # un identificacion.Grande nunca cambia: final es antes
    pe, firma = informe["estatico"]["pe"], informe["estatico"]["firma"]
    evidencias, sin_comprobar = _evidencias(nombre, informe)
    sospechas, sin_ember = _sospechas(informe)
    sin_comprobar += sin_ember
    if quitado and not evidencias:
        motivo += " sin evidencias"
    # Verificado: idéntico a lo que firmó su fabricante. Con la firma incrustada (y la zona de firma limpia) o con su huella en un catálogo de Windows de
    # este equipo (lo que firma Microsoft para System32 y los controladores): el hash del catálogo cubre el fichero entero, así que un byte de más no pasa
    # ponytail: CIRCL como referencia (v2), excluyendo lo marcado KnownMalicious; conocido no es seguro
    valida = not quitado and pe is not None and firma is not None and firma["estado"] == "válida" and not evidencias
    incrustada = valida and firma["tipo"] == "incrustada en el fichero" and pe["zona_firma"] is not None and _limpia(pe["zona_firma"])
    verificado = incrustada or (valida and firma["tipo"] == "en un catálogo de Windows")
    version = (pe or {}).get("version") or {}
    programa = " ".join(p for p in (version.get("descripcion") or version.get("producto") or "", version.get("version_fichero") or "") if p)
    return {
        "nombre": nombre,
        "programa": programa,  # «CutePDF Writer Setup 4.0.1.2» (de su bloque de versión), o "" si no lo dice
        "nombre_despues": None if quitado else queda_como,
        "sha256_antes": sha_antes,
        "sha256_despues": None if quitado else sha_final,
        "bytes_antes": _tamano(antes),
        "bytes_despues": None if quitado else _tamano(final),
        "decision": decision,
        "motivo": motivo,
        "evidencias": evidencias,
        "sospechas": sospechas,
        "sin_comprobar": sin_comprobar,
        "firma": firma,
        "verificado": verificado,
    }


def _escribir(ruta, clave, suelto, verificado, espera, resultado, carpeta=None):
    """Escribe el manifiesto y la salida en `carpeta` (None: junto a la entrada). Nunca sobrescribe: si ya hay una copia de antes, la nueva lleva un número
    (<nombre>-recompuesto-2...; recomponer dos veces el mismo fichero daba error, 2026-11-23). Si aun así aparece entre medias, error ("x": crear o fallar).
    espera: el zip de espera de recomponer, abierto para leer: lo que se queda, en orden; se copia por trozos (2026-11-24: nada entero en memoria)."""
    carpeta = Path(carpeta).absolute() if carpeta else ruta.parent  # absoluta: es la ruta que se enseña
    if not carpeta.is_dir():
        raise ErrorRecomposicion(f"la carpeta de salida no existe: {carpeta}")
    # Un fichero suelto solo sale en claro si está verificado; lo demás va cifrado para que nadie lo ejecute por accidente
    extension = ruta.suffix if suelto and verificado else ".zip"
    for n in range(1, 1000):
        base = f"{ruta.stem}-recompuesto" + (f"-{n}" if n > 1 else "")
        salida, manifiesto = carpeta / (base + extension), carpeta / (base + ".json")
        if not salida.exists() and not manifiesto.exists():
            break
    else:
        raise ErrorRecomposicion(f"ya hay 999 copias recompuestas de {ruta.name} en {carpeta}: borra alguna y repite")
    resultado["salidas"] = [str(salida), str(manifiesto)]
    quedan = {pyzipper.ZipInfo(f["nombre_despues"]).filename for f in resultado["componentes"] if f["decision"] != "quitado"}  # con la normalización del zip (\ → /)
    piezas = [info for info in espera.infolist() if info.filename in quedan]  # lo que se quitó al final (CON_MALWARE_FUERA) ya estaba en espera
    if suelto and verificado:
        with espera.open(piezas[0]) as origen, open(salida, "xb") as destino:
            shutil.copyfileobj(origen, destino, 1024 * 1024)
    else:
        cifrado = not verificado  # un zip verificado sale sin cifrar
        with pyzipper.AESZipFile(salida, "x", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES if cifrado else None) as z:
            if cifrado:
                z.setpassword((clave or CLAVE_POR_DEFECTO).encode())
            for info in piezas:
                with espera.open(info) as origen, z.open(info.filename, "w", force_zip64=True) as destino:
                    shutil.copyfileobj(origen, destino, 1024 * 1024)
    with open(manifiesto, "x", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)


def _estado(fichas, suelto):
    """(estado, motivo) de lo que queda: el mismo cálculo para recomponer y para la propuesta (que simula quitar lo propuesto)."""
    finales = [f for f in fichas if f["decision"] != "quitado"]
    if not finales:
        return "NO RECUPERABLE", "no queda ningún componente"
    if suelto and fichas[0]["evidencias"]:
        # Un fichero suelto con evidencias que ni el recorte ni quitar las macros arreglan: lo malicioso estaría dentro del código o del contenido, y ahí no se opera
        return "NO RECUPERABLE", "el fichero tiene evidencias que la recomposición no arregla: lo malicioso estaría dentro de su código o de su contenido"
    if all(f["decision"] == "conservado" for f in fichas):
        return "SIN CAMBIOS", SIN_DESARMAR if any(f["motivo"].startswith(NO_PE) for f in fichas) else "no hay nada que quitar ni recortar"
    if all(f["verificado"] for f in finales):
        return "VERIFICADO", None
    return "SIN VERIFICAR", None  # nunca se llama «limpio»: hubo cambios y algo de lo que queda no se puede verificar


TIEMPO_EJECUTAR = 120  # s que se deja correr la muestra (el dinámico deja 60): un instalador en silencio tarda en copiar lo suyo. ponytail: a ojo


def _soltados(ruta, clave, ejecutar, avisar=None, datos=b""):
    """Rama B: ejecuta la entrada en la máquina aislada (ejecutar: «sandbox» o «vm») y devuelve ([(nombre, bytes)] de los ejecutables que soltó, nota).

    Lo soltado llega en un zip cifrado (resultados\\soltados.zip), se lee en memoria y el zip se borra. Sus nombres los ha podido elegir la muestra: de cada
    uno queda solo el nombre del fichero, con su número delante. Lo que se verifica luego es su firma, como lo de la rama A: no importa cómo salió.
    datos: los bytes del ejecutable; si es un instalador Inno Setup o NSIS, se lanza en su modo silencioso (instaladores.silencioso).
    """
    from remany import dinamico, vm  # aquí: sin --ejecutar, la recomposición no los necesita

    with open(ruta, "rb") as f:
        llave = (hashlib.file_digest(f, "sha256").hexdigest(), clave, ejecutar)
    if _SOLTADO_ANTES.get("llave") == llave:  # la ventana propone y luego recompone: la muestra se ejecuta una vez, no dos
        return _SOLTADO_ANTES["piezas"], _SOLTADO_ANTES["nota"], _SOLTADO_ANTES["rutas"]
    lanzar = dinamico.analizar if ejecutar == "sandbox" else vm.analizar
    aviso = (lambda fase: avisar({"fase": f"ejecutando en {MAQUINAS[ejecutar]}: {fase}"})) if avisar else None
    try:
        tipo, argumentos = instaladores.silencioso(datos)
        r = lanzar(str(ruta), clave, tiempo=TIEMPO_EJECUTAR, aviso=aviso, recoger=True, argumentos=argumentos)
    except (dinamico.ErrorDinamico, vm.ErrorVM) as error:
        raise ErrorRecomposicion(f"no se pudo ejecutar en {MAQUINAS[ejecutar]}: {error}") from None
    cifrado = Path(r["resultados"]) / "soltados.zip"
    if not cifrado.is_file():
        return [], f"; ejecutado en {MAQUINAS[ejecutar]} ({r['estado']}{': ' + r['motivo'] if r.get('motivo') else ''}), sin nada soltado que recoger", {}
    piezas, rutas = [], {}
    try:
        with pyzipper.AESZipFile(cifrado) as z:
            z.setpassword(CLAVE_SOLTADOS)
            for i, info in enumerate(z.infolist()[:TOPE_SOLTADOS], 1):
                if info.is_dir() or info.file_size > TOPE_SOLTADO:
                    continue
                contenido = z.read(info)
                nombre = "".join(c for c in PureWindowsPath(info.filename.replace("/", "\\")).name if c.isprintable()) or "sin-nombre"
                if contenido[:2] == b"MZ":
                    piezas.append((f"soltado-{i}-{nombre}", contenido))
                    # La ruta en la máquina aislada, sin la unidad (la escribió la muestra: solo se enseña, recortada y sin caracteres de control)
                    rutas[f"soltado-{i}-{nombre}"] = "".join(c for c in info.filename.replace("/", "\\") if c.isprintable())[:200]
    except (pyzipper.BadZipFile, RuntimeError, OSError, EOFError, ValueError) as error:
        raise ErrorRecomposicion(f"no se pudo leer lo que soltó en {MAQUINAS[ejecutar]}: {error}") from None
    finally:
        cifrado.unlink(missing_ok=True)
    nota = f"; ejecutado en {MAQUINAS[ejecutar]}{f' (instalador {tipo}, en silencio)' if tipo else ''}: {len(piezas)} ejecutables soltados"
    _SOLTADO_ANTES.update(llave=llave, piezas=piezas, nota=nota, rutas=rutas)  # ponytail: solo el último, en memoria; basta para «proponer y luego recomponer»
    return piezas, nota, rutas


def _zip(ruta, clave, pila):
    """El zip de la entrada, abierto en pila, y sus ficheros; con los mismos mensajes que el análisis para el zip roto y la bomba zip."""
    try:
        z, infos = identificacion.abrir_zip(ruta, clave)
    except pyzipper.BadZipFile:
        raise ErrorRecomposicion("el fichero no es un zip válido o está roto") from None
    except identificacion.ZipBomba as error:
        raise ErrorRecomposicion(str(error)) from None
    pila.enter_context(z)
    return z, infos


def _miembro(z, info):
    """identificacion.leer_miembro con los mensajes del análisis: pyzipper da RuntimeError con la contraseña mala, y BadZipFile con un fichero roto."""
    try:
        return identificacion.leer_miembro(z, info)
    except RuntimeError:
        raise ErrorRecomposicion("contraseña incorrecta") from None
    except pyzipper.BadZipFile as error:
        raise ErrorRecomposicion(f"el zip está roto: {error}") from None


def _piezas(ruta, clave, abrir, ejecutar, clave_contenedor, avisar, pila):
    """Los componentes de una entrada para medirlos de uno en uno: ([(nombre, cargar)], nota del envoltorio, rutas de lo soltado, si se quitan los repetidos), con
    cargar() → bytes o identificacion.Grande; los nombres se saben antes de leer ninguno. Lo que tiene que seguir abierto mientras se leen (el zip, la carpeta de lo
    que sacó 7-Zip) va a pila. Con abrir, el primero es el envoltorio. ErrorRecomposicion (o AbrirNoAplica, ContenedorCifrado) si no se puede."""
    if not abrir:
        if clave is None and ruta.is_dir():
            # Una carpeta (2026-11-24: un juego instalado): cada fichero es un componente, como en un zip; sin seguir enlaces ni uniones
            return [(dentro, lambda f=fichero: identificacion.cargar(f)) for dentro, fichero in identificacion.ficheros_carpeta(ruta)], "", {}, False
        if clave is None:
            # ponytail: un zip sin contraseña se trata como un fichero suelto, como en el resto de remAny (--clave es obligatoria para abrir paquetes).
            # Tampoco se abren los instaladores autoextraíbles (NSIS, Inno): sin --abrir son un solo componente
            return [(ruta.name, lambda: identificacion.cargar(ruta))], "", {}, False
        z, infos = _zip(ruta, clave, pila)
        return [(info.filename, lambda info=info: _miembro(z, info)) for info in infos], "", {}, False
    if clave is None:
        if ruta.is_dir():
            raise AbrirNoAplica("--abrir es para un fichero (un ejecutable, un instalador o un contenedor): de una carpeta ya se recompone cada fichero por separado",
                                "es una carpeta: cada fichero ya se recompone por separado")
        nombre_entrada, entero = ruta.name, identificacion.cargar(ruta)
    else:
        # Con --clave, el ejecutable es el único fichero de un zip cifrado (como llegan las muestras): se abre en memoria y nunca toca el disco en claro
        z, infos = _zip(ruta, clave, pila)
        if len(infos) != 1:
            raise AbrirNoAplica(f"con --clave, --abrir necesita un zip con un solo fichero (el ejecutable); este lleva {len(infos)}",
                                f"el zip lleva {len(infos)} ficheros, y se abre un ejecutable cada vez")
        nombre_entrada, entero = infos[0].filename, _miembro(z, infos[0])
    envoltorio = (nombre_entrada, lambda: entero)
    # Un contenedor (ISO, IMG, 7z, RAR...: no es un ejecutable) se abre entero con 7-Zip y cada fichero de dentro se recompone por separado (ejecutables,
    # documentos, accesos directos, datos); el contenedor, el envoltorio, no se conserva
    if not ejecutar:
        try:
            contenedor = pila.enter_context(instaladores.contenedor(entero, nombre_entrada, clave_contenedor))
        except instaladores.ContenedorCifrado as error:
            raise ContenedorCifrado(str(error)) from None
        except instaladores.ErrorInstalador as error:
            raise ErrorRecomposicion(str(error)) from None
        if contenedor and contenedor[1]:
            tipo, ficheros, bloqueados = contenedor
            nota = f"; contenedor {tipo} abierto con 7-Zip: {len(ficheros)} {'fichero' if len(ficheros) == 1 else 'ficheros'}" + (
                f" ({len(bloqueados)} más los bloqueó Defender al sacarlos)" if bloqueados else "")
            return [envoltorio] + [(dentro, cargar) for dentro, cargar, _ in ficheros], nota, {}, False
    # Lo que va a la vista, en base64 o cifrado dentro de sus bytes (en uno que no cabe en memoria no se busca)
    grande = isinstance(entero, identificacion.Grande)
    dentro = [] if grande else incrustados.buscar(entero)
    codificados = [] if grande else incrustados.codificados(entero) + incrustados.cifrados(entero)
    soltados, nota_soltados, rutas_soltados = _soltados(ruta, clave, ejecutar, avisar, entero) if ejecutar else ([], "", {})
    # Un instalador (NSIS, Inno Setup, MSI, autoextraíble de 7-Zip o WinRAR, cabinet): lo que instala va comprimido y no se ve a la vista. Si se reconoce pero no se
    # puede abrir, se sigue con lo que se vea a la vista, y el motivo del envoltorio lo cuenta
    nota_envoltorio, instalado = "", []
    try:
        instalador = pila.enter_context(instaladores.instalador(entero, nombre_entrada))
    except instaladores.ErrorInstalador as error:
        instalador, nota_envoltorio = None, f"; no se pudo abrir como instalador: {error}"
        if not dentro and not codificados and not ejecutar:
            raise ErrorRecomposicion(str(error)) from None
    # Sin ejecutables no cuenta como instalador: p. ej. un lanzador con un zip de scripts pegado (el remany.exe de pip)
    if instalador and any(es_pe for _, _, es_pe in instalador[1]):
        tipo, ficheros, bloqueados = instalador
        ejecutables = sum(es_pe for _, _, es_pe in ficheros)
        con = "" if tipo == "zip" else f" con {instaladores.inno_con(tipo.split()[2])}" if tipo.startswith("Inno Setup") else " con 7-Zip"
        # Desde el 2026-11-24 se queda TODO lo que instala, no solo los ejecutables: de un juego, sus datos (con «Solo lo verificado» se van igual: no llevan firma)
        nota_envoltorio = f"; instalador {tipo} abierto{con}: {ejecutables} {'ejecutable' if ejecutables == 1 else 'ejecutables'}" + (
            f" y {len(ficheros) - ejecutables} {'fichero' if len(ficheros) - ejecutables == 1 else 'ficheros'} más" if len(ficheros) > ejecutables else "") + (
            f" ({len(bloqueados)} más los bloqueó Defender al sacarlos)" if bloqueados else "")
        instalado = [(dentro_, cargar) for dentro_, cargar, _ in ficheros]
    a_la_vista = [(nombre, lambda inicio=inicio, fin=fin: entero[inicio:fin]) for nombre, inicio, fin in dentro] + [
        (nombre, lambda contenido=contenido: contenido) for nombre, contenido in codificados + soltados]
    nota_envoltorio += nota_soltados
    if instalado or a_la_vista:
        # Lo que instala y lo que va a la vista o en base64, juntos: un instalador puede llevar algo pegado detrás (un autoextraíble de malware con el programa
        # legítimo pegado: visto con evaluar_recomposicion.py). El mismo contenido por dos caminos sale una sola vez (al medirlo)
        return [envoltorio] + instalado + a_la_vista, nota_envoltorio, rutas_soltados, True
    if ejecutar:  # ejecutado y sin nada que soltara (o solo copias de Windows): solo el envoltorio, que se mide y se quita; sale NO RECUPERABLE con el porqué
        return [envoltorio], nota_envoltorio, rutas_soltados, False
    raise AbrirNoAplica("no se ve ningún ejecutable dentro de este fichero: o no es un ejecutable de Windows, o lo que lleva va comprimido o cifrado "
                        "(los instaladores Inno Setup necesitan innoextract e innounp, que baja «remany actualiza», y los demás 7-Zip instalado)",
                        "no se ve ningún ejecutable dentro (o no es un ejecutable, o lo que lleva va comprimido o cifrado)")


def _medir(ruta, clave, quitar, sin_red, avisar=None, abrir=False, solo_verificados=False, ejecutar=None, clave_contenedor=None, guardar=None):
    """El informe de recomposición de una entrada. avisar({"fase": ...}), si se da, cuenta el progreso. abrir, solo_verificados y clave_contenedor: ver recomponer.
    Los componentes se miden de uno en uno, sin tenerlos todos en memoria (2026-11-24); guardar(nombre, bytes o identificacion.Grande), si se da, recibe cada uno
    que se queda en cuanto está medido (recomponer lo escribe así en su zip de espera)."""
    ruta = Path(ruta).absolute()  # para que las rutas que se imprimen y van al manifiesto no dependan de la carpeta de trabajo
    suelto = clave is None and not abrir and not ruta.is_dir()
    with contextlib.ExitStack() as pila:
        piezas, nota_envoltorio, rutas_soltados, sin_repetidos = _piezas(ruta, clave, abrir, ejecutar, clave_contenedor, avisar, pila)
        nombres = [nombre for nombre, _ in piezas]
        for nombre in quitar:
            if nombre not in nombres:
                raise ErrorRecomposicion(f"--quitar {nombre!r}: no hay ningún componente con ese nombre; los que hay son: {', '.join(map(repr, nombres)) or 'ninguno'}")
        if avisar:
            avisar({"fase": "midiendo", "componentes": len(piezas)})
        # Un documento sin macros cambia de extensión: si en el paquete ya había otro fichero con ese nombre, el desarmado lleva «-sin-macros» para no taparlo
        ocupados, vistos, fichas = set(nombres), set(), []
        magika = Magika()
        for i, (nombre, cargar) in enumerate(piezas):
            if herramientas.cortado():  # cerrar la ventana a mitad de una recomposición: no se sigue midiendo ni se escribe nada
                raise ErrorRecomposicion("remAny se está cerrando")
            if avisar and len(piezas) > 1:
                avisar({"fase": "midiendo", "componentes": len(piezas), "hecho": i})
            try:
                antes = cargar()
            except OSError as error:  # Defender lo borró entre que se sacó y se leyó, o el fichero de la carpeta está en uso
                fichas.append(_ficha_sin_leer(nombre, f"no se pudo leer ({error.strerror or error}): no se conserva"))
                continue
            if sin_repetidos and i > 0 and not isinstance(antes, identificacion.Grande):
                huella = hashlib.sha256(antes).digest()
                if huella in vistos:
                    continue
                vistos.add(huella)
            if abrir and i == 0:  # el envoltorio: se mide como los demás (sus evidencias cuentan qué es) pero nunca se conserva
                decision, final, motivo, queda_como = "quitado", antes, ENVOLTORIO + nota_envoltorio, nombre
            elif isinstance(antes, identificacion.Grande):  # no cabe en memoria: ni se desarma ni se recorta; se mira su huella (y Defender y YARA si está en el disco)
                decision, final, queda_como = ("quitado" if nombre in quitar else "conservado"), antes, nombre
                motivo = "lo quitaste tú" if nombre in quitar else f"no cabe en memoria ({antes.tamano / 1024 ** 3:.1f} GB): solo se comprobó su huella" + (
                    ", Defender y YARA" if antes.ruta else "")
            else:
                decision, final, motivo, queda_como = _decidir(nombre, antes, nombre in quitar)
            while queda_como != nombre and queda_como in ocupados:
                base, punto, extension = queda_como.rpartition(".")
                queda_como = f"{base}-sin-macros{punto}{extension}"
            ocupados.add(queda_como)
            # En un paquete grande (un juego), lo que no se ejecuta solo (texturas, sonido...) se mide por su huella y YARA (analisis.informe_de); uno pequeño, entero
            informe = analisis.informe_de(queda_como, final, sin_red, partes=PARTES, magika=magika, paquete=len(piezas) > identificacion.A_FONDO_TODO)
            ficha = _ficha(nombre, antes, decision, final, motivo, queda_como, informe)
            ficha["codigo"], ficha["desconocido"] = _codigo(queda_como, final, magika)
            if ejecutar and ficha["nombre"] in rutas_soltados:  # rama B: dónde lo escribió la muestra
                ficha["motivo"] += f"; soltado en C:\\{rutas_soltados[ficha['nombre']]}"
            # Rama B: de lo soltado, lo que es del propio Windows no es un programa que llevara la muestra, aunque sea íntegro: lo verificado SOLO por un catálogo de
            # Windows (lo escribe el sistema mientras corre la muestra: 2026-11-22, dos DLL junto al python.exe del dropper de prueba) y lo firmado como «Microsoft
            # Windows», el certificado del sistema operativo (un CoinMiner trae DLL de Windows de otra compilación para cargar las suyas en su lugar). Los programas de
            # Microsoft que no son Windows firman como «Microsoft Corporation» y siguen saliendo
            firma = ficha["firma"] or {}
            if ejecutar and ficha["nombre"].startswith("soltado-") and ficha["verificado"] and (
                    firma.get("tipo") == "en un catálogo de Windows" or (firma.get("firmante") or "").startswith("CN=Microsoft Windows,")):
                ficha.update(decision="quitado", verificado=False, nombre_despues=None, sha256_despues=None, bytes_despues=None,
                             motivo=f"componente de Windows ({'verificado solo por un catálogo de Windows' if firma.get('tipo') == 'en un catálogo de Windows' else 'firmado como «Microsoft Windows»'}): "
                                    "lo escribió el sistema o la muestra lo trae para usarlo, pero no es un programa recuperado" + ficha["motivo"][ficha["motivo"].find("; soltado en"):] * ("; soltado en" in ficha["motivo"]))
            # Lo que no se puede verificar se va, lo haya nombrado el usuario o no: lo que sale es solo lo que firmó su fabricante
            if solo_verificados and ficha["decision"] != "quitado" and not ficha["verificado"]:
                ficha.update(decision="quitado", motivo=SIN_VERIFICAR_FUERA, nombre_despues=None, sha256_despues=None, bytes_despues=None)
            fichas.append(ficha)
            if guardar and ficha["decision"] != "quitado":
                guardar(queda_como, final)
    # Con malware en el paquete (CON_MALWARE_FUERA), también se va lo que no está verificado y es código o tiene evidencias, aunque ya estuviera en el zip de
    # espera (recomponer escribe solo lo que se queda): aquí, porque lo que lo delata puede ser el último fichero de una carpeta
    con_malware = None if suelto else next(((f["nombre"], e) for f in fichas if (e := _malware(f["evidencias"]))), None)
    if con_malware:
        fuera = [f for f in fichas if f["decision"] != "quitado" and not f["verificado"] and (f.get("codigo") or f.get("desconocido") or f["evidencias"])]
        for f in fuera:
            f.update(decision="quitado", motivo=CON_MALWARE_DESCONOCIDO if f.get("desconocido") and not f.get("codigo") else CON_MALWARE_FUERA, nombre_despues=None,
                     sha256_despues=None, bytes_despues=None)
        quedan = [f for f in fichas if f["decision"] != "quitado"]
        verificados, datos = sum(f["verificado"] for f in quedan), sum(not f["verificado"] for f in quedan)
        partes = ([f"{verificados} {'fichero verificado' if verificados == 1 else 'ficheros verificados'} por la firma de su fabricante"] if verificados else []) + (
            [f"{datos} {'fichero' if datos == 1 else 'ficheros'} de datos de formatos conocidos que no se ejecutan solos (imágenes, sonido, textos...)"] if datos else [])
        con_malware = (f"El paquete lleva malware ({con_malware[0]}: {con_malware[1]}). Se va todo lo que no está firmado por su fabricante y se ejecuta, lleva código "
                       f"o no es de ningún formato conocido (como una carga cifrada): {len(fuera)} {'fichero' if len(fuera) == 1 else 'ficheros'}. "
                       + (f"Se {'queda' if verificados + datos == 1 else 'quedan'} {' y '.join(partes)}." if partes else "No se queda nada.")
                       + (" Un juego sin sus ejecutables no arrancará." if partes and fuera else ""))
    estado, no_escrito = _estado(fichas, suelto)
    if ruta.is_dir():
        sha_entrada = None  # una carpeta no tiene huella: la tiene cada fichero
    else:
        with ruta.open("rb") as f:
            sha_entrada = hashlib.file_digest(f, "sha256").hexdigest()
    resultado = {
        "entrada": {"nombre": ruta.name, "sha256": sha_entrada},
        "fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "estado": estado,
        "componentes": fichas,
        # remAny propone, no quita: solo sale lo que el usuario nombre con --quitar (en un fichero suelto no hay nada que proponer)
        "propuesta": [] if suelto else [f["nombre"] for f in fichas if (f["evidencias"] or (f["sospechas"] and not f["verificado"])) and f["decision"] != "quitado"],
        "salidas": [],
        "no_escrito": no_escrito,
        "nota": NOTA,
        "aviso": AVISO_SIN_RED if sin_red and estado == "VERIFICADO" else None,
        "con_malware": con_malware,  # el texto de CON_MALWARE_FUERA, o None
    }
    if avisar:
        avisar({"fase": "medido", "estado": estado})
    return resultado


def _ficha_sin_leer(nombre, motivo):
    """La ficha de un componente que no se pudo leer: fuera, con su motivo."""
    return {"nombre": nombre, "programa": "", "nombre_despues": None, "sha256_antes": None, "sha256_despues": None, "bytes_antes": None, "bytes_despues": None,
            "decision": "quitado", "motivo": motivo, "evidencias": [], "sospechas": [], "sin_comprobar": [], "firma": None, "verificado": False}


def propuesta(ruta, clave, sin_red, abrir=False, ejecutar=None, avisar=None, solo_verificados=False, clave_contenedor=None):
    """El informe de recomposición de una entrada sin escribir nada: qué componentes propone quitar y en qué estado quedaría. ErrorRecomposicion si no se puede.
    solo_verificados: como en recomponer; lo que esa opción quitará sale ya como quitado, para que la propuesta diga lo mismo que luego se escribe (la ventana
    proponía «se arregla sin perder nada» con un PDF y al escribir lo quitaba entero, 2026-11-23)."""
    resultado = _medir(ruta, clave, [], sin_red, avisar, abrir=abrir or bool(ejecutar), solo_verificados=solo_verificados, ejecutar=ejecutar,
                       clave_contenedor=clave_contenedor)
    propuestos = set(resultado["propuesta"])
    if propuestos:
        for ficha in resultado["componentes"]:
            if ficha["nombre"] in propuestos:
                ficha["decision"] = "quitado"
                ficha["sha256_despues"] = ficha["bytes_despues"] = None
        resultado["estado"], resultado["no_escrito"] = _estado(resultado["componentes"], clave is None and not abrir and not Path(ruta).is_dir())
        resultado["aviso"] = AVISO_SIN_RED if sin_red and resultado["estado"] == "VERIFICADO" else None
    return resultado


def recomponer(ruta, clave, quitar, sin_red, avisar=None, abrir=False, solo_verificados=False, carpeta=None, ejecutar=None, clave_contenedor=None):
    """Recompone un fichero, un zip (con su clave) o una carpeta: recorta la zona de firma de los PE, quita las macros de los documentos de Office y quita los
    componentes que se nombren en `quitar`.

    abrir: el fichero es un ejecutable y se recompone como el paquete de los ejecutables que lleva dentro a la vista (él mismo, el envoltorio, no se conserva).
    solo_verificados: de lo que quedaría, se va también todo lo que no esté verificado por la firma de su fabricante.
    carpeta: dónde se escribe la copia y su manifiesto (None: junto a la entrada; la ventana propone el Escritorio).
    ejecutar: rama B, «sandbox» o «vm»: además de abrirlo, se ejecuta en esa máquina aislada y lo que suelte se mide como una pieza más (implica abrir).
    clave_contenedor: con abrir, la contraseña de un 7z o RAR cifrado con la suya propia (la que manda el atacante aparte); no va al manifiesto.
    Devuelve un dict con todo para imprimir y para el manifiesto (es también el contenido del .json). ErrorRecomposicion si no se puede.
    avisar({"fase": ...}), si se da, cuenta el progreso; herramientas.cortar() (cerrar la ventana) para antes de escribir.

    Sin topes (2026-11-24): lo que se queda va, en cuanto se mide, a un zip de espera cifrado con una clave al azar en una carpeta temporal (nunca en claro ni todo en
    memoria), y la salida se copia de él por trozos. Si no se puede escribir en el disco (la puerta de Defender), se mide igual y no se escribe nada.
    """
    puerta = estatico._puerta()  # escribir en el disco es lo que haría que Windows lo enviase a Microsoft con el envío automático activado
    with contextlib.ExitStack() as pila:
        espera = None
        if not puerta:
            temporal = Path(pila.enter_context(tempfile.TemporaryDirectory(prefix="remany-recompone-", ignore_cleanup_errors=True)))
            clave_espera = secrets.token_hex(16).encode()
            espera = pila.enter_context(pyzipper.AESZipFile(temporal / "espera.zip", "w", compression=pyzipper.ZIP_STORED, encryption=pyzipper.WZ_AES))
            espera.setpassword(clave_espera)

        def guardar(nombre, datos):
            if isinstance(datos, identificacion.Grande):
                with datos.abrir() as origen, espera.open(nombre, "w", force_zip64=True) as destino:
                    shutil.copyfileobj(origen, destino, 1024 * 1024)
            else:
                espera.writestr(nombre, datos)
        resultado = _medir(ruta, clave, quitar, sin_red, avisar, abrir or bool(ejecutar), solo_verificados, ejecutar, clave_contenedor,
                           guardar if espera is not None else None)
        if resultado["estado"] in ("VERIFICADO", "SIN VERIFICAR"):
            if herramientas.cortado():
                raise ErrorRecomposicion("remAny se está cerrando")
            if puerta:
                resultado["no_escrito"] = estatico.motivo_puerta(puerta)
            else:
                if avisar:
                    avisar({"fase": "escribiendo"})
                espera.close()
                with pyzipper.AESZipFile(temporal / "espera.zip") as leida:
                    leida.setpassword(clave_espera)
                    _escribir(Path(ruta).absolute(), clave, clave is None and not abrir and not Path(ruta).is_dir(), resultado["estado"] == "VERIFICADO", leida, resultado,
                              carpeta)
    if avisar:
        avisar({"fase": "fin"})
    return resultado
