"""Recomposición (experimental, rama A: sin red obligatoria y determinista): una copia de un fichero o zip sin lo malicioso.

Es un paso aparte del análisis, solo se ejecuta cuando el usuario lo pide, y nunca cambia el veredicto del análisis.
Hace cuatro cosas: quitar componentes enteros de un zip (solo los que el usuario nombra), recortar la zona de firma de un PE
cuando lleva bytes que no son del certificado, quitar las macros de un documento de Office moderno (documentos.desarmar) y, si se pide
(abrir), tratar un ejecutable como el paquete de los ejecutables que lleva dentro a la vista (incrustados.buscar).
Las evidencias salen del motor común (analisis), medidas sobre los bytes que se quedan.
"""
import hashlib
import io
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

import pefile
import pyzipper

from remany import analisis, documentos, estatico, herramientas, incrustados, instaladores, listas, pdf, veredicto

SEGURIDAD = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
NOTA = "la recomposición no cambia el veredicto del análisis"
# El motivo de lo que quita --solo-verificados (en la ventana, «Solo lo verificado»): sin malware a la vista, pero sin la firma de su fabricante que lo garantice
SIN_VERIFICAR_FUERA = "no está verificado por la firma de su fabricante: fuera por --solo-verificados («Solo lo verificado»)"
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


def _informes(medidos, sin_red):
    """Un informe del motor común (analisis.analizar) por cada (nombre, bytes) de `medidos`, en el mismo orden, con solo las partes de PARTES.

    El motor lee ficheros y miembros de zip, no bytes sueltos: se le da un zip en memoria y sin cifrar. Nada de la muestra toca el disco
    salvo la copia temporal que el propio motor escribe tras pasar la puerta de Defender (estatico.copia_temporal).
    """
    memoria = io.BytesIO()
    with pyzipper.AESZipFile(memoria, "w") as z:
        for nombre, datos in medidos:
            z.writestr(nombre, datos)
    return analisis.analizar(memoria, "", sin_red, partes=PARTES)  # clave vacía: el zip no está cifrado


def _evidencias(nombre, informe):
    """([evidencias], [lo que no se pudo comprobar]) del informe del motor común de unos bytes. Evidencia = un servicio o regla dice que es malo."""
    e = informe["estatico"]
    evidencias, sin_comprobar = [], []
    # EMBER2024 y capa NO deciden a propósito: EMBER solo da «sospechoso» (no es una prueba; veredicto.EMBER_UMBRAL) y una capacidad (capa) no es una prueba de que sea malicioso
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
    elif antivirus["estado"] != "sin amenazas":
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
    sha_antes = sha_final if final is antes else hashlib.sha256(antes).hexdigest()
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
        "bytes_antes": len(antes),
        "bytes_despues": None if quitado else len(final),
        "decision": decision,
        "motivo": motivo,
        "evidencias": evidencias,
        "sospechas": sospechas,
        "sin_comprobar": sin_comprobar,
        "firma": firma,
        "verificado": verificado,
    }


def _escribir(ruta, clave, suelto, verificado, finales, resultado, carpeta=None):
    """Escribe el manifiesto y la salida en `carpeta` (None: junto a la entrada). Nunca sobrescribe: si ya hay una copia de antes, la nueva lleva un número
    (<nombre>-recompuesto-2...; recomponer dos veces el mismo fichero daba error, 2026-11-23). Si aun así aparece entre medias, error ("x": crear o fallar)."""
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
    if suelto and verificado:
        with open(salida, "xb") as f:
            f.write(finales[0][1])
    else:
        cifrado = not verificado  # un zip verificado sale sin cifrar
        with pyzipper.AESZipFile(salida, "x", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES if cifrado else None) as z:
            if cifrado:
                z.setpassword((clave or CLAVE_POR_DEFECTO).encode())
            for nombre, datos in finales:
                z.writestr(nombre, datos)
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


def _medir(ruta, clave, quitar, sin_red, avisar=None, abrir=False, solo_verificados=False, ejecutar=None, clave_contenedor=None):
    """El informe de recomposición de una entrada, sin escribir nada. avisar({"fase": ...}), si se da, cuenta el progreso. abrir, solo_verificados y
    clave_contenedor: ver recomponer."""
    ruta = Path(ruta).absolute()  # para que las rutas que se imprimen y van al manifiesto no dependan de la carpeta de trabajo
    suelto = clave is None and not abrir
    nota_envoltorio, rutas_soltados = "", {}
    if abrir:
        if clave is None:
            nombre_entrada, entero = ruta.name, ruta.read_bytes()
        else:
            # Con --clave, el ejecutable es el único fichero de un zip cifrado (como llegan las muestras): se abre en memoria y nunca toca el disco en claro
            try:
                contenido = analisis.miembros(ruta, clave)
            except analisis.ErrorAnalisis as error:
                raise ErrorRecomposicion(str(error)) from None
            if len(contenido) != 1:
                raise AbrirNoAplica(f"con --clave, --abrir necesita un zip con un solo fichero (el ejecutable); este lleva {len(contenido)}",
                                    f"el zip lleva {len(contenido)} ficheros, y se abre un ejecutable cada vez")
            nombre_entrada, entero = contenido[0]
        # Un contenedor (ISO, IMG, 7z, RAR...: no es un ejecutable) se abre entero con 7-Zip y cada fichero de dentro se recompone por separado (ejecutables,
        # documentos, accesos directos); el contenedor, el envoltorio, no se conserva
        try:
            contenedor = instaladores.abrir_contenedor(entero, nombre_entrada, clave_contenedor) if not ejecutar else None
        except instaladores.ContenedorCifrado as error:
            raise ContenedorCifrado(str(error)) from None
        except instaladores.ErrorInstalador as error:
            raise ErrorRecomposicion(str(error)) from None
        if contenedor and contenedor[1]:
            tipo, ficheros, bloqueados = contenedor
            piezas = [(nombre_entrada, entero)] + ficheros
            nota_envoltorio = f"; contenedor {tipo} abierto con 7-Zip: {len(ficheros)} {'fichero' if len(ficheros) == 1 else 'ficheros'}" + (
                f" ({len(bloqueados)} más los bloqueó Defender al sacarlos)" if bloqueados else "")
        else:
            dentro, codificados = incrustados.buscar(entero), incrustados.codificados(entero) + incrustados.cifrados(entero)
            soltados, nota_soltados, rutas_soltados = _soltados(ruta, clave, ejecutar, avisar, entero) if ejecutar else ([], "", {})
            # Un instalador (NSIS, autoextraíble de 7-Zip o WinRAR, cabinet) se abre con 7-Zip: lo que instala va comprimido y no se ve a la vista.
            # Si 7-Zip lo reconoce pero no puede abrirlo, se sigue con lo que se vea a la vista, y el motivo del envoltorio lo cuenta
            try:
                instalador = instaladores.abrir(entero, nombre_entrada)
            except instaladores.ErrorInstalador as error:
                instalador, nota_envoltorio = None, f"; no se pudo abrir como instalador: {error}"
                if not dentro and not codificados and not ejecutar:
                    raise ErrorRecomposicion(str(error)) from None
            if instalador and instalador[1]:  # sin ejecutables no cuenta como instalador: p. ej. un lanzador con un zip de scripts pegado (el remany.exe de pip)
                tipo, ejecutables, resto = instalador
                con = "" if tipo == "zip" else f" con {instaladores.inno_con(tipo.split()[2])}" if tipo.startswith("Inno Setup") else " con 7-Zip"
                nota_envoltorio = f"; instalador {tipo} abierto{con}: {len(ejecutables)} {'ejecutable' if len(ejecutables) == 1 else 'ejecutables'}" + (
                    (f" y 1 fichero más que no es un ejecutable y no se conserva" if len(resto) == 1 else
                     f" y {len(resto)} ficheros más que no son ejecutables y no se conservan") if resto else "")
                # El primero es el propio fichero, el envoltorio: se mide como los demás (sus evidencias cuentan qué es) pero nunca se conserva
            a_la_vista = [(nombre, entero[inicio:fin]) for nombre, inicio, fin in dentro] + codificados + soltados
            nota_envoltorio += nota_soltados
            if instalador and instalador[1] or a_la_vista:
                # Lo que instala y lo que va a la vista o en base64, juntos: un instalador puede llevar algo pegado detrás (un autoextraíble de malware con el
                # programa legítimo pegado: visto con evaluar_recomposicion.py). El mismo contenido por dos caminos sale una sola vez
                vistos, unicos = set(), []
                for nombre, contenido in (instalador[1] if instalador and instalador[1] else []) + a_la_vista:
                    huella = hashlib.sha256(contenido).digest()
                    if huella not in vistos:
                        vistos.add(huella)
                        unicos.append((nombre, contenido))
                piezas = [(nombre_entrada, entero)] + unicos
            elif ejecutar:  # ejecutado y sin nada que soltara (o solo copias de Windows): solo el envoltorio, que se mide y se quita; sale NO RECUPERABLE con el porqué
                piezas = [(nombre_entrada, entero)]
            else:
                raise AbrirNoAplica("no se ve ningún ejecutable dentro de este fichero: o no es un ejecutable de Windows, o lo que lleva va comprimido o cifrado "
                                         "(los instaladores Inno Setup necesitan innoextract e innounp, que baja «remany actualiza», y los demás 7-Zip instalado)",
                                    "no se ve ningún ejecutable dentro (o no es un ejecutable, o lo que lleva va comprimido o cifrado)")
    elif suelto:
        # ponytail: un zip sin contraseña se trata como un fichero suelto, como en el resto de remAny (--clave es obligatoria para abrir paquetes).
        # Tampoco se abren los instaladores autoextraíbles (NSIS, Inno): en v1 son un solo componente. Y el fichero entero va a memoria, como en «estatico»
        piezas = [(ruta.name, ruta.read_bytes())]
    else:
        try:
            piezas = analisis.miembros(ruta, clave)  # los mismos mensajes que el análisis para la contraseña mala y el zip roto
        except analisis.ErrorAnalisis as error:
            raise ErrorRecomposicion(str(error)) from None
    nombres = [nombre for nombre, _ in piezas]
    for nombre in quitar:
        if nombre not in nombres:
            raise ErrorRecomposicion(f"--quitar {nombre!r}: no hay ningún componente con ese nombre; los que hay son: {', '.join(map(repr, nombres)) or 'ninguno'}")
    if avisar:
        avisar({"fase": "midiendo", "componentes": len(piezas)})

    # (nombre, antes, decisión, bytes que se quedan, motivo, nombre con el que se quedan); todo se mide sobre los bytes finales, ya recortados o desarmados,
    # en una sola pasada del motor
    decididos = [(nombre, antes, *(("quitado", antes, ENVOLTORIO + nota_envoltorio, nombre) if abrir and i == 0 else _decidir(nombre, antes, nombre in quitar)))
                 for i, (nombre, antes) in enumerate(piezas)]
    # Un documento sin macros cambia de extensión: si en el zip ya había otro fichero con ese nombre, el desarmado lleva «-sin-macros» para no taparlo
    ocupados = set(nombres)
    for i, (nombre, antes, decision, final, motivo, queda_como) in enumerate(decididos):
        while queda_como != nombre and queda_como in ocupados:
            base, punto, extension = queda_como.rpartition(".")
            queda_como = f"{base}-sin-macros{punto}{extension}"
        ocupados.add(queda_como)
        decididos[i] = (nombre, antes, decision, final, motivo, queda_como)
    if herramientas.cortado():  # cerrar la ventana a mitad de una recomposición: no se sigue midiendo ni se escribe nada
        raise ErrorRecomposicion("remAny se está cerrando")
    informes = _informes([(queda_como, final) for _, _, _, final, _, queda_como in decididos], sin_red)
    fichas = [_ficha(*decidido, informe) for decidido, informe in zip(decididos, informes, strict=True)]
    for ficha in fichas:  # rama B: dónde lo escribió la muestra
        if ejecutar and ficha["nombre"] in rutas_soltados:
            ficha["motivo"] += f"; soltado en C:\\{rutas_soltados[ficha['nombre']]}"
    # Rama B: de lo soltado, lo que es del propio Windows no es un programa que llevara la muestra, aunque sea íntegro: lo verificado SOLO por un catálogo de
    # Windows (lo escribe el sistema mientras corre la muestra: 2026-11-22, dos DLL junto al python.exe del dropper de prueba) y lo firmado como «Microsoft
    # Windows», el certificado del sistema operativo (un CoinMiner trae DLL de Windows de otra compilación para cargar las suyas en su lugar). Los programas de
    # Microsoft que no son Windows firman como «Microsoft Corporation» y siguen saliendo
    for ficha in fichas:
        firma = ficha["firma"] or {}
        if ejecutar and ficha["nombre"].startswith("soltado-") and ficha["verificado"] and (
                firma.get("tipo") == "en un catálogo de Windows" or (firma.get("firmante") or "").startswith("CN=Microsoft Windows,")):
            ficha.update(decision="quitado", verificado=False, nombre_despues=None, sha256_despues=None, bytes_despues=None,
                         motivo=f"componente de Windows ({'verificado solo por un catálogo de Windows' if firma.get('tipo') == 'en un catálogo de Windows' else 'firmado como «Microsoft Windows»'}): "
                                "lo escribió el sistema o la muestra lo trae para usarlo, pero no es un programa recuperado" + ficha["motivo"][ficha["motivo"].find("; soltado en"):] * ("; soltado en" in ficha["motivo"]))
    if solo_verificados:  # lo que no se puede verificar se va, lo haya nombrado el usuario o no: lo que sale es solo lo que firmó su fabricante
        for ficha in fichas:
            if ficha["decision"] != "quitado" and not ficha["verificado"]:
                ficha.update(decision="quitado", motivo=SIN_VERIFICAR_FUERA, nombre_despues=None, sha256_despues=None, bytes_despues=None)
    # finales: (nombre, bytes) de lo que queda
    finales = [(queda_como, final) for (_, _, _, final, _, queda_como), ficha in zip(decididos, fichas) if ficha["decision"] != "quitado"]

    estado, no_escrito = _estado(fichas, suelto)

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
    }
    if avisar:
        avisar({"fase": "medido", "estado": estado})
    resultado["_finales"] = finales  # privado: los bytes que se quedan, para que recomponer escriba sin volver a medir; propuesta lo quita
    return resultado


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
        resultado["estado"], resultado["no_escrito"] = _estado(resultado["componentes"], clave is None and not abrir)
        resultado["aviso"] = AVISO_SIN_RED if sin_red and resultado["estado"] == "VERIFICADO" else None
    resultado.pop("_finales", None)
    return resultado


def recomponer(ruta, clave, quitar, sin_red, avisar=None, abrir=False, solo_verificados=False, carpeta=None, ejecutar=None, clave_contenedor=None):
    """Recompone un fichero (o un zip, con su clave): recorta la zona de firma de los PE, quita las macros de los documentos de Office y quita los componentes
    que se nombren en `quitar`.

    abrir: el fichero es un ejecutable y se recompone como el paquete de los ejecutables que lleva dentro a la vista (él mismo, el envoltorio, no se conserva).
    solo_verificados: de lo que quedaría, se va también todo lo que no esté verificado por la firma de su fabricante.
    carpeta: dónde se escribe la copia y su manifiesto (None: junto a la entrada; la ventana propone el Escritorio).
    ejecutar: rama B, «sandbox» o «vm»: además de abrirlo, se ejecuta en esa máquina aislada y lo que suelte se mide como una pieza más (implica abrir).
    clave_contenedor: con abrir, la contraseña de un 7z o RAR cifrado con la suya propia (la que manda el atacante aparte); no va al manifiesto.
    Devuelve un dict con todo para imprimir y para el manifiesto (es también el contenido del .json). ErrorRecomposicion si no se puede.
    avisar({"fase": ...}), si se da, cuenta el progreso; herramientas.cortar() (cerrar la ventana) para antes de escribir.
    """
    resultado = _medir(ruta, clave, quitar, sin_red, avisar, abrir or bool(ejecutar), solo_verificados, ejecutar, clave_contenedor)
    finales = resultado.pop("_finales")
    if resultado["estado"] in ("VERIFICADO", "SIN VERIFICAR"):
        if herramientas.cortado():
            raise ErrorRecomposicion("remAny se está cerrando")
        puerta = estatico._puerta()  # escribir la salida en el disco es lo que haría que Windows la enviase a Microsoft con el envío automático activado
        if puerta:
            resultado["no_escrito"] = estatico.motivo_puerta(puerta)
        else:
            if avisar:
                avisar({"fase": "escribiendo"})
            _escribir(Path(ruta).absolute(), clave, clave is None and not abrir, resultado["estado"] == "VERIFICADO", finales, resultado, carpeta)
    if avisar:
        avisar({"fase": "fin"})
    return resultado
