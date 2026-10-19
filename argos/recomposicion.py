"""Recomposición (experimental, rama A: sin red obligatoria y determinista): una copia de un fichero o zip sin lo malicioso.

Es un paso aparte del análisis, solo se ejecuta cuando el usuario lo pide, y nunca cambia el veredicto del análisis.
Hace dos cosas: quitar componentes enteros de un zip (solo los que el usuario nombra) y recortar la zona de firma de un PE
cuando lleva bytes que no son del certificado.
"""
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

import pefile
import pyzipper

from argos import enlinea, estatico, listas
from argos.identificacion import miembros_zip

SEGURIDAD = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
NOTA = "la reconstrucción no cambia el veredicto del análisis"
CLAVE_POR_DEFECTO = "infected"  # la de siempre para muestras de malware; se usa si la entrada no era un zip con contraseña


class ErrorRecomposicion(Exception):
    """Algo que el usuario puede arreglar (un nombre que no existe, una salida que ya existe, una contraseña mala): el mensaje sale tal cual."""


def _limpia(zona):
    """Zona de firma sin nada fuera de los certificados. Hasta 7 bytes de relleno es la alineación a 8 de los fabricantes."""
    return zona["tras"] == 0 and zona["dentro"] == 0 and zona["relleno"] <= 7


def recortar_firma(datos):
    """(bytes recortados, motivo) de un PE con bytes de más en la zona de firma incrustada; (None, motivo) si no hay nada que recortar o no se puede.

    La tabla de certificados, su entrada del directorio de datos y el CheckSum quedan fuera del hash Authenticode: reescribirlos
    no rompe la firma, y lo que el atacante pegó en esa zona (detrás de la tabla, en un hueco o como relleno dentro del certificado) sí se va.
    """
    try:
        pe = pefile.PE(data=datos, fast_load=True)
    except pefile.PEFormatError:
        return None, "no es un ejecutable de Windows (PE)"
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
            nueva = struct.pack("<I", 8 + len(der)) + datos[pos + 4:pos + 8] + der  # conserva revisión y tipo
            tabla += nueva + b"\0" * (-len(nueva) % 8)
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


def _evidencias(nombre, datos, sha256, pe, antivirus, firma, sin_red):
    """([evidencias], [lo que no se pudo comprobar]) de unos bytes, solo con lo que Argos ya tiene. Evidencia = un servicio o regla dice que es malo."""
    evidencias, sin_comprobar = [], []
    # EMBER2024 y capa NO deciden a propósito: EMBER no tiene umbral hasta el hito 7 y una capacidad (capa) no es una prueba de que sea malicioso
    lista = listas.en_malwarebazaar(sha256)
    if lista is None:
        sin_comprobar.append("lista local de MalwareBazaar")
    elif lista[0]:
        evidencias.append(f"MalwareBazaar (lista local del {lista[1]}): malware conocido")
    reglas = estatico.yara(datos)
    if reglas is None:
        sin_comprobar.append("YARA")
    elif reglas:
        evidencias.append("YARA: " + ", ".join(f"{regla} ({descripcion})" if descripcion else regla for regla, descripcion in reglas))
    if antivirus["estado"] == "DETECTADO":
        evidencias.append(f"Defender: {antivirus['detalle']}")
    elif antivirus["estado"] != "sin amenazas":
        sin_comprobar.append(f"Defender ({antivirus['estado']})")
    if pe is not None:
        # Sin zona de firma: esos avisos son los que disparan el recorte, no la propuesta de quitar el componente
        evidencias += [f"suplantación: {aviso}" for aviso in estatico.suplantacion({**pe, "zona_firma": None}, firma)]
    if _nombre_peligroso(nombre):
        evidencias.append("nombre peligroso dentro del zip (ruta absoluta, con unidad o con «..»)")
    if sin_red:
        sin_comprobar.append("consultas por huella (--sin-red)")
    else:
        for servicio, resultado in enlinea.consultar(sha256).items():
            if resultado["estado"] == "malware":
                evidencias.append(f"{servicio}: {resultado['detalle']}")
            elif resultado["estado"] in ("sin clave", "límite", "error"):
                sin_comprobar.append(f"{servicio} ({resultado['estado']})")
    return evidencias, sin_comprobar


def _componente(nombre, antes, quitado, sin_red):
    """(ficha del componente para el informe y el manifiesto, bytes que se quedan). Todo se mide sobre los bytes finales, ya recortados."""
    if quitado:
        final, decision, motivo = antes, "quitado", "lo quitaste tú"
    else:
        recortado, motivo = recortar_firma(antes)
        final, decision = (antes, "conservado") if recortado is None else (recortado, "recortado")
    sha_antes = hashlib.sha256(antes).hexdigest()
    sha_final = sha_antes if final is antes else hashlib.sha256(final).hexdigest()
    pe = estatico.analizar_pe(final)
    # Un solo escaneo de Defender y una sola lectura de la firma sobre la misma copia; la puerta de defender_datos decide si se puede escribir
    antivirus, firma = estatico.defender_datos(final, nombre, verificar=pe is not None)
    evidencias, sin_comprobar = _evidencias(nombre, final, sha_final, pe, antivirus, firma, sin_red)
    if quitado and not evidencias:
        motivo += " sin evidencias"
    # ponytail: se verifica solo por la firma incrustada. Mejorar (v2): CIRCL como referencia, excluyendo lo marcado KnownMalicious; conocido no es seguro
    verificado = (
        not quitado and pe is not None and firma is not None and firma["estado"] == "válida" and firma["tipo"] == "incrustada en el fichero"
        and pe["zona_firma"] is not None and _limpia(pe["zona_firma"]) and not evidencias
    )
    ficha = {
        "nombre": nombre,
        "sha256_antes": sha_antes,
        "sha256_despues": None if quitado else sha_final,
        "bytes_antes": len(antes),
        "bytes_despues": None if quitado else len(final),
        "decision": decision,
        "motivo": motivo,
        "evidencias": evidencias,
        "sin_comprobar": sin_comprobar,
        "firma": firma,
        "verificado": verificado,
    }
    return ficha, final


def _escribir(ruta, clave, suelto, verificado, finales, resultado):
    """Escribe el manifiesto y la salida junto a la entrada. Nunca sobrescribe: si alguna ya existe, error antes de escribir nada."""
    base = f"{ruta.stem}-recompuesto"
    manifiesto = ruta.with_name(base + ".json")
    # Un fichero suelto solo sale en claro si está verificado; lo demás va cifrado para que nadie lo ejecute por accidente
    salida = ruta.with_name(base + (ruta.suffix if suelto and verificado else ".zip"))
    ya = [s.name for s in (salida, manifiesto) if s.exists()]
    if ya:
        raise ErrorRecomposicion(f"ya existe {', '.join(ya)}: Argos no sobrescribe; bórralo o muévelo y repite")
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


def recomponer(ruta, clave, quitar, sin_red):
    """Recompone un fichero (o un zip, con su clave): recorta la zona de firma de los PE y quita los componentes que se nombren en `quitar`.

    Devuelve un dict con todo para imprimir y para el manifiesto (es también el contenido del .json). ErrorRecomposicion si no se puede.
    """
    ruta = Path(ruta).absolute()  # para que las rutas que se imprimen y van al manifiesto no dependan de la carpeta de trabajo
    suelto = clave is None
    if suelto:
        # ponytail: un zip sin contraseña se trata como un fichero suelto, como en el resto de Argos (--clave es obligatoria para abrir paquetes).
        # Tampoco se abren los instaladores autoextraíbles (NSIS, Inno): en v1 son un solo componente. Y el fichero entero va a memoria, como en «estatico»
        piezas = [(ruta.name, ruta.read_bytes())]
    else:
        try:
            piezas = list(miembros_zip(ruta, clave))
        except RuntimeError:  # pyzipper lo lanza con la contraseña mala o vacía
            raise ErrorRecomposicion("contraseña incorrecta") from None
        except pyzipper.BadZipFile:  # ojo: no es zipfile.BadZipFile, pyzipper lleva su propia copia
            raise ErrorRecomposicion("el fichero no es un zip válido o está roto") from None
    nombres = [nombre for nombre, _ in piezas]
    for nombre in quitar:
        if nombre not in nombres:
            raise ErrorRecomposicion(f"--quitar {nombre!r}: no hay ningún componente con ese nombre; los que hay son: {', '.join(map(repr, nombres)) or 'ninguno'}")

    fichas, finales = [], []  # finales: (nombre, bytes) de lo que queda
    for nombre, datos in piezas:
        ficha, final = _componente(nombre, datos, nombre in quitar, sin_red)
        fichas.append(ficha)
        if ficha["decision"] != "quitado":
            finales.append((nombre, final))

    no_escrito = None  # por qué no se escribe nada, cuando el estado ya lo decide
    if not finales:
        estado, no_escrito = "NO RECUPERABLE", "no queda ningún componente"
    elif suelto and fichas[0]["evidencias"]:
        # Un fichero suelto con evidencias que el recorte no arregla: lo malicioso estaría dentro del código y la v1 no opera ahí
        estado, no_escrito = "NO RECUPERABLE", "el fichero tiene evidencias que el recorte no arregla: lo malicioso estaría dentro de su código"
    elif all(f["decision"] == "conservado" for f in fichas):
        estado, no_escrito = "SIN CAMBIOS", "no hay nada que quitar ni recortar"
    elif all(f["verificado"] for f in fichas if f["decision"] != "quitado"):
        estado = "VERIFICADO"
    else:
        estado = "SIN VERIFICAR"  # nunca se llama «limpio»: hubo cambios y algo de lo que queda no se puede verificar

    with ruta.open("rb") as f:
        sha_entrada = hashlib.file_digest(f, "sha256").hexdigest()
    resultado = {
        "entrada": {"nombre": ruta.name, "sha256": sha_entrada},
        "fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "estado": estado,
        "componentes": fichas,
        # Argos propone, no quita: solo sale lo que el usuario nombre con --quitar (en un fichero suelto no hay nada que proponer)
        "propuesta": [] if suelto else [f["nombre"] for f in fichas if f["evidencias"] and f["decision"] != "quitado"],
        "salidas": [],
        "no_escrito": no_escrito,
        "nota": NOTA,
    }
    if estado in ("VERIFICADO", "SIN VERIFICAR"):
        puerta = estatico._puerta()  # escribir la salida en el disco es lo que haría que Windows la enviase a Microsoft con el envío automático activado
        if puerta:
            resultado["no_escrito"] = estatico.motivo_puerta(puerta)
        else:
            _escribir(ruta, clave, suelto, estado == "VERIFICADO", finales, resultado)
    return resultado
