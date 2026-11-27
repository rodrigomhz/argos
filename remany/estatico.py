import contextlib
import functools
import io
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
import zlib
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pefile
import pyzipper
import yara_x

from remany import DATOS, herramientas

# pefile hace una recogida de basura completa (gc.collect) cada vez que cierra un PE o no puede leer uno (PE._close_data), para soltar un fichero proyectado en
# memoria. remAny siempre le da bytes, y con miles de ficheros que no son ejecutables (un juego, un contenedor) eran horas: 2026-11-26, el banco de juegos pasó más
# de una hora en su primera muestra, y las pilas caían siempre ahí. Se le quita (vale para todo el proceso: también EMBER2024 usa pefile)
pefile.gc = SimpleNamespace(collect=lambda *args, **kwargs: 0)

ARQUITECTURAS = {0x14C: "x86 (32 bits)", 0x8664: "x64 (64 bits)", 0xAA64: "ARM64"}
# Por encima de esto, una sección parece comprimida o cifrada: indicio de empaquetado
ENTROPIA_ALTA = 7.0
# La ventana es un .exe de GUI (sin consola): los hijos de consola (PowerShell, MpCmdRun) no deben abrir una ventana negra
SIN_VENTANA = subprocess.CREATE_NO_WINDOW
# Palabras que no distinguen a un fabricante de otro: no cuentan al comparar nombres
PALABRAS_GENERICAS = {
    "the", "corporation", "corp", "incorporated", "inc", "ltd", "limited", "llc", "gmbh",
    "company", "technologies", "technology", "software", "systems", "group", "international", "services",
}
# Lista corta y editable de fabricantes conocidos: no aparecer aquí no significa nada malo, solo que no se reconoce
FABRICANTES_CONOCIDOS = {
    "microsoft", "google", "apple", "mozilla", "adobe", "oracle", "intel", "nvidia", "amd", "dell",
    "lenovo", "cisco", "ibm", "valve", "jetbrains", "python", "canonical", "vmware", "realtek",
    "fortinet", "kaspersky", "bitdefender", "sophos", "avast", "malwarebytes", "mcafee", "symantec",
}


def _version(pe):
    """Lo que el fichero dice de sí mismo en su bloque de versión: empresa y nombre original ("" si no los lleva)."""
    campos = {}
    for fileinfo in getattr(pe, "FileInfo", None) or []:
        for entrada in fileinfo:
            if entrada.Key == b"StringFileInfo":
                for tabla in entrada.StringTable:
                    for clave, valor in tabla.entries.items():
                        campos[clave.decode(errors="replace")] = valor.decode(errors="replace").rstrip("\0")
    # Sin CompanyName, algunos ficheros de Windows solo llevan ProductName: sirve igual para comparar
    return {
        "empresa": campos.get("CompanyName", "") or campos.get("ProductName", ""),
        "nombre_original": campos.get("OriginalFilename", ""),
        # Para que la recomposición diga QUÉ programa ha salvado («CutePDF Writer 4.0.1.2») y no solo dónde estaba («base64-0x00000f91.exe»)
        "producto": campos.get("ProductName", "").strip(),
        "descripcion": campos.get("FileDescription", "").strip(),
        "version_fichero": (campos.get("FileVersion", "") or campos.get("ProductVersion", "")).strip(),
    }


def _relleno_certificado(blob):
    """Bytes del certificado que no son el bloque PKCS#7 en sí: su tamaño real está en la cabecera DER."""
    if len(blob) < 4 or blob[0] != 0x30:
        return 0
    if blob[1] < 0x80:
        cabecera, contenido = 2, blob[1]
    else:
        n = blob[1] & 0x7F
        if 2 + n > len(blob):
            return 0
        cabecera, contenido = 2 + n, int.from_bytes(blob[2:2 + n], "big")
    return max(0, len(blob) - cabecera - contenido)


def _zona_firma(datos, seguridad):
    """Números de la zona de firma incrustada: bytes añadidos al final, huecos sin certificado y relleno de más.

    Aquí no se valida el certificado (eso es cosa de Windows): se mira que los bytes cuadren con lo que la firma declara.
    None si el fichero no lleva firma incrustada.
    """
    if seguridad.Size == 0:
        return None
    offset, fin = seguridad.VirtualAddress, seguridad.VirtualAddress + seguridad.Size
    pos, relleno = offset, 0
    while pos + 8 <= fin:
        largo = int.from_bytes(datos[pos:pos + 4], "little")
        if largo < 8 or pos + largo > fin:
            break  # entrada rota o que se sale de la tabla: lo que quede se cuenta como hueco
        relleno += _relleno_certificado(datos[pos + 8:pos + largo])
        pos += (largo + 7) & ~7  # cada entrada empieza en un múltiplo de 8
    return {"tras": len(datos) - fin, "dentro": fin - pos, "relleno": relleno}


def analizar_pe(datos):
    """Cabecera, secciones e importaciones de un ejecutable de Windows, sin ejecutarlo. None si no es un PE."""
    try:
        pe = pefile.PE(data=datos)
    except pefile.PEFormatError:
        return None
    maquina = pe.FILE_HEADER.Machine
    secciones = [
        {
            "nombre": s.Name.rstrip(b"\0").decode(errors="replace"),
            "bytes": s.SizeOfRawData,
            "entropia": round(s.get_entropy(), 2),
        }
        for s in pe.sections
    ]
    importaciones = {
        e.dll.decode(errors="replace"): [
            f.name.decode(errors="replace") if f.name else f"ordinal {f.ordinal}" for f in e.imports
        ]
        for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    }
    seguridad = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    return {
        "arquitectura": ARQUITECTURAS.get(maquina, hex(maquina)),
        "compilado": datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, timezone.utc).date().isoformat(),
        "firma_incrustada": seguridad.Size > 0,
        "version": _version(pe),
        "zona_firma": _zona_firma(datos, seguridad),
        "secciones": secciones,
        "importaciones": importaciones,
    }


ESPERA_FIRMA = 120  # segundos para Get-AuthenticodeSignature (lo normal: 1-2 s; arrancar PowerShell es casi todo)
ESTADOS_FIRMA = {
    "Valid": "válida",
    "NotSigned": "sin firma",
    "HashMismatch": "ROTA: el fichero se ha modificado después de firmarlo",
    "NotTrusted": "no es de confianza: Windows no reconoce el certificado",
}


def verificar_firma(ruta):
    """Pregunta a Windows (Get-AuthenticodeSignature) si el fichero está firmado, por quién y si la firma es válida."""
    # ponytail: ni esto ni consentimiento_muestras pasan por herramientas._lanzar (tardan unos segundos): cancelar() no los corta, y el análisis cancelado se nota cuando acaba cada uno.
    # Mejorar: lanzarlos por _lanzar como el escaneo de Defender. Tiempo máximo sí tiene (ESPERA_FIRMA): sin él, un Get-AuthenticodeSignature colgado dejó
    # parada 10 horas la evaluación de la recomposición en la VM (2026-11-17)
    # La ruta va en una variable de entorno y no dentro de la orden, para que un nombre raro no pueda inyectar código
    # Salida en UTF-8 en los dos lados: un firmante con letras fuera de ASCII («ü», «é») en la página de códigos de la consola rompía la lectura (stdout
    # salía None) según el idioma de Windows; pasó en la VM de remAny con evaluar_recomposicion.py, el 2026-11-17
    orden = (
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
        "$s = Get-AuthenticodeSignature -LiteralPath $env:REMANY_RUTA; "
        "@{estado=[string]$s.Status; tipo=[string]$s.SignatureType; firmante=$s.SignerCertificate.Subject; "
        "serie=$s.SignerCertificate.SerialNumber; emisor=$s.SignerCertificate.Issuer} | ConvertTo-Json"
    )
    try:
        salida = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", orden],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "REMANY_RUTA": str(ruta)}, check=True,
            creationflags=SIN_VENTANA, stdin=subprocess.DEVNULL, timeout=ESPERA_FIRMA,
        ).stdout
    except subprocess.TimeoutExpired:
        # Sin firma comprobada no hay nada verificado: sale como un estado más, que el informe enseña y la recomposición no da por válido
        return {"estado": "tiempo agotado", "tipo": "", "firmante": "", "serie": "", "emisor": ""}
    except subprocess.CalledProcessError as error:
        # PowerShell falló (pasó 1 vez en 190 casos de la evaluación en la VM, con el equipo cargado): antes tumbaba el análisis entero del fichero
        motivo = " ".join((error.stderr or "").strip().splitlines()[:1])[:160]
        return {"estado": f"no se pudo comprobar (PowerShell salió con {error.returncode}{': ' + motivo if motivo else ''})", "tipo": "", "firmante": "",
                "serie": "", "emisor": ""}
    try:
        firma = json.loads(salida)
    except ValueError:
        return {"estado": "no se pudo comprobar (respuesta inesperada de PowerShell)", "tipo": "", "firmante": "", "serie": "", "emisor": ""}
    return {
        "estado": ESTADOS_FIRMA.get(firma["estado"], firma["estado"]),
        "tipo": {"Authenticode": "incrustada en el fichero", "Catalog": "en un catálogo de Windows"}.get(firma["tipo"], ""),
        "firmante": firma["firmante"] or "",
        # El número de serie y el emisor del certificado que firma: con ellos se busca en la CSCB de MalwareBazaar (certificados que firman malware)
        "serie": firma.get("serie") or "",
        "emisor": firma.get("emisor") or "",
    }


def nombre_firmante(firma):
    """«CN=Microsoft Windows, O=...» → «Microsoft Windows»"""
    return firma["firmante"].split(",")[0].removeprefix("CN=").strip()


def _palabras(texto):
    """Palabras sueltas para comparar nombres: en minúsculas y sin las genéricas («Corporation», «Ltd»...)."""
    return {p for p in re.findall(r"[a-z0-9]+", texto.lower()) if len(p) > 2 and p not in PALABRAS_GENERICAS}


def suplantacion(datos, firma):
    """Indicios de suplantación de un PE ya analizado, en texto llano (lista; vacía si no hay).

    Compara los datos de versión con el firmante, avisa de firmantes desconocidos y revisa la zona de firma.
    Con firma=None (fichero en memoria que no se pudo verificar) solo se puede revisar la zona de firma.
    """
    avisos = []
    version = datos["version"]
    empresa = version["empresa"]
    nombre_original = f" ({version['nombre_original']})" if version["nombre_original"] else ""
    palabras_empresa = _palabras(empresa)
    if firma is not None:
        palabras_firma = _palabras(firma["firmante"])
        # Marcas conocidas que el fichero dice ser: si lo firma otra cosa (o nadie), es el caso clásico de suplantación
        marca = palabras_empresa & FABRICANTES_CONOCIDOS
        if firma["estado"] == "sin firma":
            if datos["firma_incrustada"]:
                avisos.append("hay firma incrustada, pero Windows ya no la reconoce: el fichero se modificó después de firmarlo")
            elif marca:
                avisos.append(f"posible suplantación: dice ser «{empresa}»{nombre_original} y el fichero no está firmado")
        else:
            # «microsoft» va aparte: Microsoft firma también software de otros (controladores con WHQL)
            if marca and "microsoft" not in palabras_firma and not (marca & palabras_firma):
                avisos.append(f"posible suplantación: dice ser «{empresa}»{nombre_original} y firma «{nombre_firmante(firma)}»")
    zona = datos["zona_firma"]
    if zona is not None:
        if zona["tras"] > 0:
            avisos.append(f"{zona['tras']} bytes añadidos después de la firma incrustada")
        elif zona["tras"] < 0:
            avisos.append("la zona de firma incrustada se sale del fichero: recortado o manipulado")
        if zona["dentro"] > 0:
            avisos.append(f"{zona['dentro']} bytes dentro de la zona de firma que no pertenecen a ningún certificado")
        if zona["relleno"] > 7:
            avisos.append(f"{zona['relleno']} bytes de relleno dentro de la firma, más de lo que ocupa el certificado")
    return avisos


MPCMDRUN = Path(os.environ["ProgramFiles"]) / "Windows Defender" / "MpCmdRun.exe"


# Lo leído de SubmitSamplesConsent vale unos segundos (2026-11-23): se miraba antes de cada copia temporal, ~1 s cada vez (medido), y un zip de 50 ficheros perdía casi
# un minuto. ponytail: si el usuario activa el envío automático, remAny tarda como mucho CONSENTIMIENTO_VIGENCIA s en enterarse
CONSENTIMIENTO_VIGENCIA = 30
ESPERA_CONSENTIMIENTO = 60  # Get-MpPreference no tenía tope: con el servicio de Defender colgado, el análisis esperaba para siempre (como defender y amenaza, ver herramientas.ESPERA)
_consentimiento = (0.0, None)  # (hasta cuándo vale lo leído, lo leído: un número o el motivo por el que no se pudo leer)


def consentimiento_muestras():
    """SubmitSamplesConsent de Defender: 0 preguntar, 1 enviar las seguras, 2 no enviar nunca, 3 enviar todas. ValueError si no se puede leer (sin Defender, PowerShell que
    falla o no contesta en ESPERA_CONSENTIMIENTO s). Lo leído, y también el fallo, vale CONSENTIMIENTO_VIGENCIA s: con Defender colgado, cada fichero de un zip no espera otra vez."""
    global _consentimiento
    hasta, leido = _consentimiento
    if time.monotonic() >= hasta:
        # ponytail: Get-MpPreference arranca PowerShell y carga el módulo de Defender; mejorar: leer el valor del registro, respetando también la directiva de grupo
        try:
            leido = int(subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", "(Get-MpPreference).SubmitSamplesConsent"],
                capture_output=True, text=True, check=True, creationflags=SIN_VENTANA, timeout=ESPERA_CONSENTIMIENTO,
            ).stdout)
        except subprocess.CalledProcessError:
            leido = "PowerShell no pudo leer el ajuste"
        except subprocess.TimeoutExpired:
            leido = f"PowerShell no contestó en {ESPERA_CONSENTIMIENTO} s"
        except ValueError:
            leido = "el ajuste no es un número"
        _consentimiento = (time.monotonic() + CONSENTIMIENTO_VIGENCIA, leido)
    if isinstance(leido, str):
        raise ValueError(leido)
    return leido


def _puerta():
    """None si se puede usar Defender; si no, el resultado que hay que mostrar. remAny nunca cambia el ajuste."""
    try:
        consentimiento = consentimiento_muestras()
    except (subprocess.CalledProcessError, ValueError):  # sin Defender, o PowerShell no puede leer el ajuste (o no contesta)
        return {"estado": "no disponible", "detalle": ""}
    if consentimiento not in (0, 2):  # con 1 y 3, Windows enviaría el fichero a Microsoft sin preguntar
        return {"estado": "omitido", "detalle": "el envío automático de muestras está activado"}
    if not MPCMDRUN.is_file():
        return {"estado": "no disponible", "detalle": ""}
    return None


def _escanear(ruta):
    """Escanea un fichero con MpCmdRun (la orden de Defender); -DisableRemediation: no borra ni pone en cuarentena nada."""
    # Por herramientas._lanzar, como capa y DIE: cancelar() y cortar() lo matan, y pasado su tiempo máximo se da por colgado
    # abspath: MpCmdRun no entiende rutas relativas (falla con 0x80508023)
    # _lanzar decodifica en UTF-8 con errors="replace": la salida va en la página de códigos de la consola y solo leemos su parte ASCII
    espera = herramientas.ESPERA["defender"]
    try:
        codigo, salida, _ = herramientas._lanzar([str(MPCMDRUN), "-Scan", "-ScanType", "3", "-File", os.path.abspath(ruta), "-DisableRemediation"], espera)
    except subprocess.TimeoutExpired:
        return {"estado": "tiempo agotado", "detalle": f"más de {espera} s"}
    except OSError as error:  # ni arranca, o se canceló el análisis o se cerró la ventana
        return {"estado": "error", "detalle": f"no se pudo lanzar MpCmdRun: {error}"}
    if codigo == 0:
        return {"estado": "sin amenazas", "detalle": ""}
    # El código 2 también lo da MpCmdRun cuando falla (p. ej. si el fichero no existe): solo es una amenaza si su salida la nombra
    amenaza = re.search(r"^Threat\s*:\s*(.+)$", salida, re.MULTILINE)
    if codigo == 2 and amenaza:
        return {"estado": "DETECTADO", "detalle": amenaza.group(1).strip()}
    ultima_linea = " ".join(salida.strip().splitlines()[-1:])
    return {"estado": "error", "detalle": f"MpCmdRun devolvió el código {codigo}: {ultima_linea}"}


def defender(ruta, puerta=True):
    """Veredicto de Microsoft Defender, en local, para un fichero que está en el disco. puerta=False: ya se pasó (copia_temporal la pasa antes de escribir)."""
    return (_puerta() if puerta else None) or _escanear(ruta)


def _nombre_seguro(nombre):
    """El nombre dentro del zip lo controla el atacante ("../../x"): nombre fijo y, solo si es normal, su extensión."""
    extension = PureWindowsPath(nombre).suffix
    return "muestra" + (extension if re.fullmatch(r"\.\w{1,10}", extension) else "")


def _amenaza_registrada(carpeta):
    """Nombre que Defender apuntó para un fichero de esta carpeta (Get-MpThreatDetection y Get-MpThreat, solo lectura); "" si no hay."""
    # Se busca por el nombre de la carpeta (único) y no por la ruta entera: TEMP puede venir en formato corto (JUAN~1) y Defender apunta la ruta larga
    # Defender borra el fichero antes de apuntar la detección en su historial: preguntando una sola vez salía «nombre no disponible» con una
    # muestra real (AZORult, 2026-10-19), aunque luego sí estaba apuntada. Por eso se reintenta hasta 10 veces, una por segundo, dentro de PowerShell
    orden = (
        "for ($i = 0; $i -lt 10; $i++) { "
        "$d = Get-MpThreatDetection | Where-Object { $_.Resources -like ('*' + $env:REMANY_CARPETA + '*') } | Select-Object -First 1; "
        "if ($d) { (Get-MpThreat -ThreatID $d.ThreatID).ThreatName; break }; Start-Sleep -Seconds 1 }"
    )
    # Por herramientas._lanzar, como el escaneo: se corta al cancelar o cerrar la ventana y tiene su tiempo máximo. Sin nombre ("") si no llega a dar uno
    try:
        return herramientas._lanzar(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", orden], herramientas.ESPERA["amenaza"], env={**os.environ, "REMANY_CARPETA": carpeta},
        )[1].strip()
    except (subprocess.TimeoutExpired, OSError):  # colgado, cancelado o con la ventana cerrándose
        return ""


class SinCopia(Exception):
    """No se escribió la muestra en el disco. defender: el veredicto de Defender que hay que mostrar; motivo: lo que dicen capa y DIE."""

    def __init__(self, defender, motivo):
        super().__init__(motivo)
        self.defender = defender
        self.motivo = motivo
        self.no_aplicado = {"estado": "no aplicado", "detalle": motivo}  # lo que dicen capa y DIE en lugar de su resultado


def motivo_puerta(puerta):
    """Por qué remAny no escribe una muestra en el disco, a partir de lo que devuelve _puerta()."""
    if puerta["estado"] == "omitido":
        return "remAny no escribe la muestra en disco con el envío automático de muestras activado"
    return "remAny no puede comprobar el envío automático de muestras de Windows y no escribe la muestra en disco"


@contextlib.contextmanager
def copia_temporal(datos, nombre):
    """Da la ruta de una copia en disco de unos bytes, en una carpeta temporal que se borra siempre. SinCopia si no se debe o no se puede. datos también puede ser algo
    con abrir() (un identificacion.Grande, que no cabe en memoria): se copia por trozos."""
    puerta = _puerta()  # antes de escribir: guardar el fichero en el disco es lo que haría que Windows lo enviase a Microsoft
    if puerta:
        raise SinCopia(puerta, motivo_puerta(puerta))
    with tempfile.TemporaryDirectory(prefix="remany-defender-") as carpeta:
        ruta = Path(carpeta) / _nombre_seguro(nombre)
        try:
            if hasattr(datos, "abrir"):
                with datos.abrir() as origen, ruta.open("wb") as destino:
                    shutil.copyfileobj(origen, destino, 1024 * 1024)
            else:
                ruta.write_bytes(datos)
            with ruta.open("rb") as leida:  # Defender lo borra o lo bloquea nada más escribirlo; para saberlo basta empezar a leerlo
                leida.read(1024 * 1024)
        except OSError:
            # Defender lo ha borrado o bloqueado nada más escribirlo: eso ES una detección
            # ponytail: cualquier OSError se toma por una detección; también puede ser disco lleno o falta de permisos
            amenaza = _amenaza_registrada(Path(carpeta).name)
            raise SinCopia({"estado": "DETECTADO", "detalle": amenaza or "nombre no disponible"}, "Defender bloqueó la copia de la muestra")
        yield ruta


REGLAS = DATOS / "reglas"
REGLAS_ASSET = "yara-forge-rules-core.zip"  # el zip que publica YARA Forge
REGLAS_ZIP = "yara-forge-rules-core.yarz"  # el mismo paquete, cifrado en disco para que Defender no lo cuarentene
CLAVE_REGLAS = b"argos"  # no es un secreto: solo evita el falso positivo del antivirus. Sigue siendo la de cuando la app se llamaba Argos: las reglas ya cifradas en disco la usan


@functools.cache  # se compila una sola vez por ejecución, aunque haya muchos ficheros (un zip)
def cargar_reglas():
    """Las reglas de YARA Forge compiladas, o None si no se han descargado, no se pueden leer o no compilan."""
    ruta = REGLAS / REGLAS_ZIP
    if not ruta.is_file():
        return None
    try:
        with pyzipper.AESZipFile(ruta) as z:
            z.setpassword(CLAVE_REGLAS)
            # El zip trae un solo .yar con todas las reglas
            fuente = z.read(next(n for n in z.namelist() if n.endswith(".yar"))).decode()
        # ponytail: compila las reglas en cada ejecución (~3,2 s las ~5.000 reglas de core, medido); mejorar: guardarlas ya compiladas con Rules.serialize_into y cargarlas con Rules.deserialize_from
        return yara_x.compile(fuente)
    except (OSError, RuntimeError, pyzipper.BadZipFile, zipfile.BadZipFile, StopIteration):
        return None
    except yara_x.CompileError:
        # Unas reglas que no compilan no pueden tumbar el análisis: se registra, con su traza, y es como no tener reglas hasta el próximo «remany actualiza»
        logging.getLogger("remany").exception("las reglas YARA de %s no compilan", ruta)
        return None


@functools.cache
def cargar_reglas_propias():
    """Las reglas propias de remAny (scripts.yar: scripts que descargan y ejecutan, o que esconden PowerShell), compiladas. Van con el paquete: están aunque no se hayan
    descargado las de YARA Forge."""
    return yara_x.compile(texto_reglas_propias().decode("utf-8"))


@functools.cache
def texto_reglas_propias():
    return files("remany").joinpath("scripts.yar").read_bytes()


def _son_las_reglas_propias(datos, ruta):
    """Las reglas propias llevan escritas las cadenas que buscan y coinciden con su propio texto (el scripts.yar del paquete de remAny salía «sospechoso»,
    2026-11-27). Solo se salta el scripts.yar idéntico byte a byte: una cadena que lo dijera se la podría poner cualquier script para colarse."""
    propio = texto_reglas_propias()
    if datos is None:
        if Path(ruta).stat().st_size != len(propio):
            return False
        datos = Path(ruta).read_bytes()
    return datos == propio


def yara_fichero(ruta):
    """Lo mismo que yara(), para un fichero del disco que no se carga en memoria (YARA-X lo proyecta en memoria y lo lee de ahí)."""
    return yara(None, ruta)


# Lo que se mira por dentro de un zip o un jar con las reglas propias (2026-11-26): YARA ve un jar comprimido, no las cadenas de sus clases, y ningún mod de
# Minecraft malicioso del banco de juegos salía sin la lista de MalwareBazaar. Las clases, los scripts que Windows ejecuta y los zip o jar de dentro (un modpack
# lleva sus mods en overrides/mods/), hasta HONDO_DENTRO niveles; no lo cifrado, lo que no cabe en memoria ni lo que se comprime como una bomba zip
HONDO_DENTRO = 3
SCRIPTS_DENTRO = {"js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "psm1", "bat", "cmd", "lnk", "py", "pyw", "pyc", "sct"}


def de_dentro(fuente, hondo=0):
    """[(ruta dentro, bytes)] de lo que miran las reglas propias dentro de un zip (fuente: bytes o la ruta del fichero), uno a uno; [] si no es un zip."""
    from remany import identificacion  # aquí: identificacion no hace falta para nada más del estático
    try:
        z = zipfile.ZipFile(io.BytesIO(fuente) if isinstance(fuente, (bytes, bytearray, memoryview)) else fuente)
    except (zipfile.BadZipFile, OSError, ValueError):
        return
    with z:
        for info in z.infolist():
            nombre = info.filename
            extension = nombre.rpartition(".")[2].lower() if "." in nombre.rpartition("/")[2] else ""
            anidado = extension in ("jar", "zip")
            if (info.is_dir() or info.flag_bits & 1 or not (extension == "class" or extension in SCRIPTS_DENTRO or anidado and hondo + 1 < HONDO_DENTRO)
                    or not identificacion.cabe_en_memoria(info.file_size) or info.file_size // max(info.compress_size, 1) > identificacion.RELACION_BOMBA):
                continue
            try:
                contenido = z.read(info)
            except (zipfile.BadZipFile, OSError, NotImplementedError, RuntimeError, EOFError, zlib.error):
                continue
            if anidado:
                yield from ((f"{nombre}/{dentro}", bytes_) for dentro, bytes_ in de_dentro(contenido, hondo + 1))
            else:
                yield nombre, contenido


def yara(datos, ruta=None):
    """[(nombre, descripción)] de las reglas YARA que coinciden con unos bytes: las de YARA Forge y las propias de remAny. None si faltan las de YARA Forge y las propias
    no encuentran nada (lo que encuentren las propias se dice aunque falten las otras). ruta: un fichero del disco en vez de los bytes (yara_fichero).
    De un zip o un jar, las propias miran también por dentro (de_dentro): la descripción dice dónde, y cuántos más."""
    escanear = (lambda reglas: yara_x.Scanner(reglas).scan_file(str(ruta))) if ruta is not None else (lambda reglas: reglas.scan(datos))  # noqa: E731
    coinciden = lambda reglas: [(r.identifier, dict(r.metadata).get("description", "")) for r in escanear(reglas).matching_rules]  # noqa: E731
    propias = [] if _son_las_reglas_propias(datos, ruta) else coinciden(cargar_reglas_propias())
    if datos is not None:
        cabeza = datos[:4]
    else:
        with Path(ruta).open("rb") as f:
            cabeza = f.read(4)
    if cabeza == b"PK\x03\x04":
        dentro = {}  # regla: (descripción, primera ruta, cuántas)
        for nombre, contenido in de_dentro(datos if datos is not None else ruta):
            for r in cargar_reglas_propias().scan(contenido).matching_rules:
                descripcion, primera, cuantas = dentro.get(r.identifier, (dict(r.metadata).get("description", ""), nombre, 0))
                dentro[r.identifier] = (descripcion, primera, cuantas + 1)
        propias += [(regla, f"{descripcion} (dentro: {primera}" + (f" y {cuantas - 1} más)" if cuantas > 1 else ")"))
                    for regla, (descripcion, primera, cuantas) in dentro.items() if regla not in {p[0] for p in propias}]
    reglas = cargar_reglas()
    if reglas is None:
        return propias or None
    return coinciden(reglas) + propias
