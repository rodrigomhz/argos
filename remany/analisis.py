"""El motor de remAny: analiza y devuelve datos, no imprime nada. La terminal (__main__) y la ventana usan el mismo."""
import contextlib
import io
import itertools
import json
import time
import zlib
from pathlib import Path

import pyzipper
from magika import Magika

from remany import ember, enlinea, estatico, herramientas, identificacion, listas, veredicto

SECCIONES = ("identificacion", "estatico")
# Las partes del análisis estático, en el orden en que se calculan (de barata a cara): cuelgan de informe["estatico"]
PARTES_ESTATICAS = ("pe", "firma", "suplantacion", "defender", "yara", "ember", "die", "capa")
# Lo que sale en lugar de defender, ember, die o capa cuando `partes` no la pide (siempre un dict con "estado": la terminal y la ventana lo pintan y el veredicto lo cuenta
# en lo no comprobado); las demás partes no pedidas salen None
NO_PEDIDO = {"estado": "no pedido", "detalle": ""}
SIN_CAPA = {"estado": "no aplica", "detalle": "capa solo analiza ejecutables de Windows (PE)"}
# Lo que se anota de capa mientras corre aparte (informes con capa_aparte): el veredicto provisional la cuenta como aún no comprobada
CAPA_EN_CURSO = {"estado": "en curso", "detalle": "capa tarda minutos: su resultado llega en cuanto acaba, sin frenar lo demás"}
TOPE_INDICADORES = 20  # hosts de la muestra que se consultan (listas locales y en línea); con más, el resto se queda sin consultar y el resultado lo dice
ESPERA_VT = 15  # s entre reintentos de VirusTotal cuando contesta «límite»
ESPERA_VT_MAXIMA = 60  # s como máximo esperando a la cuota desde el primer «límite»; luego el resto queda sin consultar
DETALLE_VT_CUOTA = "sin consultar por la cuota gratuita (4 por minuto)"


class ErrorAnalisis(Exception):
    """No se pudo ni empezar a analizar (contraseña mala, zip roto). El texto es el que se le enseña al usuario."""


def puntuar_ember(datos, es_pe):
    """Como capa: solo los ejecutables de Windows (PE) se puntúan. Trabaja con los bytes en memoria, sirve para un zip."""
    return ember.puntuar(datos) if es_pe else {"estado": "no aplica", "detalle": "solo ejecutables de Windows (PE)"}


# Un fichero de datos de un paquete (identificacion.a_fondo): lo que se calcula de él y lo que dicen las partes que no (2026-11-24)
PARTES_DATOS = ("pe", "yara")
CAPA_FIRMADO = {"estado": "no aplica", "detalle": "ejecutable con firma válida en un paquete grande: capa (minutos por ejecutable) solo mira los que no la llevan"}
# DIE (~1 s por fichero) solo saca compilador, lenguaje y empaquetador de un ejecutable; de un script, un .pyc o un jar, nada. En un paquete grande solo mira los
# ejecutables (2026-11-26: el paquete de remAny, 16.248 ficheros, eran horas de DIE en .py y .pyc que no decía nada)
DIE_NO_PE = {"estado": "no aplica", "detalle": "no es un ejecutable de un paquete grande: Detect It Easy solo mira los ejecutables (de lo demás no saca nada)"}
DATOS_DE_PAQUETE = {"estado": "no aplica", "detalle": "fichero de datos de un paquete: no se ejecuta solo; se mira su huella contra las listas locales y YARA"}


def miembros_uno_a_uno(ruta, clave):
    """(nombre, bytes o identificacion.Grande) de cada fichero del zip, de uno en uno; ErrorAnalisis si la contraseña o el zip fallan (al pedir el primero)."""
    try:
        yield from identificacion.miembros_zip(ruta, clave)
    except RuntimeError:  # pyzipper lo lanza con la contraseña mala o vacía
        raise ErrorAnalisis("contraseña incorrecta") from None
    except pyzipper.BadZipFile:  # ojo: no es zipfile.BadZipFile, pyzipper lleva su propia copia
        raise ErrorAnalisis("el fichero no es un zip válido o está roto") from None
    except identificacion.ZipBomba as error:
        raise ErrorAnalisis(str(error)) from None


def miembros(ruta, clave):
    """[(nombre, bytes)] de cada fichero del zip; ErrorAnalisis si la contraseña o el zip fallan. Todos a la vez en memoria: para los zips de una muestra; un
    paquete se recorre con miembros_uno_a_uno."""
    return list(miembros_uno_a_uno(ruta, clave))


def _anotador(informe, indice, avisar):
    """listo(parte, valor): anota la parte en el informe y avisa de ella. Pasa el valor por JSON para que lo devuelto y lo avisado sea lo mismo."""
    def listo(parte, valor):
        # Ida y vuelta por JSON: las tuplas (listas, capacidades de capa, coincidencias de YARA) pasan a listas, y si algún día se cuela un objeto
        # que json.dumps no sabe escribir falla aquí, en el análisis, y no dentro de la ventana
        valor = json.loads(json.dumps(valor))
        if parte in PARTES_ESTATICAS:
            informe.setdefault("estatico", {})[parte] = valor
        else:
            informe[parte] = valor
        if avisar:
            avisar(indice, parte, valor)

    return listo


def _estatico_grande(grande, listo):
    """Las partes del estático de un fichero que no cabe en memoria (identificacion.Grande): Defender y YARA, si está en el disco, que lo leen de ahí; lo demás
    necesita el fichero entero en memoria y sale «no aplicado» con el motivo."""
    motivo = {"estado": "no aplicado", "detalle": f"no cabe en memoria ({grande.tamano / 1024 ** 3:.1f} GB): solo su huella"
              + (", Defender y YARA" if grande.ruta else "")}
    for parte in ("pe", "firma", "suplantacion"):
        listo(parte, None)
    listo("defender", estatico.defender(grande.ruta) if grande.ruta else motivo)
    listo("yara", estatico.yara_fichero(grande.ruta) if grande.ruta else None)
    for parte in ("ember", "die", "capa"):
        listo(parte, motivo)


def _estatico(datos, nombre, ruta, listo, partes, aparte=None, datos_de_paquete=False, de_paquete_grande=False):
    """Las partes del estático de unos bytes. ruta: el fichero en el disco; None si solo están en memoria (un miembro de un zip). partes: las que se calculan (ver informes).
    aparte: si es una lista, capa no se calcula aquí: se anota CAPA_EN_CURSO y se añade a la lista una función que la calcula y la anota, dueña de la copia temporal.
    datos_de_paquete: un fichero de datos de un paquete (solo PARTES_DATOS); las demás herramientas dicen DATOS_DE_PAQUETE en vez de NO_PEDIDO.
    de_paquete_grande: un fichero de un paquete grande; capa salta los ejecutables con firma válida (CAPA_FIRMADO)."""
    no_pedido = DATOS_DE_PAQUETE if datos_de_paquete else NO_PEDIDO

    def calcular(parte, hacer):
        """Anota la parte: hacer() si se pidió; si no, NO_PEDIDO (o DATOS_DE_PAQUETE) o None, sin calcular nada. Devuelve lo anotado."""
        valor = hacer() if parte in partes else no_pedido if parte in ("defender", "ember", "die", "capa") else None
        listo(parte, valor)
        return valor

    pe = estatico.analizar_pe(datos)  # siempre: de él depende qué aplica a las demás
    listo("pe", pe)
    es_pe = pe is not None
    suelto = ruta is not None
    with contextlib.ExitStack() as pila:  # la copia temporal de un miembro se borra al salir de aquí, tras capa y DIE
        sin_copia = None
        if not suelto and {"firma", "defender", "die", "capa"}.intersection(partes):  # si ninguna pide un fichero en el disco, no se escribe nada
            try:
                ruta = pila.enter_context(estatico.copia_temporal(datos, nombre))  # una sola copia para Defender, firma, capa y DIE
            except estatico.SinCopia as sin:
                sin_copia = sin
        firma = calcular("firma", lambda: estatico.verificar_firma(ruta) if es_pe and not sin_copia else None)
        calcular("suplantacion", lambda: estatico.suplantacion(pe, firma) if es_pe else None)
        # copia_temporal ya pasó la puerta de Defender antes de escribir; un fichero suelto la pasa aquí
        calcular("defender", lambda: sin_copia.defender if sin_copia else estatico.defender(ruta, puerta=suelto))
        calcular("yara", lambda: estatico.yara(datos))
        calcular("ember", lambda: puntuar_ember(datos, es_pe))
        # DIE antes que capa: tarda segundos y capa, minutos
        calcular("die", lambda: sin_copia.no_aplicado if sin_copia else DIE_NO_PE if de_paquete_grande and not es_pe else herramientas.die(ruta))

        def hacer_capa():
            if sin_copia:
                return sin_copia.no_aplicado
            if not es_pe:
                return SIN_CAPA
            # En un paquete grande (un juego: CS2 lleva 102 ejecutables), capa, que tarda minutos por ejecutable, solo mira los que no llevan una firma válida
            return CAPA_FIRMADO if de_paquete_grande and (firma or {}).get("estado") == "válida" else herramientas.capa(ruta)

        if aparte is None or "capa" not in partes:
            calcular("capa", hacer_capa)
        else:
            # Medido el 2026-11-04: capa se llevaba del 64 al 90 % del estático (56 s con notepad.exe, y con 1 MB o más llegaba a su tope). Quien la deja aparte (la ventana,
            # con dinámico) la corre en otro hilo mientras sigue: la copia temporal pasa a esa función (pop_all) y se borra al acabar capa, no aquí
            listo("capa", CAPA_EN_CURSO)
            limpieza = pila.pop_all()

            def capa_luego():
                with limpieza:
                    listo("capa", hacer_capa())

            aparte.append(capa_luego)


def analizar(ruta, clave=None, sin_red=False, secciones=SECCIONES, avisar=None, partes=PARTES_ESTATICAS):
    """Un informe (dict) por fichero analizado: uno si es suelto, uno por miembro si hay clave (el zip se lee en memoria, nunca se extrae) o por fichero de una carpeta.

    Cada informe lleva "nombre" y, según secciones: "identificacion" y "en_linea" (None con sin_red), "estatico" (un dict con
    PARTES_ESTATICAS: pe, firma, suplantacion... lo que no aplica sale None) y siempre, la última, "veredicto" (veredicto.decidir sobre lo anterior; lo que no se
    calculó sale en su "no_comprobado"). Todo es JSON: se puede pasar tal cual a la ventana.
    avisar(indice, parte, valor), si se da, se llama primero con ("nombre", nombre) y después en cuanto cada parte está lista, de la
    barata a la cara: identificacion, en_linea, pe, firma, suplantacion, defender, yara, ember, die, capa y veredicto (indice es la posición del
    fichero en la lista que se devuelve). ErrorAnalisis si la contraseña es mala o el zip está roto. partes: ver informes().
    Si avisar lanza una excepción, el análisis se interrumpe y esta sube tal cual (la ventana cancela así, entre una parte y la siguiente).
    """
    return list(informes(ruta, clave, sin_red, secciones, avisar, partes))


def informes(ruta, clave=None, sin_red=False, secciones=SECCIONES, avisar=None, partes=PARTES_ESTATICAS, capa_aparte=None, omitidos=None):
    """Lo mismo que analizar(), pero entrega cada informe en cuanto está: la terminal imprime un fichero de un zip mientras se analiza el siguiente.

    ErrorAnalisis (contraseña mala, zip roto) salta al pedir el primero, antes de que haya nada que imprimir.
    ruta: un fichero del disco, una carpeta (todos sus ficheros, como un paquete) o, con clave, un zip; el zip también puede ser un objeto de archivo en memoria
    (io.BytesIO), que se lee sin tocar el disco (un zip sin cifrar va con clave="", no con None).
    Sin topes de tamaño ni de número de ficheros (2026-11-24): se leen de uno en uno, y uno que no cabe en memoria solo da su huella (y Defender y YARA si está en el
    disco). En un paquete de más de identificacion.A_FONDO_TODO ficheros (un juego), lo que no se ejecuta solo (identificacion.a_fondo) se mira por su huella y
    YARA (PARTES_DATOS; el resto dice DATOS_DE_PAQUETE).
    omitidos: una lista donde quedan (ruta, motivo) de los ficheros de una carpeta que no se pudieron leer.
    partes: cuáles de PARTES_ESTATICAS se calculan. Por defecto todas, y entonces nada cambia para la terminal ni la ventana. Las que no se piden no se calculan
    (capa tarda ~90 s por ejecutable) y salen NO_PEDIDO (defender, ember, die, capa) o None (las demás). pe se calcula siempre: de él depende qué aplica a las demás.
    El veredicto se calcula igual sobre lo que haya: lo no pedido sale en su "no_comprobado", y con partes incompletas no vale como veredicto del fichero.
    capa_aparte: una lista para que capa, la parte lenta, no frene el informe: cada fichero anota capa como CAPA_EN_CURSO y deja en la lista una función que la calcula y
    la anota (con su aviso) cuando quien llama quiera, p. ej. en otro hilo; el veredicto de aquí queda provisional hasta recalcularlo con ella.
    """
    if not set(partes) <= set(PARTES_ESTATICAS):
        raise ValueError(f"partes que no existen: {sorted(set(partes) - set(PARTES_ESTATICAS))}")
    # (nombre, bytes o identificacion.Grande), de uno en uno; bytes None = un fichero suelto, que se queda en el disco y se lee de ahí. Una carpeta (2026-11-24) es un
    # paquete como un zip: se recorre entera, sin seguir enlaces
    carpeta = clave is None and Path(ruta).is_dir()
    suelto = clave is None and not carpeta and zip_suelto(ruta)
    if carpeta:
        lista = identificacion.ficheros_carpeta(ruta)
        ficheros = identificacion.miembros_carpeta(ruta, omitidos, lista)
    elif suelto:  # el zip, con su huella y su YARA, y detrás lo que lleva (con sus nombres, como uno con clave)
        ficheros = itertools.chain([(Path(ruta).name, None)], miembros_uno_a_uno(ruta, ""))
    elif clave is None:
        ficheros = [(Path(ruta).name, None)]
    else:
        ficheros = miembros_uno_a_uno(ruta, clave)
    cuantos = cuantos_ficheros(ruta, clave)
    ficheros = _con_zips(ficheros, 1 if suelto else 0, carpeta or suelto)
    # Un Magika para todo el paquete (cargar el modelo cuesta): para identificar sus ficheros y, en uno grande, para decidir qué se mira a fondo. Un fichero suelto lo
    # crea identificacion.identificar
    grande = cuantos > identificacion.A_FONDO_TODO
    magika = Magika() if (clave is not None or carpeta or suelto) and ("identificacion" in secciones or grande) else None
    # El aviso de extensión estricto es para un fichero suelto o lo que va directamente en el zip cifrado de una muestra; en un paquete del usuario (una carpeta,
    # lo de un zip sin contraseña: un modpack), el de un paquete grande: 2026-11-26, un `iris.properties` (configuración INI) y el `gamecontrollerdb.txt` de Ren'Py
    # (CSV) salían «sospechoso»
    for indice, (nombre, datos, de_paquete) in enumerate(ficheros):
        yield _informe(nombre, datos, ruta, indice, sin_red, secciones, avisar, partes, capa_aparte, magika, paquete=grande, aviso_de_paquete=de_paquete)


def cuantos_ficheros(ruta, clave=None):
    """Cuántos ficheros analiza informes(): 1 de un fichero suelto, los de un zip (con clave), los de una carpeta o un zip sin contraseña y los suyos, con lo de
    los .zip de dentro (_con_zips). Un zip que no se puede leer cuenta 1: el error lo dice el análisis, con su mensaje de siempre."""
    if clave is None and Path(ruta).is_dir():
        lista = identificacion.ficheros_carpeta(ruta)
        return len(lista) + sum(_anidados(dentro, fichero.read_bytes(), 0) for dentro, fichero in lista
                                if dentro.lower().endswith(".zip") and identificacion.cabe_en_memoria(fichero.stat().st_size))
    suelto = clave is None and zip_suelto(ruta)
    if clave is None and not suelto:
        return 1
    try:
        with pyzipper.AESZipFile(ruta) as z:
            z.setpassword((clave or "").encode())
            infos = [info for info in z.infolist() if not info.is_dir()]
            hondo = 1 if suelto else 0
            return suelto + len(infos) + sum(_anidados(info.filename, z.read(info), hondo) for info in infos
                                             if _abre_por_nombre(info.filename, hondo) and identificacion.cabe_en_memoria(info.file_size))
    except ERRORES_ZIP:
        return 1


# 2026-11-26 (el banco de juegos): un zip sin contraseña, suelto o dentro de un paquete, se abre en memoria y se mira fichero a fichero, como uno con clave. Antes iba
# como un fichero más, y los ejecutables de un juego bajado en un zip no pasaban por EMBER2024, las reglas de YARA ni las listas (salvo con --clave ""). Solo lo que
# se llama .zip (un jar, un documento de Office o un APK también son zips por dentro, y van como siempre), sin nada cifrado, hasta HONDO_ZIP niveles
HONDO_ZIP = 3
ERRORES_ZIP = (pyzipper.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError, ValueError, zlib.error, identificacion.ZipBomba)


def _abre_por_nombre(nombre, hondo):
    return hondo < HONDO_ZIP and nombre.lower().endswith(".zip")


def _sin_cifrar(fuente):
    """True si fuente (una ruta o un io.BytesIO) es un zip que se puede leer y no lleva nada cifrado."""
    try:
        with pyzipper.AESZipFile(fuente) as z:
            return not any(info.flag_bits & 1 for info in z.infolist())
    except ERRORES_ZIP:
        return False


def zip_suelto(ruta):
    """Un fichero .zip sin nada cifrado: informes() lo mira como paquete (él y lo de dentro) aunque no se dé clave."""
    return Path(ruta).suffix.lower() == ".zip" and Path(ruta).is_file() and _sin_cifrar(ruta)


def _anidados(nombre, datos, hondo):
    """Cuántas entradas añade _con_zips detrás de este fichero (0 si no es un .zip que se abra)."""
    if not (_abre_por_nombre(nombre, hondo) and _sin_cifrar(io.BytesIO(datos))):
        return 0
    try:
        with pyzipper.AESZipFile(io.BytesIO(datos)) as z:
            infos = [info for info in z.infolist() if not info.is_dir()]
            return len(infos) + sum(_anidados(info.filename, z.read(info), hondo + 1) for info in infos
                                    if _abre_por_nombre(info.filename, hondo + 1) and identificacion.cabe_en_memoria(info.file_size))
    except ERRORES_ZIP:
        return 0


def _con_zips(ficheros, hondo, de_paquete):
    """Cada (nombre, datos) de ficheros y, detrás de un .zip sin nada cifrado que cabe en memoria, lo que lleva, como «nombre/dentro» (hasta HONDO_ZIP niveles).
    Salen con un tercer valor: de_paquete para los de ficheros, True para lo de dentro de un .zip (un paquete del usuario: ver informes())."""
    for nombre, datos in ficheros:
        yield nombre, datos, de_paquete
        if isinstance(datos, bytes) and _abre_por_nombre(nombre, hondo) and _sin_cifrar(io.BytesIO(datos)):
            yield from _con_zips(_de_zip(nombre, datos), hondo + 1, True)


def _de_zip(nombre, datos):
    try:
        for dentro, contenido in identificacion.miembros_zip(io.BytesIO(datos), ""):
            yield f"{nombre}/{dentro}", contenido
    except ERRORES_ZIP:  # el .zip ya tiene su informe (su huella, YARA...): lo de dentro que no se puede leer no sale
        return


def informe_de(nombre, datos, sin_red=False, partes=PARTES_ESTATICAS, magika=None, paquete=True):
    """El informe de unos bytes (o un identificacion.Grande) sin fichero propio: el mismo que informes() da para un fichero de un zip, también en lo que se mira a
    fondo si es de un paquete grande (paquete=False: todo a fondo). Lo usa recomposicion, que mide sus componentes de uno en uno."""
    return _informe(nombre, datos, None, 0, sin_red, SECCIONES, None, partes, None, magika or Magika(), paquete)


def _informe(nombre, datos, ruta, indice, sin_red, secciones, avisar, partes, capa_aparte, magika, paquete, aviso_de_paquete=False):
    """El informe de un fichero. datos None: el fichero suelto de ruta, que se lee del disco; si no, bytes o un identificacion.Grande (magika: el de todo el
    paquete). paquete: en un paquete de más de identificacion.A_FONDO_TODO ficheros, lo que no se ejecuta solo (identificacion.a_fondo) se mira por su huella y YARA.
    aviso_de_paquete: el aviso de extensión de un paquete grande aunque sea pequeño (el de una carpeta o un zip sin contraseña)."""
    informe = {"nombre": nombre}
    if avisar:  # la ventana necesita el nombre de cada fichero de un zip antes de recibir sus partes
        avisar(indice, "nombre", nombre)
    listo = _anotador(informe, indice, avisar)
    grande = datos if isinstance(datos, identificacion.Grande) else None
    if datos is None and not identificacion.cabe_en_memoria(tamano := Path(ruta).stat().st_size):  # un fichero suelto que no cabe en memoria
        grande = identificacion.Grande(tamano, lambda: open(ruta, "rb"), Path(ruta))
    de_datos = paquete and datos is not None and grande is None and not identificacion.a_fondo(nombre, datos, magika.identify_bytes(datos).output)
    if "identificacion" in secciones:
        if datos is None:
            ficha = identificacion.identificar(ruta)  # lee el fichero por trozos: vale también si no cabe en memoria
        elif grande is not None:
            ficha = identificacion.identificar_grande(grande, nombre, magika, paquete or aviso_de_paquete)
        else:
            ficha = identificacion.identificar_datos(datos, nombre, magika, paquete or aviso_de_paquete)
        listo("identificacion", ficha)
        # ponytail: una consulta en línea por miembro, y el VirusTotal gratuito admite 4 por minuto: con un zip grande los últimos saldrán «límite».
        # Mejorar: esperar entre consultas o dejar de preguntar a VirusTotal al primer «límite». Un fichero de datos de un paquete no se consulta ({}: miles de
        # texturas agotarían las cuotas; su huella va contra las listas locales)
        listo("en_linea", None if sin_red else {} if de_datos else enlinea.consultar(ficha["sha256"]))
    if "estatico" in secciones:
        if grande is not None:
            _estatico_grande(grande, listo)
        elif datos is None:
            # paquete: el zip entero de un zip sin contraseña grande (sin DIE, que de un zip no saca nada y en uno de 171 MB tardaba minutos); un fichero suelto, False
            _estatico(Path(ruta).read_bytes(), nombre, ruta, listo, partes, capa_aparte, de_paquete_grande=paquete)
        else:
            _estatico(datos, nombre, None, listo, tuple(p for p in partes if p in PARTES_DATOS) if de_datos else partes, capa_aparte, de_datos, paquete)
    listo("veredicto", veredicto.decidir(informe))  # el análisis dinámico, si se hace, lo recalcula con lo suyo (ventana.Puente._dinamico)
    return informe


def indicadores(hosts, sin_red, urls=(), cancelado=None):
    """Los hosts y URLs que tocó la muestra (dinamico.informe()["hosts_muestra"] y ["urls_muestra"]) contrastados con las listas locales de URLhaus y ThreatFox y,
    salvo con sin_red, con la reputación en línea de su host (URLhaus, ThreatFox y VirusTotal: solo sale el host). Todo es JSON, apto para la ventana:

    {"hosts": [{"host", "listas": listas.indicador(host) (None si faltan las dos listas; la tupla pasa a lista en JSON), "en_linea": enlinea.reputacion(host), o None con
    sin_red, "motivo": None, o por qué no se consulta}], "recortado": bool}. Sin repetir y en orden. Lo mal formado y las IP privadas o reservadas (enlinea.no_sale) no
    se consultan en ningún sitio: salen con su "motivo" y sin contar para el tope. De los demás se consultan como mucho TOPE_INDICADORES, y "recortado" dice si hubo más.

    No captura nada: si una lista local está rota, quien llama decide (la ventana no puede perder por eso el informe dinámico entero).

    VirusTotal gratuito admite 4 consultas por minuto: al primer «límite» se reintenta solo VirusTotal, y por el mismo host, cada ESPERA_VT s, como mucho
    ESPERA_VT_MAXIMA s en todo el análisis; pasado ese tiempo, ese host y los que falten quedan con VirusTotal «sin consultar» (no es un fallo ni cuenta como no
    comprobado). URLhaus y ThreatFox se siguen consultando para todos. cancelado (el threading.Event de «Cancelar» en la ventana) corta la espera y lo que falte.
    """
    cuota_agotada, limite_cuota = False, None
    dormir = cancelado.wait if cancelado is not None else time.sleep  # Event.wait da True si se canceló mientras

    def con_cuota(host):
        """enlinea.reputacion(host) con la cuota de VirusTotal controlada."""
        nonlocal cuota_agotada, limite_cuota
        respuesta = enlinea.reputacion(host, ("URLhaus", "ThreatFox") if cuota_agotada else None)
        while not cuota_agotada and respuesta["VirusTotal"]["estado"] == "límite":
            if limite_cuota is None:
                limite_cuota = time.monotonic() + ESPERA_VT_MAXIMA
            pausa = min(ESPERA_VT, limite_cuota - time.monotonic())
            if pausa <= 0 or dormir(pausa):
                cuota_agotada = True
            else:
                respuesta.update(enlinea.reputacion(host, ("VirusTotal",)))
        if cuota_agotada:
            respuesta["VirusTotal"] = {"estado": "sin consultar", "detalle": DETALLE_VT_CUOTA}
        return respuesta

    filas, vistos, consultados, recortado = [], set(), 0, False
    for valor in [*hosts, *urls]:
        if cancelado is not None and cancelado.is_set():
            break
        try:
            _tipo, normal, host = listas.analizar(valor)  # su forma normal: Evil.COM y evil.com. son el mismo host
        except (ValueError, AttributeError):  # AttributeError: no es ni un texto
            normal, host = valor, valor
        if normal in vistos:
            continue
        vistos.add(normal)
        if motivo := enlinea.no_sale(host):
            filas.append({"host": normal, "listas": None, "en_linea": None, "motivo": motivo})
        elif consultados < TOPE_INDICADORES:
            consultados += 1
            local = listas.indicador(normal)
            filas.append({"host": normal, "listas": None if local is None else [local[0], local[1]],  # lista, no tupla: el informe va tal cual a la ventana
                          "en_linea": None if sin_red else con_cuota(host), "motivo": None})
        else:
            recortado = True
    return {"hosts": filas, "recortado": recortado}
