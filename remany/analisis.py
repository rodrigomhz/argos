"""El motor de remAny: analiza y devuelve datos, no imprime nada. La terminal (__main__) y la ventana usan el mismo."""
import contextlib
import json
import time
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
TOPE_INDICADORES = 20  # hosts de la muestra que se consultan (listas locales y en línea); con más, el resto se queda sin consultar y el resultado lo dice
ESPERA_VT = 15  # s entre reintentos de VirusTotal cuando contesta «límite»
ESPERA_VT_MAXIMA = 60  # s como máximo esperando a la cuota desde el primer «límite»; luego el resto queda sin consultar
DETALLE_VT_CUOTA = "sin consultar por la cuota gratuita (4 por minuto)"


class ErrorAnalisis(Exception):
    """No se pudo ni empezar a analizar (contraseña mala, zip roto). El texto es el que se le enseña al usuario."""


def puntuar_ember(datos, es_pe):
    """Como capa: solo los ejecutables de Windows (PE) se puntúan. Trabaja con los bytes en memoria, sirve para un zip."""
    return ember.puntuar(datos) if es_pe else {"estado": "no aplica", "detalle": "solo ejecutables de Windows (PE)"}


def miembros(ruta, clave):
    """[(nombre, bytes)] de cada fichero del zip; ErrorAnalisis si la contraseña o el zip fallan."""
    try:
        return list(identificacion.miembros_zip(ruta, clave))
    except RuntimeError:  # pyzipper lo lanza con la contraseña mala o vacía
        raise ErrorAnalisis("contraseña incorrecta") from None
    except pyzipper.BadZipFile:  # ojo: no es zipfile.BadZipFile, pyzipper lleva su propia copia
        raise ErrorAnalisis("el fichero no es un zip válido o está roto") from None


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


def _estatico(datos, nombre, ruta, listo, partes):
    """Las partes del estático de unos bytes. ruta: el fichero en el disco; None si solo están en memoria (un miembro de un zip). partes: las que se calculan (ver informes)."""
    def calcular(parte, hacer):
        """Anota la parte: hacer() si se pidió; si no, NO_PEDIDO o None, sin calcular nada. Devuelve lo anotado."""
        valor = hacer() if parte in partes else NO_PEDIDO if parte in ("defender", "ember", "die", "capa") else None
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
        calcular("die", lambda: sin_copia.no_aplicado if sin_copia else herramientas.die(ruta))
        calcular("capa", lambda: sin_copia.no_aplicado if sin_copia else herramientas.capa(ruta) if es_pe else SIN_CAPA)


def analizar(ruta, clave=None, sin_red=False, secciones=SECCIONES, avisar=None, partes=PARTES_ESTATICAS):
    """Un informe (dict) por fichero analizado: uno si es suelto, uno por miembro si hay clave (el zip se lee en memoria, nunca se extrae).

    Cada informe lleva "nombre" y, según secciones: "identificacion" y "en_linea" (None con sin_red), "estatico" (un dict con
    PARTES_ESTATICAS: pe, firma, suplantacion... lo que no aplica sale None) y siempre, la última, "veredicto" (veredicto.decidir sobre lo anterior; lo que no se
    calculó sale en su "no_comprobado"). Todo es JSON: se puede pasar tal cual a la ventana.
    avisar(indice, parte, valor), si se da, se llama primero con ("nombre", nombre) y después en cuanto cada parte está lista, de la
    barata a la cara: identificacion, en_linea, pe, firma, suplantacion, defender, yara, ember, die, capa y veredicto (indice es la posición del
    fichero en la lista que se devuelve). ErrorAnalisis si la contraseña es mala o el zip está roto. partes: ver informes().
    Si avisar lanza una excepción, el análisis se interrumpe y esta sube tal cual (la ventana cancela así, entre una parte y la siguiente).
    """
    return list(informes(ruta, clave, sin_red, secciones, avisar, partes))


def informes(ruta, clave=None, sin_red=False, secciones=SECCIONES, avisar=None, partes=PARTES_ESTATICAS):
    """Lo mismo que analizar(), pero entrega cada informe en cuanto está: la terminal imprime un fichero de un zip mientras se analiza el siguiente.

    ErrorAnalisis (contraseña mala, zip roto) salta al pedir el primero, antes de que haya nada que imprimir.
    ruta: un fichero del disco o, con clave, un zip; el zip también puede ser un objeto de archivo en memoria (io.BytesIO), que se lee sin tocar el disco
    (así le pasa recomposicion lo que mide; un zip sin cifrar va con clave="", no con None).
    partes: cuáles de PARTES_ESTATICAS se calculan. Por defecto todas, y entonces nada cambia para la terminal ni la ventana. Las que no se piden no se calculan
    (capa tarda ~90 s por ejecutable) y salen NO_PEDIDO (defender, ember, die, capa) o None (las demás). pe se calcula siempre: de él depende qué aplica a las demás.
    El veredicto se calcula igual sobre lo que haya: lo no pedido sale en su "no_comprobado", y con partes incompletas no vale como veredicto del fichero.
    """
    if not set(partes) <= set(PARTES_ESTATICAS):
        raise ValueError(f"partes que no existen: {sorted(set(partes) - set(PARTES_ESTATICAS))}")
    # (nombre, bytes); bytes None = el fichero se queda en el disco y se lee de ahí
    ficheros = [(Path(ruta).name, None)] if clave is None else miembros(ruta, clave)
    # Un Magika para todo el zip (cargar el modelo cuesta); un fichero suelto lo crea identificacion.identificar
    magika = Magika() if clave is not None and "identificacion" in secciones else None
    for indice, (nombre, datos) in enumerate(ficheros):
        informe = {"nombre": nombre}
        if avisar:  # la ventana necesita el nombre de cada fichero de un zip antes de recibir sus partes
            avisar(indice, "nombre", nombre)
        listo = _anotador(informe, indice, avisar)
        if "identificacion" in secciones:
            ficha = identificacion.identificar(ruta) if datos is None else identificacion.identificar_datos(datos, nombre, magika)
            listo("identificacion", ficha)
            # ponytail: una consulta en línea por miembro, y el VirusTotal gratuito admite 4 por minuto: con un zip grande los últimos saldrán «límite».
            # Mejorar: esperar entre consultas o dejar de preguntar a VirusTotal al primer «límite»
            listo("en_linea", None if sin_red else enlinea.consultar(ficha["sha256"]))
        if "estatico" in secciones:
            if datos is None:
                # ponytail: el fichero entero en memoria; los ejecutables suelen ocupar poco
                _estatico(Path(ruta).read_bytes(), nombre, ruta, listo, partes)
            else:
                _estatico(datos, nombre, None, listo, partes)
        listo("veredicto", veredicto.decidir(informe))  # el análisis dinámico, si se hace, lo recalcula con lo suyo (ventana.Puente._dinamico)
        yield informe


def indicadores(hosts, sin_red, urls=()):
    """Los hosts y URLs que tocó la muestra (dinamico.informe()["hosts_muestra"] y ["urls_muestra"]) contrastados con las listas locales de URLhaus y ThreatFox y,
    salvo con sin_red, con la reputación en línea de su host (URLhaus, ThreatFox y VirusTotal: solo sale el host). Todo es JSON, apto para la ventana:

    {"hosts": [{"host", "listas": listas.indicador(host) (None si faltan las dos listas; la tupla pasa a lista en JSON), "en_linea": enlinea.reputacion(host), o None con
    sin_red, "motivo": None, o por qué no se consulta}], "recortado": bool}. Sin repetir y en orden. Lo mal formado y las IP privadas o reservadas (enlinea.no_sale) no
    se consultan en ningún sitio: salen con su "motivo" y sin contar para el tope. De los demás se consultan como mucho TOPE_INDICADORES, y "recortado" dice si hubo más.

    No captura nada: si una lista local está rota, quien llama decide (la ventana no puede perder por eso el informe dinámico entero).

    VirusTotal gratuito admite 4 consultas por minuto: al primer «límite» se espera como mucho ESPERA_VT_MAXIMA, en tramos de ESPERA_VT, reintentando solo
    VirusTotal; si sigue limitando, el resto de hosts queda con «sin consultar» (no es un fallo ni cuenta como no comprobado). URLhaus y ThreatFox se siguen
    consultando para todos.
    """
    cuota_agotada, limite_cuota = False, None

    def con_cuota(host):
        """La respuesta en línea de un host, con la cuota de VirusTotal controlada; al agotarse, el resto de hosts no lo consulta."""
        nonlocal cuota_agotada, limite_cuota
        if cuota_agotada:
            respuesta = enlinea.reputacion(host, con_vt=False)
            if isinstance(respuesta, dict):
                respuesta["VirusTotal"] = {"estado": "sin consultar", "detalle": DETALLE_VT_CUOTA}
            return respuesta
        respuesta = enlinea.reputacion(host)
        vt = respuesta.get("VirusTotal") if isinstance(respuesta, dict) else None
        if not isinstance(vt, dict) or vt.get("estado") != "límite":
            return respuesta
        if limite_cuota is None:
            limite_cuota = time.monotonic() + ESPERA_VT_MAXIMA
        pausa = min(ESPERA_VT, limite_cuota - time.monotonic())
        if pausa <= 0:
            cuota_agotada = True
            respuesta["VirusTotal"] = {"estado": "sin consultar", "detalle": DETALLE_VT_CUOTA}
            return respuesta
        time.sleep(pausa)
        clave = enlinea.clave_de_api("REMANY_VT_KEY")
        try:
            vt = enlinea.virustotal_red(host, clave) if clave else {"estado": "sin clave", "detalle": "sin clave"}
        except Exception as error:  # sin red, tiempo agotado...: como enlinea._preguntar
            vt = {"estado": "error", "detalle": enlinea._motivo(error)}
        respuesta["VirusTotal"] = vt
        if isinstance(vt, dict) and vt.get("estado") == "límite":
            cuota_agotada = True
            respuesta["VirusTotal"] = {"estado": "sin consultar", "detalle": DETALLE_VT_CUOTA}
        return respuesta

    filas, vistos, consultados, recortado = [], set(), 0, False
    for valor in [*hosts, *urls]:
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
