"""Calibración del umbral de VirusTotal para HOSTS (hito 7): RED-VT-ALTO («sospechoso» con veredicto.VT_MALICIOSO motores o más) y la nota RED-VT.

Pregunta a VirusTotal, con el mismo código que remAny (enlinea.virustotal_red: solo sale el dominio o la IP), cuántos motores dan como malo cada host de dos
grupos:
- malware (100): servidores de mando y de descarga de las listas LOCALES de abuse.ch (las que baja «remany actualiza»), sacados al azar con semilla fija:
  40 dominios y 40 IP de mando (botnet_cc) de ThreatFox y 20 hosts de descarga de URLhaus, todos fichados como el indicador exacto.
- benignos (100): la lista de abajo, escrita a mano: sitios muy visitados y, sobre todo, los difíciles: servicios legítimos que el malware usa para
  esconderse (GitHub, Discord, Telegram, Pastebin, Dropbox, CDN, nubes, DNS públicos) y los que contacta Windows al arrancar.

Con eso cuenta, para cada umbral de 1 a 15 motores, cuántos hosts legítimos se marcarían y cuántos de malware no. La clave gratuita admite 4 consultas por
minuto y 500 al día: va una cada ESPERA segundos y lo ya preguntado se guarda en CACHE (fuera del repositorio). Escribe calibracion-vt-red.json junto a sí.
"""
import json
import os
import random
import sys
import time
import zipfile

from remany import DATOS, clave_de_api, enlinea, listas, veredicto

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, AQUI)
from calibrar_vt import detecciones, ESPERA, REINTENTOS, UMBRALES  # noqa: E402  mismo formato y misma cadencia que la de ficheros

CACHE = os.path.join(DATOS, "evaluacion-7.3", "vt-red-cache.json")  # {host: {"estado", "detalle"}}
SALIDA = os.path.join(AQUI, "calibracion-vt-red.json")
SEMILLA = 20261123
BENIGNOS = (
    # muy visitados
    "google.com", "youtube.com", "facebook.com", "wikipedia.org", "amazon.com", "instagram.com", "linkedin.com", "reddit.com", "netflix.com", "bing.com",
    "yahoo.com", "apple.com", "whatsapp.com", "x.com", "twitch.tv", "ebay.com", "zoom.us", "spotify.com", "paypal.com", "adobe.com",
    "elpais.com", "rtve.es", "bbc.co.uk", "nytimes.com", "stackoverflow.com", "mozilla.org", "python.org", "pypi.org", "npmjs.com", "debian.org",
    # Windows y Microsoft
    "microsoft.com", "windowsupdate.com", "update.microsoft.com", "login.microsoftonline.com", "office.com", "live.com", "msftconnecttest.com",
    "ctldl.windowsupdate.com", "settings-win.data.microsoft.com", "dns.msftncsi.com", "go.microsoft.com", "aka.ms", "visualstudio.com", "azureedge.net",
    "windows.net", "msedge.net", "skype.com", "xboxlive.com", "onedrive.live.com", "sharepoint.com",
    # los que el malware usa para esconderse
    "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.github.com", "gitlab.com", "bitbucket.org",
    "discord.com", "cdn.discordapp.com", "discordapp.com", "telegram.org", "api.telegram.org", "t.me", "pastebin.com", "dropbox.com",
    "dl.dropboxusercontent.com", "drive.google.com", "docs.google.com", "storage.googleapis.com", "s3.amazonaws.com", "cloudfront.net",
    "akamaihd.net", "fastly.net", "cloudflare.com", "jsdelivr.net", "unpkg.com", "mediafire.com", "mega.nz", "onedrive.com",
    "ipinfo.io", "api.ipify.org", "ip-api.com", "icanhazip.com", "checkip.amazonaws.com", "ngrok.com", "duckdns.org", "no-ip.com",
    "steamcommunity.com", "store.steampowered.com", "anydesk.com", "teamviewer.com",
    # DNS públicos y otras IP conocidas
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220", "4.2.2.2", "94.140.14.14", "76.76.2.0",
)


def malware():
    """Los 100 hosts de malware, al azar con SEMILLA de las listas locales: 40 dominios y 40 IP de mando de ThreatFox y 20 hosts de descarga de URLhaus."""
    azar = random.Random(SEMILLA)

    def filas(nombre):
        with zipfile.ZipFile(os.path.join(DATOS, "listas", nombre)) as z:
            texto = z.read(listas.INDICADORES).decode("utf-8")
        return [linea.split("\t") for linea in texto.splitlines() if linea and not linea.startswith("#")]

    threatfox, urlhaus = filas(listas.THREATFOX), filas(listas.URLHAUS)
    dominios = sorted({f[0] for f in threatfox if f[1] == "e" and f[2] == "dominio" and f[3] == "botnet_cc"})
    ips = sorted({f[0].split(":")[0] for f in threatfox if f[1] == "e" and f[2] == "ip:puerto" and f[3] == "botnet_cc"})
    descargas = sorted({listas.analizar(f[0])[2] for f in urlhaus if f[1] == "e" and f[2] == "url"} - set(BENIGNOS))
    return azar.sample(dominios, 40) + azar.sample(ips, 40) + azar.sample(descargas, 20)


def preguntar(pendientes, cache, clave):
    for i, host in enumerate(pendientes, 1):
        indicador = listas.analizar(host)
        for intento in range(REINTENTOS + 1):
            try:
                respuesta = enlinea.virustotal_red(indicador, clave)
            except Exception as error:  # como en enlinea._preguntar: nunca rompe la calibración
                respuesta = {"estado": "error", "detalle": enlinea._motivo(error)}
            if respuesta["estado"] not in ("límite", "error") or intento == REINTENTOS:
                break
            time.sleep(60)
        if respuesta["estado"] not in ("límite", "error"):  # lo fallido no se guarda: se vuelve a preguntar la próxima vez
            cache[host] = respuesta
            with open(CACHE, "w", encoding="utf-8") as f:
                json.dump(cache, f)
        print(f"  {i}/{len(pendientes)} {host}: {respuesta['estado']} ({respuesta['detalle']})", flush=True)
        time.sleep(ESPERA)


def calcular(grupos, cache):
    filas = {grupo: [{"host": h, "cuenta": detecciones(cache.get(h))} for h in lista] for grupo, lista in grupos.items()}
    con = {grupo: [f["cuenta"][0] for f in lista if f["cuenta"]] for grupo, lista in filas.items()}
    tabla = [{"umbral": u, "malware_detectado": sum(d >= u for d in con["malware"]), "benignos_marcados": sum(d >= u for d in con["benignos"])} for u in UMBRALES]
    return {
        "umbral_actual": veredicto.VT_MALICIOSO,
        "con_datos": {g: len(v) for g, v in con.items()},
        "sin_datos": {g: sum(1 for f in v if not f["cuenta"]) for g, v in filas.items()},
        "benignos_con_alguno": sorted(((f["host"], f["cuenta"][0]) for f in filas["benignos"] if f["cuenta"] and f["cuenta"][0]), key=lambda x: -x[1]),
        "tabla": tabla,
        "hosts": filas,
    }


def main():
    clave = clave_de_api("REMANY_VT_KEY")
    if not clave:
        sys.exit("error: falta REMANY_VT_KEY")
    grupos = {"malware": malware(), "benignos": list(BENIGNOS)}
    assert len(grupos["benignos"]) == len(set(grupos["benignos"])) == 100, len(set(grupos["benignos"]))
    cache = {}
    if os.path.isfile(CACHE):
        with open(CACHE, encoding="utf-8") as f:
            cache = json.load(f)
    pendientes = list(dict.fromkeys(h for lista in grupos.values() for h in lista if h not in cache))
    print(f"{sum(map(len, grupos.values()))} hosts; {len(pendientes)} por preguntar (~{len(pendientes) * ESPERA / 60:.0f} min)", flush=True)
    preguntar(pendientes, cache, clave)
    resultado = calcular(grupos, cache)
    with open(SALIDA, "w", encoding="utf-8") as f:
        json.dump(resultado, f, indent=2, ensure_ascii=False)
    print(json.dumps({k: v for k, v in resultado.items() if k != "hosts"}, indent=2, ensure_ascii=False))
    print(f"escrito {SALIDA}")


if __name__ == "__main__":
    main()
