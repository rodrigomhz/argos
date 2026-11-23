# Se lanza con: python tests/test_requisitos.py (no usa la red ni toca tus datos: las carpetas de remAny apuntan a una temporal vacía y las claves, las máquinas y
# Defender son falsos)
import os
import tempfile
from pathlib import Path
from unittest import mock

from remany import dinamico, ember, estatico, herramientas, instaladores, listas, requisitos, vm

with tempfile.TemporaryDirectory() as vacia:
    vacia = Path(vacia)
    carpetas = mock.patch.multiple(estatico, REGLAS=vacia), mock.patch.multiple(ember, CARPETA=vacia), mock.patch.multiple(listas, CARPETA=vacia), \
        mock.patch.multiple(herramientas, CARPETA=vacia, INVITADO=vacia)
    for parche in carpetas:
        parche.start()

    CAPESOLO = "CAPEsolo, segundo motor del dinámico (solo en la VM de VMware)"

    SIETE = "7-Zip (para abrir instaladores, MSI, ISO, 7z y RAR al recomponer)"
    INNO = "Desempaquetadores de Inno Setup (innoextract e innounp)"

    def con(claves=(), vm_=(False, "no hay VM"), sandbox=(False, "no hay wsb"), puerta=None, capesolo=False, siete=None):
        entorno = {**{n: "x" for n in claves}, **({"REMANY_CAPESOLO": "acepto"} if capesolo else {})}
        with mock.patch.dict(os.environ, entorno), mock.patch.object(vm, "disponible", lambda: vm_), mock.patch.object(instaladores, "siete", lambda: siete), \
                mock.patch.object(dinamico, "disponible", lambda: sandbox), mock.patch.object(estatico, "_puerta", lambda: puerta):
            for nombre in ("REMANY_ABUSECH_KEY", "ARGOS_ABUSECH_KEY", "REMANY_VT_KEY", "ARGOS_VT_KEY", "REMANY_CAPESOLO"):
                if nombre not in entorno:
                    os.environ.pop(nombre, None)
            return {f["que"]: f for f in requisitos.lista()}

    # 1. Un equipo recién instalado: falta todo y cada cosa dice qué hacer
    filas = con(puerta={"estado": "omitido", "detalle": ""})
    assert not any(f["ok"] for f in filas.values()), [q for q, f in filas.items() if f["ok"]]
    assert all(f["como"] for f in filas.values()), "lo que falta tiene que decir qué hacer"
    assert "setx REMANY_VT_KEY" in filas["Clave de VirusTotal"]["como"]
    assert "setx REMANY_ABUSECH_KEY" in filas["Clave de abuse.ch (MalwareBazaar, URLhaus y ThreatFox)"]["como"]
    listas_ = filas["Listas de MalwareBazaar, URLhaus y ThreatFox"]["como"]
    assert listas_.startswith("antes, la clave de abuse.ch"), "sin clave, actualizar no baja las listas: primero la clave"
    maquina = filas["Máquina para el dinámico (VM de VMware o Espacio aislado)"]["como"]
    assert "no hay VM" in maquina and "no hay wsb" in maquina, "los dos motivos"
    assert "Envío automático de muestras" in filas["Microsoft Defender"]["como"]
    assert filas["Reglas YARA"]["como"] == requisitos.ACTUALIZA
    assert "no declara licencia" in filas[CAPESOLO]["como"] and "setx REMANY_CAPESOLO acepto" in filas[CAPESOLO]["como"], "sin aceptarlo: cómo aceptarlo"
    texto = requisitos.texto(list(filas.values()))
    # CAPEsolo es opcional: no cuenta en «Faltan N de M» y sale con [-]
    assert [f["que"] for f in filas.values() if f["opcional"]] == [CAPESOLO], filas
    assert texto.startswith(f"Faltan {len(filas) - 1} de {len(filas) - 1}:") and "  [ ] Clave de VirusTotal: " in texto and f"  [-] {CAPESOLO} (opcional): " in texto, texto

    # 2. Con la clave de abuse.ch, las listas ya solo esperan a «actualiza»; con una de las dos máquinas basta; lo que está no dice nada
    filas = con(claves=("REMANY_ABUSECH_KEY",), sandbox=(True, ""))
    assert filas["Clave de abuse.ch (MalwareBazaar, URLhaus y ThreatFox)"] == {"que": "Clave de abuse.ch (MalwareBazaar, URLhaus y ThreatFox)", "ok": True, "como": "", "opcional": False}
    assert filas["Listas de MalwareBazaar, URLhaus y ThreatFox"]["como"] == requisitos.ACTUALIZA
    assert filas["Máquina para el dinámico (VM de VMware o Espacio aislado)"]["ok"]
    assert filas["Microsoft Defender"]["ok"]
    assert not filas["Clave de VirusTotal"]["ok"]

    # 3. Lo que baja «actualiza», en cuanto está en el disco, sale marcado
    (vacia / estatico.REGLAS_ZIP).write_bytes(b"x")
    (vacia / ember.MODELO).write_bytes(b"x")
    for parte in herramientas.PARTES_INVITADO:
        (vacia / parte).mkdir()
        (vacia / parte / "version.txt").write_text("1")
    filas = con()
    assert filas["Reglas YARA"]["ok"] and filas["Modelo EMBER2024"]["ok"]
    assert filas["Herramientas del dinámico (Python embebible, Noriben y Process Monitor)"]["ok"]
    assert not filas["capa (reglas y firmas)"]["ok"] and not filas["Detect It Easy"]["ok"]

    # 3a. 2026-11-23: lo que usa «Recomponer» para abrir paquetes. Los desempaquetadores de Inno Setup cuentan con los dos (los baja «actualiza»); 7-Zip, si está
    # instalado (remAny no lo descarga: la fila dice de dónde sacarlo)
    assert filas[INNO]["como"] == requisitos.ACTUALIZA and "7-zip.org" in filas[SIETE]["como"] and not filas[SIETE]["ok"]
    (vacia / "innoextract").mkdir()
    (vacia / "innoextract" / "innoextract.exe").write_bytes(b"x")
    assert not con()[INNO]["ok"], "con uno solo, no"
    (vacia / "innounp").mkdir()
    (vacia / "innounp" / "innounp.exe").write_bytes(b"x")
    assert con()[INNO]["ok"] and con(siete=r"C:\Program Files\7-Zip\7z.exe")[SIETE] == {"que": SIETE, "ok": True, "como": "", "opcional": False}

    # 3b. CAPEsolo: aceptado y sin copia, lo baja «actualiza»; con la copia de capesolo.json, está; una copia de otra versión, no
    assert con(capesolo=True)[CAPESOLO] == {"que": CAPESOLO, "ok": False, "como": requisitos.ACTUALIZA, "opcional": True}
    (vacia / "capesolo").mkdir()
    (vacia / "capesolo" / "version.txt").write_text(requisitos.actualiza.CAPESOLO["version"])
    assert con(capesolo=True)[CAPESOLO]["ok"] and not con()[CAPESOLO]["ok"], "con la copia pero sin aceptarlo (quitó la variable) no cuenta"
    (vacia / "capesolo" / "version.txt").write_text("0.0.1")
    assert not con(capesolo=True)[CAPESOLO]["ok"]

    # 4. Todo puesto: una sola línea arriba
    todo = [{"que": "A", "ok": True, "como": ""}, {"que": "B", "ok": True, "como": ""}]
    assert requisitos.texto(todo) == "remAny tiene todo lo que necesita.\n  [x] A\n  [x] B"

    for parche in carpetas:
        parche.stop()

# 5. La ventana: el puente la entrega tal cual, un fallo es un rechazo sin traza, está expuesto y la página la pide al arrancar y tras «Actualizar»
from remany import ventana  # noqa: E402

with mock.patch.object(requisitos, "lista", lambda: todo):
    assert ventana.Puente.requisitos(None) == {"ok": True, "filas": todo}
with mock.patch.object(requisitos, "lista", mock.Mock(side_effect=OSError("C:\\Users\\alguien"))), mock.patch.object(ventana.registro, "exception"):
    assert ventana.Puente.requisitos(None) == {"ok": False, "motivo": "No se pudo comprobar qué falta"}
fuente = Path(ventana.__file__).read_text(encoding="utf-8")
assert "puente.requisitos," in fuente.split("ventana.expose(")[1].split("\n")[0]
pagina = (Path(ventana.__file__).parent / "ventana.html").read_text(encoding="utf-8")
assert pagina.count("pintarRequisitos();") == 2 and 'llamar("requisitos")' in pagina

print("OK")
