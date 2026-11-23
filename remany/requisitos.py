"""Lista de comprobación: qué tiene ya este equipo para usar remAny entero y, de lo que falta, qué hacer. Lo que se descarga lo instala «remany actualiza»;
lo que no (las claves, una máquina para el dinámico) lo tiene que poner el usuario. Solo mira el disco y las variables de entorno: no usa la red ni arranca nada."""
from remany import actualiza, clave_de_api, dinamico, ember, enlinea, estatico, herramientas, instaladores, listas, vm

ACTUALIZA = "lo instala «remany actualiza» (en la ventana, «Actualizar»)"
SETX = "; ponla con «setx {} tu-clave» y abre una terminal nueva (o vuelve a abrir la ventana)"
DEFENDER = {  # por estado de estatico._puerta(): remAny nunca cambia el ajuste, solo dice cuál es
    "omitido": "el envío automático de muestras está activado, así que remAny no escribe en disco los ficheros de un zip (para ellos no hay Defender, firma, "
               "capa ni DIE). Si quieres, apágalo en Seguridad de Windows > Protección contra virus y amenazas > Envío automático de muestras",
    "no disponible": "no está en este equipo, o PowerShell no puede leer su ajuste de envío de muestras",
}


def lista():
    """[{"que", "ok", "como"}] en el orden en que conviene resolverlos: "como" dice qué hacer si falta ("" si está)."""
    abusech = bool(clave_de_api("REMANY_ABUSECH_KEY"))
    vm_ok, vm_motivo = vm.disponible()
    sandbox_ok, sandbox_motivo = dinamico.disponible()
    puerta = estatico._puerta()  # ~1 s la primera vez (PowerShell lee el ajuste de envío de muestras de Defender); luego lo recuerda unos segundos
    aceptado = actualiza.capesolo_aceptado()
    filas = (
        ("Reglas YARA", (estatico.REGLAS / estatico.REGLAS_ZIP).is_file(), ACTUALIZA),
        ("Modelo EMBER2024", (ember.CARPETA / ember.MODELO).is_file(), ACTUALIZA),
        ("capa (reglas y firmas)", herramientas.datos_capa() is not None, ACTUALIZA),
        ("Detect It Easy", herramientas.ruta("die") is not None, ACTUALIZA),
        # 2026-11-23: lo que usa «Recomponer» para abrir paquetes, que antes no salía aquí y se descubría al fallar
        ("Desempaquetadores de Inno Setup (innoextract e innounp)", bool(herramientas.ruta("innoextract") and herramientas.ruta("innounp")), ACTUALIZA),
        ("7-Zip (para abrir instaladores, MSI, ISO, 7z y RAR al recomponer)", instaladores.siete() is not None,
         "remAny no lo descarga: instálalo desde 7-zip.org (el instalador de siempre: remAny usa su 7z.exe) y vuelve a abrir la ventana"),
        ("Clave de abuse.ch (MalwareBazaar, URLhaus y ThreatFox)", abusech, enlinea.COMO_ABUSECH + SETX.format("REMANY_ABUSECH_KEY")),
        ("Listas de MalwareBazaar, URLhaus y ThreatFox", all((listas.CARPETA / f).is_file() for f in (listas.MALWAREBAZAAR, listas.URLHAUS, listas.THREATFOX)),
         ACTUALIZA if abusech else "antes, la clave de abuse.ch; después " + ACTUALIZA),
        ("Filtro de CIRCL (1 GB)", (listas.CARPETA / listas.CIRCL).is_file(), ACTUALIZA),
        ("Clave de VirusTotal", bool(clave_de_api("REMANY_VT_KEY")), enlinea.COMO_VIRUSTOTAL + SETX.format("REMANY_VT_KEY")),
        ("Microsoft Defender", puerta is None, DEFENDER.get((puerta or {}).get("estado"), "")),
        ("Herramientas del dinámico (Python embebible, Noriben y Process Monitor)", herramientas.datos_invitado() is not None, ACTUALIZA),
        ("Máquina para el dinámico (VM de VMware o Espacio aislado)", vm_ok or sandbox_ok, f"VM de VMware: {vm_motivo}. Espacio aislado: {sandbox_motivo}"),
        ("CAPEsolo, segundo motor del dinámico (solo en la VM de VMware)", aceptado and capesolo_al_dia(),
         ACTUALIZA if aceptado else "no declara licencia, así que nadie da permiso explícito para usarlo y remAny no lo trae. Si aun así lo quieres, ponlo con "
                                    "«setx REMANY_CAPESOLO acepto», abre una terminal nueva (o vuelve a abrir la ventana) y después " + ACTUALIZA),
    )
    # "opcional": lo que no hace falta para usar remAny entero (CAPEsolo, el segundo motor): no cuenta en «Qué falta (N)» y la ventana lo pone aparte
    return [{"que": que, "ok": ok, "como": "" if ok else como, "opcional": que.startswith("CAPEsolo")} for que, ok, como in filas]


def capesolo_al_dia():
    """Si la copia de CAPEsolo que bajó «actualiza» es la de capesolo.json."""
    anotada = herramientas.CARPETA / "capesolo" / "version.txt"
    return anotada.is_file() and anotada.read_text() == actualiza.CAPESOLO["version"]


def texto(filas):
    """La lista para la terminal: [x] lo que está y [ ] lo que falta, con qué hacer; lo opcional que no está, [-] y sin contar como que falte."""
    necesarias = [f for f in filas if not f.get("opcional")]
    falta = sum(not f["ok"] for f in necesarias)
    cabecera = "remAny tiene todo lo que necesita." if not falta else f"Faltan {falta} de {len(necesarias)}:"
    marca = lambda f: "x" if f["ok"] else "-" if f.get("opcional") else " "  # noqa: E731
    return "\n".join([cabecera, *(f"  [{marca(f)}] {f['que']}" + ("" if f["ok"] else f"{' (opcional)' if f.get('opcional') else ''}: {f['como']}") for f in filas)])
