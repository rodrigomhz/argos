# Se lanza con: python tests/test_analisis.py (usa notepad.exe y el Defender del propio Windows; capa, DIE, YARA, EMBER y Defender se sustituyen por
# falsos donde importa el orden o lo que se llama, y van de verdad con los dos ficheros de texto del zip. No usa la red ni toca tu remany-datos)
import contextlib
import hashlib
import io
import json
import shutil
import tempfile
from pathlib import Path
from unittest import mock

import pyzipper

from remany import analisis, ember, enlinea, estatico, herramientas, identificacion, listas, veredicto
from remany.analisis import ErrorAnalisis

notepad = r"C:\Windows\System32\notepad.exe"
listas.CARPETA = Path("carpeta-que-no-existe")  # sin listas: el test no depende de ellas
estatico.consentimiento_muestras = lambda: 2  # la puerta de Defender abierta, lo diga el Windows que sea (test_defender prueba la puerta)
ORDEN = ["nombre", "identificacion", "en_linea", "pe", "firma", "suplantacion", "defender", "yara", "ember", "die", "capa", "veredicto"]
tmp = Path(tempfile.mkdtemp(prefix="remany-test-analisis-"))


class SeLlamo(BaseException):
    """BaseException a propósito: consultar() se traga las Exception, y esto tiene que reventar el test si alguien llega a llamar."""


def reventar(*args, **kwargs):
    raise SeLlamo(f"no debía llamarse: {args}")


def zip_aes(nombre, miembros, clave=b"infected"):
    ruta = tmp / nombre
    with pyzipper.AESZipFile(ruta, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(clave)
        for miembro, contenido in miembros.items():
            z.writestr(miembro, contenido)
    return str(ruta)


def sustituir(pila, modulo, **nuevos):
    for nombre, nuevo in nuevos.items():
        pila.enter_context(mock.patch.object(modulo, nombre, nuevo))


try:
    # 1. Un zip AES con dos ficheros inofensivos: dos informes, con lo de verdad (Magika, Defender, YARA, DIE) y todo en JSON
    texto = zip_aes("dos.zip", {"uno.txt": b"hola remany", "dos.txt": b"adios remany"})
    informes = analisis.analizar(texto, "infected", sin_red=True)
    assert [i["nombre"] for i in informes] == ["uno.txt", "dos.txt"], informes
    assert informes[0]["identificacion"]["sha256"] == hashlib.sha256(b"hola remany").hexdigest()
    assert informes[1]["identificacion"]["sha256"] == hashlib.sha256(b"adios remany").hexdigest()
    for informe in informes:
        assert informe["en_linea"] is None  # con sin_red
        e = informe["estatico"]
        assert list(e) == list(analisis.PARTES_ESTATICAS), list(e)
        assert e["pe"] is None and e["firma"] is None and e["suplantacion"] is None and e["ember"]["estado"] == "no aplica"
        assert e["defender"]["estado"] == "sin amenazas" and e["capa"]["estado"] == "no aplica", e
        assert e["yara"] in ([], None) and e["die"]["estado"] in ("ok", "no disponible"), e
    assert json.loads(json.dumps(informes)) == informes  # serializable, y sin tuplas (volverían como listas)
    for informe in informes:  # el veredicto, la última parte: lo mismo que decidir sobre todo lo demás; sin nada que alarme, «sin indicios» y con lo que no se pudo comprobar
        assert list(informe)[-1] == "veredicto" and informe["veredicto"] == veredicto.decidir({k: v for k, v in informe.items() if k != "veredicto"}), informe
        assert informe["veredicto"]["veredicto"] == "sin indicios" and "consulta en línea de la huella: omitida (sin red)" in informe["veredicto"]["no_comprobado"], informe["veredicto"]
    assert not list(Path(tempfile.gettempdir()).glob("remany-defender-*"))  # la copia temporal se borra

    # 2. Un fichero suelto es un informe, sobre el fichero del disco: pe y firma de verdad, lo demás falso para anotar el orden y qué ruta ve cada parte
    avisos, rutas = [], []
    firma_real = estatico.verificar_firma

    def avisar(indice, parte, valor):
        avisos.append((indice, parte, valor))

    def vista(nombre, resultado):
        def falsa(ruta, *args, **kwargs):
            # en cuanto cada parte está lista se avisa, sin esperar a las caras: al llegar a capa, ya se había avisado de todas las anteriores
            rutas.append((nombre, str(ruta), kwargs.get("puerta"), [parte for _, parte, _ in avisos]))
            return resultado
        return falsa

    with contextlib.ExitStack() as pila:
        sustituir(pila, estatico, defender=vista("defender", {"estado": "sin amenazas", "detalle": ""}),
                  verificar_firma=lambda ruta: rutas.append(("firma", str(ruta), None, None)) or firma_real(ruta),
                  yara=lambda datos: [("Regla_X", "una regla"), ("Otra", "")])  # tuplas: tienen que salir como listas
        sustituir(pila, ember, puntuar=lambda datos: {"estado": "ok", "puntuacion": 0.03})
        sustituir(pila, herramientas, die=vista("die", {"estado": "ok", "detectado": {"compilador": ["MSVC"], "lenguaje": [], "empaquetador": []}}),
                  capa=vista("capa", {"estado": "ok", "capacidades": [("hijack thread", "T1055.003 Thread Execution Hijacking")]}))
        [informe] = analisis.analizar(notepad, sin_red=True, avisar=avisar)
        assert [(i, p) for i, p, _ in avisos] == [(0, p) for p in ORDEN], avisos
        assert rutas[-1][3] == ORDEN[:-2] and rutas[-2][3] == ORDEN[:-3], rutas  # capa no arranca hasta que DIE y todo lo anterior se ha avisado (y el veredicto, hasta después de capa)
        assert {nombre: ruta for nombre, ruta, *_ in rutas} == {n: notepad for n in ("firma", "defender", "die", "capa")}, rutas  # el fichero, sin copiar
        assert [puerta for nombre, _, puerta, _ in rutas if nombre == "defender"] == [True]  # un fichero suelto pasa por la puerta de Defender
    assert informe["nombre"] == "notepad.exe" and informe["en_linea"] is None
    assert informe["estatico"]["pe"]["arquitectura"] == "x64 (64 bits)" and informe["estatico"]["firma"]["estado"] == "válida", informe["estatico"]
    assert informe["estatico"]["suplantacion"] == [] and informe["estatico"]["ember"]["puntuacion"] == 0.03
    assert informe["estatico"]["yara"] == [["Regla_X", "una regla"], ["Otra", ""]]  # listas, no tuplas
    assert informe["estatico"]["capa"]["capacidades"] == [["hijack thread", "T1055.003 Thread Execution Hijacking"]]
    assert json.loads(json.dumps(informe)) == informe
    assert [valor for _, parte, valor in avisos if parte == "pe"] == [informe["estatico"]["pe"]]  # lo avisado es lo devuelto
    assert [valor for _, parte, valor in avisos if parte == "veredicto"] == [informe["veredicto"]]
    assert informe["veredicto"]["veredicto"] == "sospechoso" and [r["id"] for r in informe["veredicto"]["reglas"]] == ["YARA"], informe["veredicto"]  # las dos reglas de YARA falsas; EMBER da 0,03, por debajo de su umbral

    # 3. Un miembro de un zip: se analiza una sola copia temporal para firma, Defender, capa y DIE (que se borra), sin la puerta repetida; con la puerta cerrada, nada se escribe
    mixto = zip_aes("mixto.zip", {"nota.txt": b"hola remany", "notepad.exe": Path(notepad).read_bytes()})
    avisos.clear()
    rutas.clear()
    with contextlib.ExitStack() as pila:
        sustituir(pila, estatico, defender=vista("defender", {"estado": "sin amenazas", "detalle": ""}),
                  verificar_firma=lambda ruta: rutas.append(("firma", str(ruta), None, None)) or firma_real(ruta), yara=lambda datos: [])
        sustituir(pila, ember, puntuar=lambda datos: {"estado": "ok", "puntuacion": 0.5})
        sustituir(pila, herramientas, die=vista("die", {"estado": "ok", "detectado": {}}), capa=vista("capa", {"estado": "ok", "capacidades": []}))
        informes = analisis.analizar(mixto, "infected", sin_red=True, avisar=avisar)
        assert [i["nombre"] for i in informes] == ["nota.txt", "notepad.exe"]
        assert [(i, p) for i, p, _ in avisos] == [(i, p) for i in (0, 1) for p in ORDEN], avisos
        # El texto no es PE: sin firma ni capa. Para cada miembro, todo lo que pide el disco ve la misma copia (con el nombre seguro, no el del zip)
        assert [nombre for nombre, *_ in rutas] == ["defender", "die", "firma", "defender", "die", "capa"], rutas
        (copia_texto,), (copia_pe,) = ({ruta for _, ruta, *_ in grupo} for grupo in (rutas[:2], rutas[2:]))
        assert Path(copia_texto).name == "muestra.txt" and Path(copia_pe).name == "muestra.exe", (copia_texto, copia_pe)
        assert Path(copia_texto).parent != Path(copia_pe).parent and all(Path(c).parent.name.startswith("remany-defender-") for c in (copia_texto, copia_pe))
        assert not Path(copia_texto).exists() and not Path(copia_pe).exists() and not list(Path(tempfile.gettempdir()).glob("remany-defender-*"))  # se borran
    # copia_temporal ya pasó la puerta de Defender antes de escribir: Defender no la repite
    assert [puerta for nombre, _, puerta, _ in rutas if nombre == "defender"] == [False, False]
    assert informes[0]["estatico"]["firma"] is None and informes[1]["estatico"]["firma"]["estado"] == "válida"
    assert informes[1]["estatico"]["suplantacion"] == [] and informes[1]["estatico"]["capa"] == {"estado": "ok", "capacidades": []}
    assert informes[0]["estatico"]["capa"]["estado"] == "no aplica"

    # ...y con el envío automático de muestras activado (1) no se escribe nada: Defender «omitido», firma sin leer, capa y DIE «no aplicado»
    rutas.clear()
    with contextlib.ExitStack() as pila:
        sustituir(pila, estatico, consentimiento_muestras=lambda: 1, defender=reventar, verificar_firma=reventar, yara=lambda datos: [])
        sustituir(pila, ember, puntuar=lambda datos: {"estado": "ok", "puntuacion": 0.5})
        sustituir(pila, herramientas, die=reventar, capa=reventar)
        sustituir(pila, tempfile, TemporaryDirectory=reventar)
        avisos.clear()
        _, pe = analisis.analizar(mixto, "infected", sin_red=True, secciones=("estatico",), avisar=avisar)
    e = pe["estatico"]
    assert e["defender"]["estado"] == "omitido" and e["firma"] is None and e["suplantacion"] == [], e
    assert e["die"] == e["capa"] and e["capa"]["estado"] == "no aplicado" and "no escribe la muestra en disco" in e["capa"]["detalle"], e
    assert [p for i, p, _ in avisos if i == 1] == [p for p in ORDEN if p not in ("identificacion", "en_linea")]  # se avisa de todas igual
    # el veredicto lo dice: Defender omitido, la firma sin leer y, con solo el estático, que la identificación no se ejecutó
    assert pe["veredicto"]["veredicto"] == "sin indicios", pe["veredicto"]
    for esperado in ("Microsoft Defender: omitido (el envío automático de muestras está activado)", "firma y suplantación: sin verificar (el fichero está en memoria)",
                     "identificación (huellas, tipo, listas locales) y consulta en línea de la huella: no se ejecutaron"):
        assert esperado in pe["veredicto"]["no_comprobado"], pe["veredicto"]

    # 4. Con sin_red no sale ninguna petición; sin él, sí (si no, este test no vería nada)
    suelto = tmp / "suelto.txt"
    suelto.write_bytes(b"hola remany")
    with mock.patch.object(enlinea, "abrir", reventar):
        [informe] = analisis.analizar(str(suelto), sin_red=True, secciones=("identificacion",))
        assert informe["en_linea"] is None
        assert len(analisis.analizar(mixto, "infected", sin_red=True, secciones=("identificacion",))) == 2  # también por miembro
    peticiones = []

    def abrir_sin_red(url, *args, **kwargs):
        peticiones.append(url)
        raise OSError("sin red de prueba")

    with mock.patch.object(enlinea, "abrir", abrir_sin_red):
        [informe] = analisis.analizar(str(suelto), secciones=("identificacion",))
    assert len(peticiones) >= 1 and "hashlookup.circl.lu" in peticiones[0], peticiones  # CIRCL no pide clave: siempre se le pregunta
    assert set(informe["en_linea"]) == {"CIRCL", "MalwareBazaar", "VirusTotal"} and json.loads(json.dumps(informe)) == informe

    # 5. Contraseña mala o zip roto: ErrorAnalisis con el texto de siempre, y sin avisar de nada
    avisos.clear()
    for clave, ruta, texto_error in (
        ("mala", texto, "contraseña incorrecta"),
        ("", texto, "contraseña incorrecta"),
        ("infected", str(suelto), "el fichero no es un zip válido o está roto"),
    ):
        try:
            analisis.analizar(ruta, clave, sin_red=True, avisar=avisar)
            raise AssertionError("tendría que haber fallado")
        except ErrorAnalisis as error:
            assert str(error) == texto_error, error
    assert avisos == []
    # 5b. Sin topes fijos (2026-11-24; antes, 500 ficheros y 1 GiB): una bomba zip se rechaza por lo que es y antes de leer nada. a) Ficheros que se pisan: lo que
    # dicen ocupar comprimidos pasa de lo que ocupa el zip (aquí, haciéndole creer que el zip ocupa 10 bytes)
    from remany import identificacion  # noqa: E402

    leidos = []
    with mock.patch.object(pyzipper.AESZipFile, "read", lambda *a, **k: leidos.append(a) or b""), mock.patch.object(identificacion, "_tamano", lambda f: 10):
        try:
            analisis.analizar(texto, "infected", sin_red=True, avisar=avisar)
            raise AssertionError("tendría que haber fallado")
        except ErrorAnalisis as error:
            assert "se pisan unos a otros" in str(error) and "bomba zip" in str(error) and "no se abre" in str(error), error
    assert avisos == [] and leidos == [], "no se lee ningún fichero antes de comprobarlo"
    # b) Uno que no cabe en memoria y se comprime más que ningún fichero de verdad (ceros en bzip2: miles de veces); si cabe, se lee (el relleno de ceros es un truco
    # del malware para que los antivirus no lo miren, y se analiza)
    ceros = tmp / "ceros.zip"
    with pyzipper.AESZipFile(ceros, "w", compression=pyzipper.ZIP_BZIP2, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"infected")
        z.writestr("ceros.bin", b"\0" * 20_000_000)
    with mock.patch.object(identificacion, "cabe_en_memoria", lambda tamano: tamano < 1_000_000):
        try:
            list(identificacion.miembros_zip(str(ceros), "infected"))
            raise AssertionError("tendría que haber fallado")
        except identificacion.ZipBomba as error:
            assert "veces más que comprimido" in str(error), error
    [(nombre, datos)] = identificacion.miembros_zip(str(ceros), "infected")
    assert nombre == "ceros.bin" and datos == b"\0" * 20_000_000
    # c) Sin tope de número: 600 ficheros (antes, con más de 500 no se abría)
    assert sum(1 for _ in identificacion.miembros_zip(zip_aes("muchos.zip", {f"f{i}.txt": b"x" for i in range(600)}), "infected")) == 600
    # d) Lo que no cabe en memoria sale como Grande: su huella, leída por trozos, y lo que necesita el fichero entero, «no aplicado» con el motivo
    with mock.patch.object(identificacion, "cabe_en_memoria", lambda tamano: tamano < 5):
        informes = analisis.analizar(texto, "infected", sin_red=True)
    assert [i["identificacion"]["sha256"] for i in informes] == [hashlib.sha256(b"hola remany").hexdigest(), hashlib.sha256(b"adios remany").hexdigest()], informes
    assert all(i["estatico"]["ember"]["estado"] == "no aplicado" and "no cabe en memoria" in i["estatico"]["ember"]["detalle"] for i in informes), informes
    assert [n for n, _ in identificacion.miembros_zip(texto, "infected")] == ["uno.txt", "dos.txt"]
    # e) Una carpeta (un juego instalado): cada fichero con su ruta dentro. Con más de A_FONDO_TODO, lo que no se ejecuta solo (aquí, texto) va por su huella y YARA:
    # Defender, DIE, EMBER y capa dicen DATOS_DE_PAQUETE; el ejecutable, a fondo
    juego = tmp / "juego"
    (juego / "datos").mkdir(parents=True)
    for i in range(identificacion.A_FONDO_TODO):
        (juego / "datos" / f"textura{i:02}.txt").write_bytes(b"pixeles %d" % i)
    (juego / "juego.exe").write_bytes(Path(notepad).read_bytes())
    (juego / "zz-lanzar.ps1").write_bytes(b"Write-Output hola")  # un script: a fondo, pero DIE solo mira los ejecutables (DIE_NO_PE)
    con_die = []
    with contextlib.ExitStack() as pila:
        sustituir(pila, estatico, defender=lambda ruta, puerta=True: {"estado": "sin amenazas", "detalle": ""})
        sustituir(pila, ember, puntuar=lambda datos: {"estado": "ok", "puntuacion": 0.01})
        sustituir(pila, herramientas, die=lambda ruta: con_die.append(Path(ruta).name) or {"estado": "ok", "detectado": {}}, capa=lambda ruta: {"estado": "ok", "capacidades": []})
        informes = analisis.analizar(str(juego), sin_red=True)
    (juego / "zz-lanzar.ps1").unlink()
    script = next(i for i in informes if i["nombre"] == "zz-lanzar.ps1")
    informes.remove(script)
    script = script["estatico"]
    assert script["defender"]["estado"] == "sin amenazas" and script["die"] == analisis.DIE_NO_PE and len(con_die) == 1, (script, con_die)  # solo el .exe
    assert [i["nombre"] for i in informes] == ["juego.exe"] + [f"datos/textura{i:02}.txt" for i in range(identificacion.A_FONDO_TODO)], [i["nombre"] for i in informes]
    exe, textura = informes[0]["estatico"], informes[1]["estatico"]
    assert exe["pe"] is not None and exe["defender"]["estado"] == "sin amenazas", exe
    # capa (minutos por ejecutable) salta en un paquete grande lo que lleva firma válida (notepad la lleva en el catálogo de Windows)
    assert exe["capa"] == (analisis.CAPA_FIRMADO if exe["firma"]["estado"] == "válida" else {"estado": "ok", "capacidades": []}), (exe["firma"], exe["capa"])
    assert all(textura[parte] == analisis.DATOS_DE_PAQUETE for parte in ("defender", "ember", "die", "capa")) and textura["yara"] in ([], None), textura
    assert any("fichero de datos de un paquete" in falta for falta in informes[1]["veredicto"]["no_comprobado"]), informes[1]["veredicto"]
    # ...y con A_FONDO_TODO o menos (el zip de una muestra), todo a fondo como siempre
    (juego / "juego.exe").unlink()
    with contextlib.ExitStack() as pila:
        sustituir(pila, estatico, defender=lambda ruta, puerta=True: {"estado": "sin amenazas", "detalle": ""})
        sustituir(pila, herramientas, die=lambda ruta: {"estado": "ok", "detectado": {}})
        informes = analisis.analizar(str(juego), sin_red=True)
    assert len(informes) == identificacion.A_FONDO_TODO and informes[0]["estatico"]["defender"]["estado"] == "sin amenazas", informes[0]

    # 6. Las secciones limitadas calculan solo lo pedido: sin el estático no se toca nada de él, y al revés
    with contextlib.ExitStack() as pila:
        sustituir(pila, estatico, analizar_pe=reventar, yara=reventar, defender=reventar, verificar_firma=reventar, copia_temporal=reventar)
        sustituir(pila, ember, puntuar=reventar)
        sustituir(pila, herramientas, die=reventar, capa=reventar)
        [informe] = analisis.analizar(str(suelto), sin_red=True, secciones=("identificacion",))
        assert set(informe) == {"nombre", "identificacion", "en_linea", "veredicto"} and informe["nombre"] == "suelto.txt", informe
        informes = analisis.analizar(texto, "infected", sin_red=True, secciones=("identificacion",))
        assert [set(i) for i in informes] == [{"nombre", "identificacion", "en_linea", "veredicto"}] * 2
    avisos.clear()
    with contextlib.ExitStack() as pila:
        sustituir(pila, identificacion, identificar=reventar, identificar_datos=reventar)
        sustituir(pila, enlinea, consultar=reventar)
        sustituir(pila, analisis, Magika=reventar)
        sustituir(pila, estatico, yara=lambda datos: [], defender=lambda ruta, puerta=True: {"estado": "sin amenazas", "detalle": ""})
        sustituir(pila, herramientas, die=lambda ruta: {"estado": "ok", "detectado": {"compilador": [], "lenguaje": [], "empaquetador": []}},
                  capa=lambda ruta: {"estado": "ok", "capacidades": []})
        [informe] = analisis.analizar(str(suelto), secciones=("estatico",), avisar=avisar)  # sin sin_red: tampoco consulta, porque no se pidió
        assert set(informe) == {"nombre", "estatico", "veredicto"}, informe
        informes = analisis.analizar(texto, "infected", secciones=("estatico",))
        assert [set(i) for i in informes] == [{"nombre", "estatico", "veredicto"}] * 2
    assert [p for _, p, _ in avisos][:4] == ["nombre", "pe", "firma", "suplantacion"]

    # 7. partes: solo se calcula lo pedido, y la terminal y la ventana no cambian (por defecto, todas)
    avisos.clear()
    with contextlib.ExitStack() as pila:
        sustituir(pila, estatico, defender=reventar, yara=reventar, copia_temporal=reventar)
        sustituir(pila, ember, puntuar=reventar)
        sustituir(pila, herramientas, die=reventar, capa=reventar)
        [informe] = analisis.analizar(notepad, sin_red=True, partes=("pe", "firma"), avisar=avisar)
    e = informe["estatico"]
    assert e["pe"]["arquitectura"] == "x64 (64 bits)" and e["firma"]["estado"] == "válida", e
    assert e["defender"] == e["ember"] == e["die"] == e["capa"] == analisis.NO_PEDIDO, e
    assert e["suplantacion"] is None and e["yara"] is None, e
    assert [p for _, p, _ in avisos] == ORDEN, avisos  # se avisa de todas, con lo que haya
    assert any("no pedido" in x for x in informe["veredicto"]["no_comprobado"]), informe["veredicto"]
    # y con un zip en memoria (io.BytesIO) y clave "", que es como le pasa recomposición lo suyo
    memoria = io.BytesIO()
    with pyzipper.AESZipFile(memoria, "w") as z:
        z.writestr("nota.txt", b"hola")
    [informe] = analisis.analizar(io.BytesIO(memoria.getvalue()), "", sin_red=True, secciones=("identificacion",))
    assert informe["nombre"] == "nota.txt" and informe["identificacion"]["bytes"] == 4, informe

    # 8. capa aparte (lo que usa la ventana con dinámico): el informe sale con capa «en curso» y la lista trae una función que la calcula y la anota. La copia temporal
    # de un miembro de zip sigue viva hasta que acaba capa y se borra después (pop_all), no al acabar el resto del estático
    vistos, eventos, aparte = [], [], []

    @contextlib.contextmanager
    def copia_falsa(datos, nombre):
        copia = tmp / f"copia-{nombre}"
        copia.write_bytes(datos)
        eventos.append("copia")
        try:
            yield copia
        finally:
            copia.unlink()
            eventos.append("borrada")

    def capa_falsa(fichero):
        eventos.append(("capa", Path(fichero).is_file()))
        return {"estado": "ok", "detalle": "", "capacidades": []}

    zip_pe = zip_aes("pe.zip", {"n.exe": Path(notepad).read_bytes()}, b"x")
    with mock.patch.object(herramientas, "capa", capa_falsa), mock.patch.object(estatico, "copia_temporal", copia_falsa):
        [informe] = analisis.informes(zip_pe, "x", sin_red=True, secciones=("estatico",), partes=("capa",), avisar=lambda i, p, v: vistos.append((p, v)), capa_aparte=aparte)
        assert informe["estatico"]["capa"] == analisis.CAPA_EN_CURSO and ("capa", analisis.CAPA_EN_CURSO) in vistos and len(aparte) == 1, (informe, vistos, aparte)
        assert eventos == ["copia"], eventos  # capa aún no ha corrido y la copia sigue
        aparte[0]()
        assert eventos == ["copia", ("capa", True), "borrada"], eventos  # capa ve la copia, que se borra al acabar
        assert informe["estatico"]["capa"]["estado"] == "ok" and vistos[-1] == ("capa", informe["estatico"]["capa"]), vistos
        # sin capa_aparte, todo como siempre: capa dentro del estático y la copia borrada al acabarlo
        del eventos[:]
        [informe] = analisis.informes(zip_pe, "x", sin_red=True, secciones=("estatico",), partes=("capa",))
        assert eventos == ["copia", ("capa", True), "borrada"] and informe["estatico"]["capa"]["estado"] == "ok", (eventos, informe)

    # 9. (2026-11-26) Un zip sin contraseña se mira como paquete: él y lo de dentro; y un .zip dentro de un paquete, también, hasta HONDO_ZIP niveles. Un jar, un
    # documento o un zip con algo cifrado van como un fichero más. cuantos_ficheros cuenta lo mismo que sale
    def zip_plano(miembros):
        memoria = io.BytesIO()
        with pyzipper.AESZipFile(memoria, "w", compression=pyzipper.ZIP_DEFLATED) as z:
            for miembro, contenido in miembros.items():
                z.writestr(miembro, contenido)
        return memoria.getvalue()

    dentro = zip_plano({"juego/lanzar.ps1": b"Write-Output hola", "juego/datos.txt": b"hola"})
    juego = tmp / "juego.zip"
    juego.write_bytes(zip_plano({"setup.zip": dentro, "LEEME.txt": b"lee", "mod.jar": zip_plano({"a.class": b"\xca\xfe\xba\xbe"})}))
    nombres = [i["nombre"] for i in analisis.informes(str(juego), sin_red=True, secciones=("identificacion",))]
    assert nombres == ["juego.zip", "setup.zip", "setup.zip/juego/lanzar.ps1", "setup.zip/juego/datos.txt", "LEEME.txt", "mod.jar"], nombres
    assert analisis.cuantos_ficheros(str(juego)) == len(nombres), analisis.cuantos_ficheros(str(juego))
    envuelto = zip_aes("envuelto.zip", {"muestra.zip": juego.read_bytes()})  # como las de MalwareBazaar: el .zip va dentro de uno cifrado
    nombres = [i["nombre"] for i in analisis.informes(envuelto, "infected", sin_red=True, secciones=("identificacion",))]
    assert nombres[:3] == ["muestra.zip", "muestra.zip/setup.zip", "muestra.zip/setup.zip/juego/lanzar.ps1"] and len(nombres) == 6, nombres
    assert analisis.cuantos_ficheros(envuelto, "infected") == 6, analisis.cuantos_ficheros(envuelto, "infected")
    cifrado = Path(zip_aes("con-clave.zip", {"a.txt": b"x"}))  # sin dar la clave, un zip cifrado sigue siendo un fichero
    assert [i["nombre"] for i in analisis.informes(str(cifrado), sin_red=True, secciones=("identificacion",))] == ["con-clave.zip"]
    assert analisis.cuantos_ficheros(str(cifrado)) == 1 and not analisis.zip_suelto(str(cifrado)) and analisis.zip_suelto(str(juego))
    # El aviso de extensión de un zip sin contraseña (un modpack, un juego de Ren'Py) es el de un paquete: su configuración (INI con .properties) y un .txt que es
    # un CSV no engañan; un ejecutable con .txt, sí. El mismo zip cifrado (una muestra) sigue con el estricto
    PROPIEDADES = b"#Iris\ncolorSpace=SRGB\nenableShaders=true\nmaxShadowRenderDistance=32\nshaderPack=Complementary.zip\n"
    MANDOS = b"# SDL\n" + b"".join(b"03000000%02x0e0000010010000000000000,Mando %d,a:b0,b:b1,back:b8,dpdown:h0.4,platform:Windows,\n" % (i, i) for i in range(40))
    miembros = {"config/iris.properties": PROPIEDADES, "renpy/gamecontrollerdb.txt": MANDOS, "textura.txt": Path(r"C:\Windows\System32\notepad.exe").read_bytes()}
    (tmp / "modpack.zip").write_bytes(zip_plano(miembros))
    engana = {i["nombre"]: i["identificacion"]["extension_engana"] for i in analisis.informes(str(tmp / "modpack.zip"), sin_red=True, secciones=("identificacion",))}
    assert engana == {"modpack.zip": False, "config/iris.properties": False, "renpy/gamecontrollerdb.txt": False, "textura.txt": True}, engana
    muestra = zip_aes("muestra-modpack.zip", miembros)
    engana = {i["nombre"]: i["identificacion"]["extension_engana"] for i in analisis.informes(muestra, "infected", sin_red=True, secciones=("identificacion",))}
    assert engana == {"config/iris.properties": True, "renpy/gamecontrollerdb.txt": True, "textura.txt": True}, engana
    # y el modpack tal cual, dentro del zip cifrado (como lo da MalwareBazaar): lo suyo, con el de paquete
    envuelto = zip_aes("modpack-envuelto.zip", {"modpack.zip": (tmp / "modpack.zip").read_bytes()})
    engana = {i["nombre"]: i["identificacion"]["extension_engana"] for i in analisis.informes(envuelto, "infected", sin_red=True, secciones=("identificacion",))}
    assert engana == {"modpack.zip": False, "modpack.zip/config/iris.properties": False, "modpack.zip/renpy/gamecontrollerdb.txt": False,
                      "modpack.zip/textura.txt": True}, engana
    # El zip entero de un zip sin contraseña grande no pasa por DIE (no es un ejecutable: 2026-11-26, en el de remAny, 171 MB, eran minutos); uno pequeño, sí
    for cuantos, con_die in ((identificacion.A_FONDO_TODO + 1, False), (2, True)):
        (tmp / "datos.zip").write_bytes(zip_plano({f"datos/t{i:02}.txt": b"x%d" % i for i in range(cuantos)}))
        llamadas_die = []
        with contextlib.ExitStack() as pila:
            sustituir(pila, herramientas, die=lambda ruta: llamadas_die.append(ruta) or {"estado": "ok", "detectado": {}})
            primero = next(iter(analisis.informes(str(tmp / "datos.zip"), sin_red=True, secciones=("estatico",), partes=("pe", "die"))))
        assert primero["nombre"] == "datos.zip" and (primero["estatico"]["die"] == analisis.DIE_NO_PE) != con_die and bool(llamadas_die) == con_die, (cuantos, primero)
    hondo = b"fin"
    for _ in range(analisis.HONDO_ZIP + 2):  # zips dentro de zips: se abren HONDO_ZIP niveles por debajo del zip suelto, y de ahí abajo van como un fichero
        hondo = zip_plano({"n.zip": hondo})
    (tmp / "hondo.zip").write_bytes(hondo)
    nombres = [i["nombre"] for i in analisis.informes(str(tmp / "hondo.zip"), sin_red=True, secciones=("identificacion",))]
    assert nombres == ["hondo.zip", "n.zip", "n.zip/n.zip", "n.zip/n.zip/n.zip"] and analisis.cuantos_ficheros(str(tmp / "hondo.zip")) == 4, nombres
finally:
    shutil.rmtree(tmp)  # con la carpeta del juego de 5b dentro

print("OK")
