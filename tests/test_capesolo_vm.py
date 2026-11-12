# Se lanza con: python tests/test_capesolo_vm.py (no usa la red, ni la VM ni CAPEsolo: vmrun es falso, las carpetas son temporales y los informes de CAPEsolo, inventados)
import importlib.util
import json
import os
import tempfile
import zipfile
from pathlib import Path
from unittest import mock

from remany import actualiza, dinamico, herramientas, veredicto, vm

espec = importlib.util.spec_from_file_location("analiza", Path(dinamico.__file__).parent / "invitado" / "analiza.py")
analiza = importlib.util.module_from_spec(espec)
espec.loader.exec_module(analiza)

# 1. El invitado: «motor» es opcional y solo noriben o capesolo; del informe de CAPEsolo guarda procesos sin llamadas, eventos, red y firmas
with tempfile.TemporaryDirectory() as t:
    base = {"muestra": "m.zip", "clave": "infected", "tiempo": 60, "herramientas": "h", "trabajo": "t", "desechable": True}
    for motor, vale in ((None, True), ("noriben", True), ("capesolo", True), ("otro", False)):
        (Path(t) / "config.json").write_text(json.dumps({**base, **({} if motor is None else {"motor": motor})}))
        try:
            analiza.leer_config(Path(t))
            assert vale, motor
        except analiza.Fallo:
            assert not vale, motor
informe_cape = {"behavior": {"processes": [{"process_id": 10, "parent_id": 1, "process_name": "malo.exe", "module_path": r"C:\Users\Public\CAPEsolo\analysis\mcp_staging\malo.exe",
                                            "environ": {"CommandLine": r'"C:\Users\Public\CAPEsolo\analysis\mcp_staging\malo.exe" -x'}, "calls": [{"api": "NtWriteFile"}] * 5000},
                                           {"process_id": 11, "parent_id": 10, "process_name": "cmd.exe", "module_path": r"C:\Windows\System32\cmd.exe", "environ": "raro"}],
                             "enhanced": [{"event": "write", "object": "registry", "data": {"regkey": r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\malo",
                                                                                           "content": r"C:\Users\marta\malo.exe"}},
                                          {"event": "write", "object": "file", "data": {"file": r"C:\Users\marta\malo.exe"}},
                                          {"event": "move", "object": "file", "data": {"from": r"C:\a.tmp", "to": r"C:\b.exe"}},
                                          {"event": "read", "object": "registry", "data": {"regkey": r"HKEY_LOCAL_MACHINE\x"}},
                                          {"event": "load", "object": "library", "data": {"file": r"C:\Windows\System32\a.dll"}}, "no es un dict"]},
                "network": {"dns": [{"request": "malo.example"}], "tcp": [{"dst": "203.0.113.5", "dport": 443}], "udp": "raro"},
                "signatures": [{"name": "persistence_autorun", "description": "Installs itself for autorun", "severity": 3, "data": ["mucho"]}, 7]}
reducido = analiza.reducir_capesolo(informe_cape)
assert [p["process_id"] for p in reducido["procesos"]] == [10, 11] and "calls" not in reducido["procesos"][0], "sin las llamadas: son la parte grande"
assert reducido["procesos"][0]["orden"].endswith("-x") and reducido["procesos"][1]["orden"] is None
assert reducido["red"]["udp"] == [] and reducido["firmas"] == [{"name": "persistence_autorun", "description": "Installs itself for autorun", "severity": 3}]
assert analiza.reducir_capesolo({"behavior": "raro", "network": 3}) == {"procesos": [], "eventos": [], "red": {"dns": [], "tcp": [], "udp": [], "http": []}, "firmas": []}

# 1b. Un informe sin procesos (el monitor no se enganchó: 2026-11-12, con dos instaladores) es un error, no «sin indicios»; su analysis.log viaja con los resultados
with tempfile.TemporaryDirectory() as t:
    t, informe_real = Path(t), analiza.INFORME_CAPESOLO
    analiza.INFORME_CAPESOLO = t / "analysis" / "report.json"
    analiza.INFORME_CAPESOLO.parent.mkdir()
    (t / "analysis" / "analysis.log").write_text("Injected into 32-bit", encoding="utf-8")
    (t / "consola.txt").touch()
    try:
        with mock.patch.object(analiza.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="state=completed", stderr="")):
            for informe, falla in (({"behavior": {"processes": []}}, True), (informe_cape, False)):
                analiza.INFORME_CAPESOLO.write_text(json.dumps(informe), encoding="utf-8")
                try:
                    assert analiza.ejecutar_capesolo(t / "m.exe", 60, t / "consola.txt", t) == 0 and not falla, informe
                except analiza.Fallo as error:
                    assert falla and "ningún proceso" in str(error), error
                assert (t / "capesolo-analysis.log").read_text(encoding="utf-8") == "Injected into 32-bit" and (t / "capesolo.json").is_file()
    finally:
        analiza.INFORME_CAPESOLO = informe_real

# 2. El anfitrión lo lee como el de Noriben: la raíz es lo que CAPEsolo lanzó desde su carpeta; el registro, con las raíces cortas, y la persistencia salta
with tempfile.TemporaryDirectory() as t:
    t = Path(t)
    (t / dinamico.INFORME_CAPESOLO).write_text(json.dumps(reducido), encoding="utf-8")
    inf = dinamico.informe(t)
    assert inf["informe"] == dinamico.INFORME_CAPESOLO
    assert [(p["pid"], p["padre"]) for p in inf["procesos"]] == [("10", "pid 1"), ("11", "malo.exe")], inf["procesos"]
    assert inf["registro"] == [{"operacion": "RegSetValue", "proceso": "malo.exe", "ruta": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\malo", "dato": r"C:\Users\marta\malo.exe"}]
    assert [f["operacion"] for f in inf["ficheros"]] == ["CreateFile", "RenameFile"] and inf["ficheros"][1]["ruta"] == r"C:\a.tmp => C:\b.exe"
    assert [r["servidor"] for r in inf["red"]] == ["203.0.113.5:443", "malo.example"] and inf["hosts_muestra"] == ["203.0.113.5", "malo.example"]
    assert dinamico.firmas_capesolo(t) == [{"nombre": "persistence_autorun", "descripcion": "Installs itself for autorun", "gravedad": "3"}]
    v = veredicto.decidir({}, inf, None, "ok", "vm", False)
    assert "PERSISTENCIA" in [r["id"] for r in v["reglas"]], v
    # Lo que ve ETW también cuenta: CAPEsolo no da la hora de cada proceso y la raíz es el último arranque de su pid en ETW (2026-11-12: con -inf no casaba,
    # y ni el C2 de RedLine ni las consultas de Vidar salían como de la muestra). El hijo que solo ve ETW, también; lo de otro proceso, no
    procesos_etw = [{"pid": "10", "padre": "1", "imagen": "malo.exe", "hora": "10:00:01,0000000"}, {"pid": "12", "padre": "10", "imagen": "hijo.exe", "hora": "10:00:05,0000000"},
                    {"pid": "99", "padre": "1", "imagen": "otro.exe", "hora": "10:00:02,0000000"}]
    (t / "etw.json").write_text(json.dumps({"procesos": procesos_etw, "accesos": [], "hilos_remotos": [], "recortado": False,
                                            "dns": [{"pid": "12", "nombre": "c2.example", "tipo": "1", "estado": "0", "hora": "10:00:06,0000000"},
                                                    {"pid": "99", "nombre": "ruido.example", "tipo": "1", "estado": "0", "hora": "10:00:06,0000000"}],
                                            "red": [{"pid": "10", "protocolo": "TCP", "direccion": "198.51.100.7:4444", "estado": "0x0", "hora": "10:00:03,0000000"}]}), encoding="utf-8")
    inf = dinamico.informe(t)
    assert {"198.51.100.7", "c2.example"} <= set(inf["hosts_muestra"]) and "ruido.example" not in inf["hosts_muestra"], inf["hosts_muestra"]
    (t / "etw.json").unlink()
    # Lo que escribe la muestra no rompe nada: un JSON que no es un objeto, o con tipos raros, da None o se salta
    for raro in ("[1, 2]", '{"procesos": "x", "eventos": 3, "red": []}', '{"procesos": [{"process_id": [], "parent_id": {}}]}', "no es json"):
        (t / dinamico.INFORME_CAPESOLO).write_text(raro, encoding="utf-8")
        inf = dinamico.informe(t)
        assert inf is None or not inf["ficheros"], raro
    assert dinamico.firmas_capesolo(t) == []

# 3. La VM: sin aceptarlo o sin la copia, un error que dice qué hacer; la primera vez instala CAPEsolo y guarda su instantánea; después, va directo a ella
with tempfile.TemporaryDirectory() as t:
    t = Path(t)
    (t / "vm.vmx").write_text("vmx")
    config = {"vmx": str(t / "vm.vmx"), "usuario": "marta", "clave": "secreta", "red_aislada": True}
    (t / "vm.json").write_text(json.dumps(config))
    for parte in (*herramientas.PARTES_INVITADO, "fakenet"):
        (t / "invitado" / parte).mkdir(parents=True)
        (t / "invitado" / parte / "version.txt").write_text("1")
    llamadas, escenario = [], {"instantaneas": ["limpia"]}

    def falso_vmrun(*argumentos, config=None, espera=300):
        a = [str(x) for x in argumentos]
        llamadas.append((a, espera))
        if a[0] == "listSnapshots":
            return 0, "\n".join([f"Total snapshots: {len(escenario['instantaneas'])}", *escenario["instantaneas"]])
        if a[0] == "snapshot":
            escenario["instantaneas"].append(a[2])
        if a[0] == "CopyFileFromHostToGuest" and a[-1].endswith("capesolo.zip"):
            escenario["zip"] = sorted(n for n in zipfile.ZipFile(a[2]).namelist() if not n.endswith("/"))
        if a[0] == "CopyFileFromHostToGuest" and a[-1] == dinamico.INVITADO_ENTRADA:
            escenario["config"] = json.loads((Path(a[2]) / "config.json").read_text(encoding="utf-8"))
        if a[0] == "runProgramInGuest" and a[2].endswith("vc_redist.x86.exe"):
            return 255, f"Guest program exited with non-zero exit code: {escenario.get('vc', '1638')}"
        if a[0] == "CopyFileFromGuestToHost":
            Path(a[-1]).mkdir()
            (Path(a[-1]) / "fin.json").write_text(json.dumps({"estado": "ok", "motivo": ""}))
        return 0, ""

    parches = (mock.patch.object(vm, "CONFIG", t / "vm.json"), mock.patch.object(vm, "_vmrun", falso_vmrun), mock.patch.object(herramientas, "CARPETA", t),
               mock.patch.object(herramientas, "INVITADO", t / "invitado"), mock.patch.object(dinamico, "CARPETA", t / "dinamico"))
    for p in parches:
        p.start()
    muestra = t / "malo.zip"
    muestra.write_bytes(b"PK")

    def analizar(**entorno):
        del llamadas[:]
        with mock.patch.dict(os.environ, entorno):
            if "REMANY_CAPESOLO" not in entorno:
                os.environ.pop("REMANY_CAPESOLO", None)
            return vm.analizar(muestra, "infected", 60, motor="capesolo")

    for entorno, texto in (({}, "setx REMANY_CAPESOLO acepto"), ({"REMANY_CAPESOLO": "acepto"}, "falta CAPEsolo")):
        try:
            analizar(**entorno)
            raise AssertionError("tenía que fallar")
        except vm.ErrorVM as error:
            assert texto in str(error), str(error)
        assert llamadas[-1][0][:2] == ["revertToSnapshot", config["vmx"]], "también vuelve a «limpia»"
    (t / "capesolo" / "wheels").mkdir(parents=True)
    (t / "capesolo" / "wheels" / "capesolo.whl").write_bytes(b"x")
    (t / "capesolo" / "version.txt").write_text(actualiza.CAPESOLO["version"])
    nombre = vm.instantanea_capesolo()
    assert nombre == f"capesolo-{actualiza.CAPESOLO['version']}"

    r = analizar(REMANY_CAPESOLO="acepto")
    assert r["estado"] == "ok", r
    acciones = [a for a, _ in llamadas]
    instalar = [a[2:] for a in acciones if a[0] == "runProgramInGuest"][:5]
    assert instalar == [[vm.TAR, "-xf", r"C:\capesolo\capesolo.zip", "-C", r"C:\capesolo"],
                        [r"C:\capesolo\vc_redist.x86.exe", "/install", "/quiet", "/norestart"], [r"C:\capesolo\vc_redist.x64.exe", "/install", "/quiet", "/norestart"],
                        [rf"C:\capesolo\{actualiza.CAPESOLO['python']['nombre']}", "/quiet", "InstallAllUsers=1", "PrependPath=1", r"TargetDir=C:\Python312", "Include_test=0"],
                        [vm.PYTHON_CAPESOLO, "-m", "pip", "install", "--no-index", "--find-links", r"C:\capesolo\wheels", f"CAPEsolo=={actualiza.CAPESOLO['version']}"]], instalar
    assert escenario["zip"] == ["version.txt", "wheels/capesolo.whl"], "lo que bajó «actualiza», tal cual"
    orden = [a[0] for a in acciones]
    i = orden.index("snapshot")
    assert acciones[i][2] == nombre and orden[i - 1] == "deleteDirectoryInGuest" and acciones[i + 1][:3] == ["revertToSnapshot", config["vmx"], "limpia"]
    assert acciones[i + 2][:3] == ["revertToSnapshot", config["vmx"], nombre], "el análisis vuelve a la instantánea con CAPEsolo"
    assert escenario["config"]["motor"] == "capesolo"
    assert escenario["config"]["red_falsa"] is False and r["red_falsa"] is False, "sin FakeNet-NG: cortaría 127.0.0.1:9999, por donde manda el monitor de CAPEsolo (vm.analizar)"
    lanzar =next(e for a, e in llamadas if a[0] == "runProgramInGuest" and vm.PYTHON_INVITADO in a)
    assert lanzar == 60 + dinamico.MARGEN + 300, lanzar

    r = analizar(REMANY_CAPESOLO="acepto")  # la segunda vez, sin instalar nada
    acciones = [a for a, _ in llamadas]
    assert [a[0] for a in acciones][:2] == ["listSnapshots", "revertToSnapshot"] and acciones[1][2] == nombre and "snapshot" not in [a[0] for a in acciones]
    r = vm.analizar(muestra, "infected", 60)  # con Noriben, la red falsa sí
    assert escenario["config"]["red_falsa"] is True and r["red_falsa"] is True, r

    escenario["instantaneas"] = ["limpia"]
    escenario["vc"] = "5"  # «acceso denegado»: no vale
    try:
        analizar(REMANY_CAPESOLO="acepto")
        raise AssertionError("tenía que fallar")
    except vm.ErrorVM as error:
        assert "vc_redist.x86.exe" in str(error) and "secreta" not in str(error)
    assert llamadas[-1][0][:3] == ["revertToSnapshot", config["vmx"], "limpia"] and nombre not in escenario["instantaneas"]
    try:
        vm.analizar(muestra, "infected", 60, motor="otro")
        raise AssertionError("tenía que fallar")
    except vm.ErrorVM as error:
        assert str(error) == "motor desconocido: otro"
    for p in parches:
        p.stop()

# 4. «ambos»: el veredicto de los dos motores. Cuenta la regla que salte en cualquiera (sin repetir), manda el nivel más alto y «no comprobado» es solo lo que no vio ninguno
a = {"veredicto": "sospechoso", "reglas": [{"id": "EMBER-ALTO", "nivel": "sospechoso", "que": "x", "prueba": "p1"}], "no_comprobado": ["A", "B"]}
b = {"veredicto": "malicioso", "reglas": [{"id": "MB", "nivel": "malicioso", "que": "y", "prueba": "p2"}, {"id": "EMBER-ALTO", "nivel": "sospechoso", "que": "x", "prueba": "p1"}],
     "no_comprobado": ["B", "C"]}
c = veredicto.combinar(a, b)
assert c == {"veredicto": "malicioso", "reglas": [b["reglas"][0], a["reglas"][0]], "no_comprobado": ["B"]}, c
nota = {"veredicto": "sin indicios", "reglas": [{"id": "RED-VISTA", "nivel": "nota", "que": "z", "prueba": "p3"}], "no_comprobado": []}
assert veredicto.combinar(nota, nota)["veredicto"] == "sin indicios" and len(veredicto.combinar(nota, nota)["reglas"]) == 1

# 5. Los tiempos de este equipo: la mediana de los últimos 10 de cada parte; un fichero roto es no tener medidas
with tempfile.TemporaryDirectory() as t, mock.patch.object(dinamico, "TIEMPOS", Path(t) / "tiempos.json"):
    assert dinamico.tiempos() == {}
    for s in (300, 250.4, 400, -5):
        dinamico.apuntar_tiempo("vm:noriben", s)
    assert dinamico.tiempos() == {"vm:noriben": [300, 4]}, dinamico.tiempos()  # 0, 250, 300, 400: la mediana alta
    for s in range(20):
        dinamico.apuntar_tiempo("estatico", s)
    assert dinamico.tiempos()["estatico"] == [15, 10], "solo los 10 últimos (10 a 19)"
    dinamico.TIEMPOS.write_text("no es json")
    assert dinamico.tiempos() == {}
    dinamico.TIEMPOS.write_text('{"vm:capesolo": [100, "x", 200], "raro": 3}')
    assert dinamico.tiempos() == {"vm:capesolo": [200, 2]}

# 6. La terminal con --motor ambos: los dos motores, cada uno con su informe, y al final el veredicto de los dos juntos
import contextlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
from remany import __main__ as principal  # noqa: E402

with tempfile.TemporaryDirectory() as t:
    t = Path(t)
    muestra = t / "malo.zip"
    muestra.write_bytes(b"PK")
    pedidos = []

    def vm_falsa(fichero, clave, tiempo, maximo=None, aviso=None, motor="noriben"):
        pedidos.append(motor)
        carpeta = t / f"res-{motor}"
        carpeta.mkdir()
        if motor == "capesolo":
            (carpeta / dinamico.INFORME_CAPESOLO).write_text(json.dumps(reducido), encoding="utf-8")
        return {"resultados": carpeta, "estado": "ok", "motivo": "", "maquina": "vm", "red_falsa": False}

    salida = io.StringIO()
    with mock.patch.object(vm, "analizar", vm_falsa), mock.patch.object(sys, "argv", ["remany", "dinamico", str(muestra), "--vm", "--motor", "ambos", "--sin-red"]), \
            contextlib.redirect_stdout(salida):
        principal.main()
    texto = salida.getvalue()
    assert pedidos == ["noriben", "capesolo"], pedidos
    assert texto.index("=== Motor: Noriben ===") < texto.index("=== Motor: CAPEsolo ===") < texto.index("=== Veredicto con los dos motores ==="), texto
    assert "firma de CAPE: persistence_autorun" in texto and "PERSISTENCIA" in texto.split("=== Veredicto con los dos motores ===")[1], texto
    for argumentos in (["--motor", "ambos"], ["--motor", "capesolo"]):  # sin --vm, no
        with mock.patch.object(sys, "argv", ["remany", "dinamico", str(muestra), *argumentos]), contextlib.redirect_stderr(io.StringIO()) as error:
            try:
                principal.main()
                raise AssertionError("tenía que fallar")
            except SystemExit:
                assert "añade --vm" in error.getvalue()

print("OK")
