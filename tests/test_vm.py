# Se lanza con: python tests/test_vm.py (no arranca VMware ni crea ninguna VM de verdad: vmrun, vdiskmanager y el ISO son falsos, y no toca tu remany-datos)
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import zipfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from remany import __main__ as principal
from remany import vm

principal.migrar_datos = lambda: None  # la migración de la carpeta de datos es otro asunto (test_migracion)
U = "{urn:schemas-microsoft-com:unattend}"
tmp = Path(tempfile.mkdtemp(prefix="remany-test-vm-"))
try:
    # 1. respuestas(): XML válido que acepta la licencia y crea la cuenta y el AutoLogon con la contraseña escapada; la marca, lo último del primer inicio
    clave = "a<b&c\"d'e"
    raiz = ET.fromstring(vm.respuestas("marta", clave))
    assert raiz.find(f".//{U}AcceptEula").text == "true"
    cuenta = raiz.find(f".//{U}LocalAccount")
    assert cuenta.find(f"{U}Name").text == "marta" and cuenta.find(f"{U}Group").text == "Administrators"
    assert cuenta.find(f"{U}Password/{U}Value").text == clave
    autologon = raiz.find(f".//{U}AutoLogon")
    assert autologon.find(f"{U}Enabled").text == "true" and autologon.find(f"{U}Password/{U}Value").text == clave
    assert int(autologon.find(f"{U}LogonCount").text) > 1000  # con 1, una muestra que reinicie dejaría la VM en la pantalla de la contraseña
    assert raiz.find(f".//{U}HideLocalAccountScreen").text == "true"
    # En WinPE no instala setup.exe sino instalar.cmd: nada de DiskConfiguration ni ImageInstall
    pe = raiz.find(f"{U}settings[@pass='windowsPE']")
    assert pe.find(f".//{U}DiskConfiguration") is None and pe.find(f".//{U}ImageInstall") is None
    assert pe.find(f".//{U}RunSynchronousCommand/{U}Path").text.endswith(r"call %d:\instalar.cmd")

    # 1b. instalar.cmd: aplica la imagen, arranque BIOS, el autounattend a Panther, Defender apagado DENTRO de la VM (sus seis servicios, en el
    # registro sin cargar) y reinicio; todo con CRLF, que es lo que espera cmd
    lineas = vm.INSTALAR.split("\r\n")
    assert "\n" not in vm.INSTALAR.replace("\r\n", "")
    assert any(linea.startswith("dism.exe /Apply-Image") and "/Index:1" in linea for linea in lineas)
    assert any(linea.startswith("bcdboot.exe") and linea.endswith("/f BIOS || goto :fallo") for linea in lineas)
    assert r"copy /y %RESPUESTAS% W:\Windows\Panther\unattend.xml || goto :fallo" in lineas
    servicios = next(linea for linea in lineas if "/v Start /t REG_DWORD /d 4" in linea)
    assert all(servicio in servicios for servicio in vm.DEFENDER) and len(vm.DEFENDER) == 6
    assert lineas.index(r"reg.exe load HKLM\remany W:\Windows\System32\config\SYSTEM || goto :fallo") < lineas.index(servicios) < lineas.index(r"reg.exe unload HKLM\remany")
    assert lineas.index(r"reg.exe unload HKLM\remany") < lineas.index("wpeutil.exe reboot")
    # VMware Tools en specialize, antes del primer inicio (al entrar, su instalador reiniciaba la VM y la marca no llegaba); al entrar, solo la marca
    especializa = raiz.find(f"{U}settings[@pass='specialize']//{U}RunSynchronousCommand/{U}Path").text
    assert especializa.endswith(r"call %d:\instalar-tools.cmd"), especializa
    assert any("EnableLUA" in (e.text or "") and r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" in (e.text or "")
               for e in raiz.findall(f".//{U}settings[@pass='specialize']//{U}Path"))
    # Al entrar: la IP fija del segmento aislado (con puerta de enlace, para que FakeNet-NG tenga ruta) y, la última, la marca
    ordenes = [e.text for e in raiz.iter(f"{U}CommandLine")]
    assert len(ordenes) == 2 and ordenes[-1].endswith(vm.MARCA), ordenes
    assert f"-IPAddress {vm.IP_INVITADO} " in ordenes[0] and f"-DefaultGateway {vm.PUERTA} " in ordenes[0] and f"-ServerAddresses {vm.PUERTA}" in ordenes[0]
    assert "TCPIP" not in vm.respuestas("marta", "x")

    # 2. vmx(): nada compartido con el anfitrión; su única tarjeta, en un segmento LAN propio (ni puente, ni NAT, ni solo anfitrión) y desconectada al instalar
    texto = vm.vmx(r"C:\isos\win.iso", r"C:\vm\respuestas.iso")
    for apagado in ("usb", "ehci", "usb_xhci", "sound", "serial0", "floppy0"):
        assert f'{apagado}.present = "FALSE"' in texto, apagado
    for herramienta in ("dnd", "copy", "paste"):
        assert f'isolation.tools.{herramienta}.disable = "TRUE"' in texto, herramienta
    assert 'mks.enable3d = "FALSE"' in texto and 'firmware = "bios"' in texto
    assert 'ethernet0.connectionType = "pvn"' in texto and 'ethernet0.startConnected = "FALSE"' in texto and "ethernet1" not in texto
    assert re.search(r'ethernet0\.pvnID = "([0-9a-f]{2} ){7}[0-9a-f]{2}-([0-9a-f]{2} ){7}[0-9a-f]{2}"', texto), texto
    assert not re.search(r'connectionType = "(bridged|nat|hostonly|custom)"', texto)
    assert vm.vmx("a", "b").split("pvnID")[1] != vm.vmx("a", "b").split("pvnID")[1]  # un segmento por VM
    assert r'sata0:1.fileName = "C:\isos\win.iso"' in texto and r'sata0:2.fileName = "C:\vm\respuestas.iso"' in texto
    assert f'sata0:3.fileName = "{vm.ISO_TOOLS}"' in texto

    # 3. buscar_iso(): la más reciente con el nombre de la ISO de evaluación; otra ISO de Windows no vale
    descargas = tmp / "Descargas"
    descargas.mkdir()
    assert vm.buscar_iso(descargas) is None
    vieja, nueva = descargas / "26100.1_CLIENT_IOT_LTSC_EVAL_x64FRE_en-us.iso", descargas / "26100.2_CLIENT_IOT_LTSC_EVAL_x64FRE_en-us.iso"
    vieja.write_bytes(b"a")
    nueva.write_bytes(b"b")
    (descargas / "Win11_25H2_Spanish_x64.iso").write_bytes(b"c")
    os.utime(vieja, (1, 1))
    assert vm.buscar_iso(descargas) == nueva

    # 4. crear() con VMware falso: el orden de las órdenes, la cuenta en vm.json y nada con la contraseña al terminar
    falsos = tmp / "vmware"
    falsos.mkdir()
    vm.VMRUN, vm.VDISK = falsos / "vmrun.exe", falsos / "vmware-vdiskmanager.exe"
    vm.VMRUN.write_bytes(b"")
    vm.VDISK.write_bytes(b"")
    vm.CARPETA = tmp / "datos" / "vm"
    vm.CONFIG = vm.CARPETA / "vm.json"
    llamadas, vistos = [], {}
    estado = {"tools": ["notRunning", "installed", "running"], "start": 0}

    def falso_run(orden, **kwargs):
        orden = [str(parte) for parte in orden]
        llamadas.append(orden)
        if orden[0] == str(vm.VDISK):
            Path(orden[-1]).write_bytes(b"disco")
            return subprocess.CompletedProcess(orden, 0, "", "")
        accion = orden[7] if orden[3] == "-gu" else orden[3]
        if accion == "start":
            return subprocess.CompletedProcess(orden, estado["start"], "Error: no arranca" if estado["start"] else "", "")
        if accion == "checkToolsState":
            return subprocess.CompletedProcess(orden, 0, estado["tools"].pop(0) if len(estado["tools"]) > 1 else estado["tools"][0], "")
        return subprocess.CompletedProcess(orden, 0, "The file exists." if accion == "fileExistsInGuest" else "", "")

    def falso_iso(origen, destino):
        vistos["xml"] = (origen / "autounattend.xml").read_text(encoding="utf-8")
        vistos["cmd"] = (origen / "instalar-tools.cmd").read_bytes()
        vistos["instalar"] = (origen / "instalar.cmd").read_bytes()
        destino.write_bytes(b"iso")

    vm.subprocess = types.SimpleNamespace(run=falso_run, TimeoutExpired=subprocess.TimeoutExpired)
    vm.time = types.SimpleNamespace(sleep=lambda segundos: None, monotonic=time.monotonic)
    vm._hacer_iso = falso_iso
    iso = tmp / "win.iso"
    iso.write_bytes(b"iso de windows")
    avisos = []
    ruta = vm.crear(iso, aviso=avisos.append)
    carpeta = vm.CARPETA / vm.NOMBRE
    assert ruta == str(carpeta / f"{vm.NOMBRE}.vmx") and Path(ruta).is_file()
    config = json.loads(vm.CONFIG.read_text(encoding="utf-8"))
    assert config["usuario"] == vm.USUARIO and len(config["clave"]) >= 20 and config["vmx"] == ruta and config["red_aislada"] is True
    acciones = [orden[7] if orden[3] == "-gu" else orden[3] for orden in llamadas[1:]]
    assert llamadas[0][0] == str(vm.VDISK) and llamadas[0][1:7] == ["-c", "-s", "64GB", "-a", "lsilogic", "-t"], llamadas[0]
    # La tarjeta del segmento aislado se conecta después de quitar los CD y antes de la instantánea: «limpia» la lleva conectada
    assert acciones == ["start", "checkToolsState", "checkToolsState", "checkToolsState", "fileExistsInGuest",
                        "disconnectNamedDevice", "disconnectNamedDevice", "disconnectNamedDevice", "connectNamedDevice", "snapshot"], acciones
    assert next(orden for orden in llamadas if "connectNamedDevice" in orden)[-1] == "ethernet0"
    assert llamadas[1][-1] == "nogui" and llamadas[-1][-1] == vm.INSTANTANEA
    assert [orden[-1] for orden in llamadas if "disconnectNamedDevice" in orden] == list(vm.CD)
    dentro = next(orden for orden in llamadas if "fileExistsInGuest" in orden)
    assert dentro[3:7] == ["-gu", vm.USUARIO, "-gp", config["clave"]] and dentro[-1] == vm.MARCA
    assert config["clave"] in vistos["xml"] and vistos["cmd"].endswith(b"\r\n") and b"VMwareToolsUpgrader.exe" in vistos["cmd"]
    assert b"setup.exe /s /v /qn REBOOT=R" in vistos["cmd"]  # la forma que no reinicia la VM al acabar
    assert vistos["instalar"] == vm.INSTALAR.encode("ascii")
    assert not (carpeta / "respuestas").exists() and not (carpeta / "respuestas.iso").exists()  # lo que lleva la contraseña no se queda
    assert str(iso) in Path(ruta).read_text(encoding="utf-8")
    assert not any(config["clave"] in aviso for aviso in avisos), avisos

    # 5. Lo que no deja crear: ya hay una VM, falta VMware o la ISO, VMware no arranca, la instalación no termina
    def error_de(**kwargs):
        try:
            vm.crear(aviso=avisos.append, **kwargs)
        except vm.ErrorVM as error:
            return str(error)
        raise AssertionError("crear() tenía que fallar")

    assert "ya hay una VM" in error_de(iso=iso)
    shutil.rmtree(vm.CARPETA)
    assert "falta la ISO" in error_de(iso=tmp / "no-existe.iso") and not vm.CARPETA.exists()
    vm.VMRUN.unlink()
    assert "no está VMware Workstation" in error_de(iso=iso)
    vm.VMRUN.write_bytes(b"")
    estado["start"] = 255
    assert "VMware no arrancó la VM: Error: no arranca" in error_de(iso=iso)
    shutil.rmtree(vm.CARPETA)
    estado.update(start=0, tools=["installed"])
    vm.ESPERA = 0
    assert "la instalación no terminó en 0 min" in error_de(iso=iso)

    # 5b. borrar(): apaga, la borra con vmrun y quita su carpeta y vm.json; sin VM, o si VMware no puede, lo dice
    del llamadas[:]
    assert vm.borrar() == vm.CARPETA / vm.NOMBRE and not (vm.CARPETA / vm.NOMBRE).exists() and not vm.CONFIG.exists()
    assert [orden[3:5] for orden in llamadas] == [["stop", ruta], ["deleteVM", ruta]] and llamadas[0][-1] == "hard"
    try:
        vm.borrar()
    except vm.ErrorVM as error:
        assert "no hay ninguna VM" in str(error)
    else:
        raise AssertionError("borrar() sin VM tenía que fallar")
    (vm.CARPETA / vm.NOMBRE).mkdir(parents=True)
    Path(ruta).write_text("vmx", encoding="utf-8")
    vm.CONFIG.write_text(json.dumps({"vmx": ruta, "usuario": "marta", "clave": "x"}), encoding="utf-8")
    vm.subprocess = types.SimpleNamespace(run=lambda orden, **kwargs: subprocess.CompletedProcess(orden, 255, "Error: The virtual machine is in use", ""),
                                          TimeoutExpired=subprocess.TimeoutExpired)
    try:
        vm.borrar()
    except vm.ErrorVM as error:
        assert "VMware no pudo borrarla (Error: The virtual machine is in use)" in str(error) and vm.CONFIG.exists()
    else:
        raise AssertionError("borrar() con la VM en uso tenía que fallar")
    shutil.rmtree(vm.CARPETA)

    # 7. analizar(): vuelve a «limpia», copia herramientas y entrada (con «apagar»: false), ejecuta analiza.py, trae los resultados y siempre vuelve a «limpia»
    vm.CARPETA.mkdir(parents=True)
    ruta_vmx = vm.CARPETA / vm.NOMBRE / f"{vm.NOMBRE}.vmx"
    ruta_vmx.parent.mkdir()
    ruta_vmx.write_text("vmx", encoding="utf-8")
    vm.CONFIG.write_text(json.dumps({"vmx": str(ruta_vmx), "usuario": "marta", "clave": "secreta"}), encoding="utf-8")
    invitado = tmp / "invitado"
    for parte in ("python", "noriben", "procmon"):
        (invitado / parte).mkdir(parents=True)
        (invitado / parte / "version.txt").write_text("1")
    vm.herramientas.INVITADO = invitado
    vm.herramientas.datos_invitado = lambda: invitado
    vm.dinamico.CARPETA = tmp / "dinamico"
    muestra = tmp / "notepad.exe"
    muestra.write_bytes(b"MZ")
    escenario = {}

    def falso_vmrun(*argumentos, config=None, espera=300):
        argumentos = [str(a) for a in argumentos]
        llamadas.append((argumentos, config is not None, espera))
        accion = argumentos[0]
        if accion == "CopyFileFromHostToGuest" and argumentos[-1] == vm.dinamico.INVITADO_ENTRADA:
            escenario["config"] = json.loads((Path(argumentos[2]) / "config.json").read_text(encoding="utf-8"))
        if accion == "CopyFileFromHostToGuest" and argumentos[-1] == str(vm.ZIP_INVITADO):  # el zip temporal se borra al acabar: se lee ahora
            escenario["zip"] = sorted(zipfile.ZipFile(argumentos[2]).namelist())
        if accion == escenario.get("falla"):
            return 255, "Error: falla a propósito"
        if accion == "runProgramInGuest" and vm.PYTHON_INVITADO in argumentos and escenario.get("sin_terminar"):  # el script; el tar, sí acaba
            return None, "no respondió"
        if accion == "CopyFileFromGuestToHost":
            if escenario.get("sin_copia"):
                return 255, "Error: A file was not found"
            destino = Path(argumentos[-1])
            assert not destino.exists()  # vmrun crea la carpeta al copiar
            destino.mkdir()
            if not escenario.get("sin_fin"):
                (destino / "fin.json").write_text(json.dumps({"estado": "ok", "motivo": ""}), encoding="utf-8")
        return 0, ""

    vm._vmrun = falso_vmrun
    del llamadas[:]
    fases = []
    r = vm.analizar(muestra, None, 60, aviso=fases.append)
    assert r["estado"] == "ok" and r["motivo"] == "" and (r["resultados"] / "fin.json").is_file(), r
    assert fases == ["arrancando", "ejecutando", "apagando"], fases
    acciones = [a[0] for a, _, _ in llamadas]
    assert acciones == ["revertToSnapshot", "start", "fileExistsInGuest", "CopyFileFromHostToGuest", "runProgramInGuest", "CopyFileFromHostToGuest",
                        "createDirectoryInGuest", "runProgramInGuest", "CopyFileFromGuestToHost", "revertToSnapshot"], acciones
    # Las herramientas, en UN zip con su carpeta dentro, que tar.exe abre en C:\remany: queda C:\remany\herramientas, como al copiar la carpeta (que era fichero a fichero)
    assert escenario["zip"] == [f"herramientas/{parte}/version.txt" for parte in ("noriben", "procmon", "python")], escenario["zip"]
    copia, tar = llamadas[3][0], llamadas[4][0]
    assert copia[2].endswith("herramientas.zip") and copia[3:] == [r"C:\remany\herramientas.zip"], copia
    assert tar[2:] == [vm.TAR, "-xf", r"C:\remany\herramientas.zip", "-C", "C:\\remany"], tar
    assert escenario["config"]["apagar"] is False and escenario["config"]["desechable"] is True and escenario["config"]["muestra"] == "notepad.exe"
    assert escenario["config"]["red_falsa"] is False  # una VM de antes de la tarjeta aislada (sin red_aislada) y sin FakeNet-NG bajado
    # FakeNet-NG va solo si la VM tiene la tarjeta aislada Y «remany actualiza» lo bajó
    for red_aislada, con_fakenet, esperado in ((True, False, False), (False, True, False), (True, True, True)):
        vm.CONFIG.write_text(json.dumps({"vmx": str(ruta_vmx), "usuario": "marta", "clave": "secreta", "red_aislada": red_aislada}), encoding="utf-8")
        (invitado / "fakenet").mkdir(exist_ok=True)
        (invitado / "fakenet" / "version.txt").unlink(missing_ok=True)
        if con_fakenet:
            (invitado / "fakenet" / "version.txt").write_text("3.5")
        vm.analizar(muestra, None, 60)
        assert escenario["config"]["red_falsa"] is esperado, (red_aislada, con_fakenet)
    shutil.rmtree(invitado / "fakenet")
    vm.CONFIG.write_text(json.dumps({"vmx": str(ruta_vmx), "usuario": "marta", "clave": "secreta"}), encoding="utf-8")
    lanzar = next(a for a, _, _ in llamadas if a[0] == "runProgramInGuest" and vm.PYTHON_INVITADO in a)
    assert lanzar[2:] == ["-interactive", vm.PYTHON_INVITADO, "-I", rf"{vm.dinamico.INVITADO_ENTRADA}\analiza.py", vm.dinamico.INVITADO_ENTRADA, vm.dinamico.INVITADO_RESULTADOS]
    assert "-interactive" in lanzar  # UAC apagado en la imagen: la muestra corre en el escritorio y conserva el token de administrador
    assert next(e for a, _, e in llamadas if a[0] == "runProgramInGuest" and vm.PYTHON_INVITADO in a) == 60 + vm.dinamico.MARGEN
    assert all(dentro for a, dentro, _ in llamadas if a[0] in ("fileExistsInGuest", "CopyFileFromHostToGuest", "runProgramInGuest", "CopyFileFromGuestToHost"))

    # Sin fin.json: «tiempo agotado» si el invitado no acabó, «sin respuesta» si no hay manera de traer los resultados o no lo dejó; siempre vuelve a «limpia»
    for ajuste, esperado in (({"sin_terminar": True, "sin_fin": True}, ("tiempo agotado", "el invitado no terminó en 660 s")),
                             ({"sin_copia": True}, ("sin respuesta", "no se pudieron traer los resultados de la VM: Error: A file was not found")),
                             ({"sin_fin": True}, ("sin respuesta", "la VM no dejó fin.json"))):
        escenario.clear()
        escenario.update(ajuste)
        del llamadas[:]
        r = vm.analizar(muestra, None, 60)
        assert (r["estado"], r["motivo"]) == esperado, (ajuste, r)
        assert r["resultados"].is_dir() and llamadas[-1][0][0] == "revertToSnapshot"
    # Un paso que falla: ErrorVM sin la contraseña, y también vuelve a «limpia»
    escenario.clear()
    escenario["falla"] = "CopyFileFromHostToGuest"
    del llamadas[:]
    try:
        vm.analizar(muestra, None, 60)
    except vm.ErrorVM as error:
        assert str(error) == "vmrun CopyFileFromHostToGuest: Error: falla a propósito" and "secreta" not in str(error)
    else:
        raise AssertionError("analizar() tenía que fallar")
    assert llamadas[-1][0][0] == "revertToSnapshot"
    # disponible(): sin tocar la VM, dice si se puede y, si no, por qué
    escenario.clear()
    del llamadas[:]
    assert vm.disponible() == (True, "") and not llamadas
    # Cancelar mientras corre el script: la VM vuelve a «limpia» (y el script muere con ella), no se trae nada y acaba «cancelado»; reanudar() deja analizar otra vez
    escenario["cancela"] = True
    real_vmrun = falso_vmrun

    def cancela_dentro(*argumentos, config=None, espera=300):
        if argumentos[0] == "runProgramInGuest" and vm.PYTHON_INVITADO in argumentos and escenario.get("cancela"):  # mientras corre el script, no el tar
            llamadas.append(([str(a) for a in argumentos], True, espera))
            vm.cancelar()  # lo que haría el botón desde otro hilo
            return 255, "Error: The virtual machine was reverted"
        return real_vmrun(*argumentos, config=config, espera=espera)

    vm._vmrun = cancela_dentro
    r = vm.analizar(muestra, None, 60)
    acciones = [a[0] for a, _, _ in llamadas]
    assert (r["estado"], r["motivo"]) == ("cancelado", vm.dinamico.CANCELADO), r
    assert acciones[-3:] == ["runProgramInGuest", "revertToSnapshot", "revertToSnapshot"] and "CopyFileFromGuestToHost" not in acciones, acciones
    assert vm._en_uso is None
    del llamadas[:]
    r = vm.analizar(muestra, None, 60)  # sigue cancelado: no toca la VM
    assert r["estado"] == "cancelado" and not llamadas
    vm.reanudar()
    escenario.clear()
    assert vm.analizar(muestra, None, 60)["estado"] == "ok"
    # cortar() (al cerrar la ventana): no deja empezar otro análisis
    vm.cortar()
    try:
        vm.analizar(muestra, None, 60)
    except vm.ErrorVM as error:
        assert str(error) == vm.CERRANDO
    else:
        raise AssertionError("analizar() tras cortar() tenía que fallar")
    vm._cortado = False
    # Lo que no deja ni empezar: un nombre de los de remAny, sin herramientas o sin VM
    escenario.clear()
    for preparar, esperado in ((lambda: None, "como uno de los de remAny"), (lambda: setattr(vm.herramientas, "datos_invitado", lambda: None), "faltan herramientas"),
                               (lambda: vm.CONFIG.unlink(), "no hay VM de análisis")):
        preparar()
        try:
            vm.analizar(tmp / "analiza.py" if esperado == "como uno de los de remAny" else muestra, None, 60)
        except vm.ErrorVM as error:
            assert esperado in str(error), (esperado, error)
        else:
            raise AssertionError(esperado)
    shutil.rmtree(vm.CARPETA)

    # 8. El script del invitado no apaga la máquina si se le dice «apagar»: false (la VM), y sí sin esa clave (el Espacio aislado)
    import importlib.util
    espec = importlib.util.spec_from_file_location("analiza_invitado", vm.dinamico.SCRIPT_INVITADO)
    analiza = importlib.util.module_from_spec(espec)
    espec.loader.exec_module(analiza)
    apagados = []
    analiza.apagar, analiza.aceptar_eula = lambda: apagados.append("apagar"), lambda: None  # JAMÁS el de verdad: apagaría ESTE equipo
    for extra, apaga in (({"apagar": False}, False), ({}, True), ({"apagar": "no"}, False)):
        entrada, salida = tmp / "a-entrada", tmp / "a-resultados"
        shutil.rmtree(entrada, ignore_errors=True)
        shutil.rmtree(salida, ignore_errors=True)
        entrada.mkdir()
        salida.mkdir()
        (entrada / "config.json").write_text(json.dumps({"muestra": "no-existe.exe", "clave": None, "tiempo": 10, "herramientas": str(tmp),
                                                          "trabajo": str(tmp / "a-trabajo"), "desechable": True, **extra}), encoding="utf-8")
        del apagados[:]
        assert analiza.main(entrada, salida) == 1  # la muestra no existe: error en fin.json, pero el final (y el apagado) llegan igual
        assert json.loads((salida / "fin.json").read_text(encoding="utf-8"))["estado"] == "error"
        assert apagados == (["apagar"] if apaga else []), (extra, apagados)

    # 9. FakeNet-NG: «remany actualiza» lo guarda CIFRADO (el Defender del anfitrión lo toma por un troyano) y el invitado lo abre con la misma clave
    from remany import actualiza, herramientas as modulo_herramientas
    assert analiza.FAKENET_CLAVE == modulo_herramientas.CLAVE_FAKENET
    interior = io.BytesIO()
    with zipfile.ZipFile(interior, "w") as z:  # la forma del zip de la release: fakenet3.5/fakenet.exe y sus configs
        z.writestr("fakenet3.5/fakenet.exe", b"MZ falso")
        z.writestr("fakenet3.5/configs/default.ini", "[FakeNet]\n")
    interior = interior.getvalue()
    actualiza_abrir = actualiza.abrir
    actualiza.abrir = lambda url, *a, **k: contextlib.nullcontext(io.BytesIO(interior))
    destino = tmp / "herr" / "fakenet"
    for tamano, huella, fallo in ((len(interior) + 1, hashlib.sha256(interior).hexdigest(), "incompleta"), (len(interior), "0" * 64, "no coincide con la huella")):
        try:
            actualiza.instalar_fakenet(actualiza.Pendiente("FakeNet-NG 3.5", "", tamano, actualiza.URL_FAKENET, destino, "3.5", None, huella))
        except OSError as error:
            assert fallo in str(error) and not destino.exists() and not destino.with_name("fakenet.parte").exists(), error
        else:
            raise AssertionError(fallo)
    actualiza.instalar_fakenet(actualiza.Pendiente("FakeNet-NG 3.5", "", len(interior), actualiza.URL_FAKENET, destino, "3.5", None, hashlib.sha256(interior).hexdigest()))
    actualiza.abrir = actualiza_abrir
    assert sorted(p.name for p in destino.iterdir()) == ["fakenet.zip", "version.txt"] and (destino / "version.txt").read_text() == "3.5"
    try:
        zipfile.ZipFile(destino / "fakenet.zip").read("fakenet3.5.zip")  # sin la clave no se lee: es lo que no ve el Defender del anfitrión
    except (RuntimeError, NotImplementedError):
        pass
    else:
        raise AssertionError("el zip de FakeNet-NG tenía que ir cifrado")

    # 9b. En el invitado: iniciar_fakenet() lo abre en trabajo\fakenet, lo arranca y vuelve cuando apunta que ya desvía; parar_fakenet() lo mata
    # (FakeNet-NG 3.5 no tiene fichero de parada) y trae a resultados su registro y el pcap. Con un Popen falso: JAMÁS el de verdad, cambiaría la red de ESTE equipo
    trabajo, salida = tmp / "f-trabajo", tmp / "f-resultados"
    salida.mkdir()

    class FakeNetFalso:
        modo = "bien"

        def __init__(self, orden, cwd=None, **kwargs):
            self.orden, self.cwd, self.pid, self.returncode = orden, Path(cwd), 4242, None
            registro = Path(orden[orden.index("-l") + 1])
            if FakeNetFalso.modo != "cae":
                registro.write_text(f"[Diverter] {analiza.FAKENET_LISTO} packets_1.pcap\n", encoding="utf-8")
                (self.cwd / "packets_1.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")

        def poll(self):
            if FakeNetFalso.modo == "cae":
                self.returncode = 1
            return self.returncode

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("fakenet.exe", timeout)  # FakeNet-NG 3.5 no tiene fichero de parada: se mata

    matados = []
    analiza.subprocess = types.SimpleNamespace(Popen=FakeNetFalso, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired,
                                              run=lambda orden, **kwargs: matados.append(orden))
    herr = tmp / "herr"
    proceso = analiza.iniciar_fakenet(herr, trabajo)
    assert (trabajo / "fakenet" / "fakenet3.5" / "fakenet.exe").read_bytes() == b"MZ falso" and proceso.cwd == trabajo / "fakenet" / "fakenet3.5"
    assert proceso.orden[1:] == ["-l", str(trabajo / "fakenet.log")]
    assert analiza.parar_fakenet(proceso, trabajo, salida) == "FakeNet-NG parado a la fuerza (el pcap puede estar a medias)" and matados == [["taskkill", "/F", "/T", "/PID", "4242"]]
    assert sorted(p.name for p in salida.iterdir()) == ["fakenet.log", "packets_1.pcap"]
    FakeNetFalso.modo = "cae"
    try:
        analiza.iniciar_fakenet(herr, tmp / "f-trabajo-2")
    except analiza.Fallo as error:
        assert "se cerró al arrancar (código 1)" in str(error), error
    else:
        raise AssertionError("FakeNet-NG que se cae al arrancar tenía que fallar")
    (herr / "fakenet" / "fakenet.zip").write_bytes(b"no es un zip")
    try:
        analiza.iniciar_fakenet(herr, tmp / "f-trabajo-3")
    except analiza.Fallo as error:
        assert "no se pudo abrir FakeNet-NG" in str(error), error
    else:
        raise AssertionError("un fakenet.zip roto tenía que fallar")

    # 9c. fijar_puerta(): ARP fijo (MAC inventada, Permanent) para la puerta de enlace de la ruta por defecto, con el PowerShell de System32; nunca lanza.
    # Con un run falso: JAMÁS el de verdad, cambiaría la tabla ARP de ESTE equipo
    pedidas, respuesta = [], {}

    def run_falso(orden, **kwargs):
        pedidas.append(orden)
        if isinstance(respuesta.get("lanza"), Exception):
            raise respuesta["lanza"]
        return subprocess.CompletedProcess(orden, respuesta.get("codigo", 0), respuesta.get("salida", ""), respuesta.get("errores", ""))

    analiza.subprocess = types.SimpleNamespace(run=run_falso, TimeoutExpired=subprocess.TimeoutExpired)
    respuesta.update(salida="192.168.249.254\r\n")
    assert analiza.fijar_puerta() == "ARP fijo para la puerta de enlace 192.168.249.254"
    assert Path(pedidas[0][0]) == analiza.SISTEMA32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    assert all(trozo in pedidas[0][-1] for trozo in ("Get-NetRoute -DestinationPrefix 0.0.0.0/0", "New-NetNeighbor", "-State Permanent", analiza.FAKENET_MAC_PUERTA))
    respuesta.update(codigo=1, salida="", errores="New-NetNeighbor : No\r\n  existe   la ruta")
    assert analiza.fijar_puerta() == "sin ARP fijo para la puerta de enlace: New-NetNeighbor : No existe la ruta"
    respuesta["lanza"] = OSError("no hay PowerShell")
    assert analiza.fijar_puerta() == "sin ARP fijo para la puerta de enlace: no hay PowerShell"
    analiza.subprocess = subprocess

    # 6. Las órdenes «remany vm crear» y «remany vm borrar» dan el motivo en una línea, sin traza
    for argumentos, esperado in ((["crear", "--iso", str(tmp / "no-existe.iso")], "error: no se pudo crear la VM: falta la ISO"),
                                 (["borrar"], "error: no se pudo borrar la VM: no hay ninguna VM")):
        sys.argv = ["remany", "vm", *argumentos]
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                principal.main()
        except SystemExit as fin:
            assert str(fin.code).startswith(esperado), fin.code
        else:
            raise AssertionError(f"«remany vm {argumentos[0]}» tenía que salir con error")
finally:
    shutil.rmtree(tmp)
print("test_vm OK")



