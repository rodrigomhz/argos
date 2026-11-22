"""Máquina virtual de análisis con VMware Workstation: `remany vm crear` la monta sola, sin que nadie toque su ventana.

Parte de la ISO de evaluación de Windows 11 IoT Enterprise LTSC 2024, que el usuario baja de la web de Microsoft (pide un registro). Esa edición no exige TPM ni
Secure Boot, así que la VM no hay que cifrarla y vmrun no pide la contraseña del cifrado. La instalación es desatendida (un autounattend.xml en un CD aparte)
y acepta la licencia de evaluación. No la hace setup.exe sino instalar.cmd, desde WinPE: aplica la imagen con DISM y, antes del primer arranque, deja apagado
Microsoft Defender DENTRO de la VM (sus servicios con Start=4 en el registro sin cargar), porque si no borraría la muestra antes de que se ejecute; con Windows
en marcha, la protección contra alteraciones ya no deja (decisión de Calvo, 2026-11-02; el Defender del anfitrión no se toca). Es lo que hace el generador de
autounattend de Christoph Schneegans (cschneegans/unattend-generator, modifier/Disk.cs).

La VM va sin red, sin USB, sonido, impresora ni 3D, y sin copiar, pegar ni arrastrar con el anfitrión. La cuenta del invitado la genera remAny, como la que trae
el Espacio aislado: un usuario de nombre corriente y una contraseña aleatoria, guardados en vm.json (no se imprimen nunca), que vmrun necesita para trabajar
dentro. VMware Tools se instala en la fase specialize, antes del primer inicio: instalado al entrar, su instalador llegó a reiniciar la VM y la marca de lista
no se escribía (2026-11-02). Entra sola (AutoLogon) y, cuando deja su marca de lista, remAny desconecta los CD, borra el del autounattend
(lleva la contraseña) y guarda la instantánea «limpia» con el escritorio en marcha: cada análisis volverá a ella.

Por qué así y no con clics: VMware no hace caso de los clics ni las teclas simulados (probado el 2026-11-02), y una VM que haya que montar a mano no se puede
dar con la app.
"""
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile
from pathlib import Path, PureWindowsPath
from xml.sax.saxutils import escape

from remany import DATOS, actualiza, dinamico, herramientas

VMWARE = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "VMware" / "VMware Workstation"
VMRUN, VDISK, ISO_TOOLS = VMWARE / "vmrun.exe", VMWARE / "vmware-vdiskmanager.exe", VMWARE / "windows.iso"
CARPETA = DATOS / "vm"
CONFIG = CARPETA / "vm.json"
NOMBRE = "remany-win11"
URL_ISO = "https://www.microsoft.com/es-es/evalcenter/download-windows-11-iot-enterprise-ltsc-eval"
PATRON_ISO = "*IOT_LTSC_EVAL*x64*.iso"  # el nombre con el que la sirve Microsoft (26100.1742...CLIENT_IOT_LTSC_EVAL_x64FRE_en-us.iso)
# ponytail: nombre fijo; si remAny se usara mucho, el malware podría apuntarlo en su lista de sandboxes (como ya hace con WDAGUtilityAccount). Mejorar: elegirlo al azar
USUARIO = "marta"
INSTANTANEA = "limpia"
MARCA = r"C:\remany\listo.txt"  # la escribe el primer inicio de sesión, con VMware Tools ya instalado (en specialize)
CD = ("sata0:1", "sata0:2", "sata0:3")  # Windows, autounattend y VMware Tools
ESPERA = 3600  # s máximos de instalación. Medido en el portátil de Calvo: ~18 min hasta la pantalla de la cuenta
PAUSA = 15
ASENTAR = 60  # s tras la marca para que el escritorio acabe de arrancar antes de la instantánea
ARRANQUE = 180  # s máximos desde «start» hasta que se puede entrar. Medido: ~23 s volviendo a «limpia» (con memoria)
IP_INVITADO, PUERTA = dinamico.IP_RED_FALSA, dinamico.PUERTA_RED_FALSA  # las del ejemplo de FakeNet-NG; la puerta de enlace no existe: basta con que haya ruta
PYTHON_INVITADO = rf"{dinamico.INVITADO_HERRAMIENTAS}\python\python.exe"
# Las herramientas entran en la VM en UN zip comprimido, que abre el tar.exe de Windows (desde 10 1803). Medido el 2026-11-04: copiar la carpeta (364
# ficheros, 45,6 MB) se llevaba 96,6 s de los 217 de un análisis; vmrun copia a ~1 MB/s, y el mismo zip sin comprimir tardó 43,6 s (más 8,5 s de tar).
# Comprimido (deflate 1) pesa 25,9 MB y se hace en 3,6 s. Va junto a la carpeta de las herramientas, no en la de entrada: una muestra que se llamase igual
# no lo pisa
TAR = r"C:\Windows\System32\tar.exe"
ZIP_INVITADO = PureWindowsPath(dinamico.INVITADO_HERRAMIENTAS).with_suffix(".zip")
# CAPEsolo, el motor opcional (lo baja «actualiza» si el usuario lo acepta): se instala UNA vez dentro, desde «limpia», y se guarda en su propia instantánea
# («capesolo-<versión>»), a la que vuelve cada análisis con CAPEsolo. Medido el 2026-11-10: instalarlo lleva ~7 min (Python 231 s, pip 139 s, los VC++ 54 s), más
# copiar ~160 MB. Dentro de la VM cmd.exe no funciona por vmrun (hasta «cmd /c ver» sale con 1): todo se lanza directo
MOTORES = ("noriben", "capesolo")
CAPESOLO_INVITADO = r"C:\capesolo"
PYTHON_CAPESOLO = r"C:\Python312\python.exe"
VC_BIEN = ("0", "1638", "3010")  # salidas de los VC++ que valen: instalado, ya había uno igual o más nuevo, instalado y pide reiniciar

VMX = """.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
virtualHW.productCompatibility = "hosted"
displayName = "{nombre}"
annotation = "VM de analisis de remAny. Sin red. Nunca iniciar sesion aqui con una cuenta real."
guestOS = "windows9-64"
firmware = "bios"
nvram = "{nombre}.nvram"
memsize = "4096"
numvcpus = "2"
cpuid.coresPerSocket = "2"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"
vmci0.present = "TRUE"
hpet0.present = "TRUE"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "{nombre}.vmdk"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "{iso}"
sata0:1.startConnected = "TRUE"
sata0:2.present = "TRUE"
sata0:2.deviceType = "cdrom-image"
sata0:2.fileName = "{respuestas}"
sata0:2.startConnected = "TRUE"
sata0:3.present = "TRUE"
sata0:3.deviceType = "cdrom-image"
sata0:3.fileName = "{tools}"
sata0:3.startConnected = "TRUE"
ethernet0.present = "TRUE"
ethernet0.connectionType = "pvn"
ethernet0.pvnID = "{segmento}"
ethernet0.virtualDev = "e1000e"
ethernet0.addressType = "generated"
ethernet0.startConnected = "FALSE"
usb.present = "FALSE"
ehci.present = "FALSE"
usb_xhci.present = "FALSE"
sound.present = "FALSE"
serial0.present = "FALSE"
floppy0.present = "FALSE"
mks.enable3d = "FALSE"
isolation.tools.dnd.disable = "TRUE"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
tools.upgrade.policy = "manual"
powerType.powerOff = "soft"
powerType.reset = "soft"
"""
# firmware bios: con el disco vacío, el CD de Windows arranca sin el «Press any key to boot from CD» de UEFI, que nadie pulsaría.
# ethernet0: la única tarjeta, en un segmento LAN de VMware («pvn») propio de esta VM: no hay nada más conectado, ni tu equipo ni internet, y no toca la red
# del anfitrión. Existe para que FakeNet-NG tenga dónde escuchar (sin ruta, Windows no deja salir el paquete y FakeNet-NG no lo ve). Va desconectada
# durante la instalación y se conecta justo antes de la instantánea

# Lo que corre en WinPE en lugar de setup.exe (ver arriba). Termina reiniciando: setup.exe no llega a instalar nada. Si falla, se queda parado con el motivo en la
# ventana de la VM, y crear() acaba por tiempo
INSTALAR = (
    "@echo off\r\n"
    "set \"IMAGEN=\"\r\n"
    "set \"RESPUESTAS=\"\r\n"
    "for %%d in (C D E F G H I J) do (\r\n"
    "  if exist %%d:\\sources\\install.wim set \"IMAGEN=%%d:\\sources\\install.wim\"\r\n"
    "  if exist %%d:\\autounattend.xml set \"RESPUESTAS=%%d:\\autounattend.xml\"\r\n"
    ")\r\n"
    "if not defined IMAGEN goto :fallo\r\n"
    "if not defined RESPUESTAS goto :fallo\r\n"
    "(\r\n"
    "  echo select disk 0\r\n"
    "  echo clean\r\n"
    "  echo create partition primary\r\n"
    "  echo format quick fs=ntfs label=Windows\r\n"
    "  echo active\r\n"
    "  echo assign letter=W\r\n"
    ") > X:\\diskpart.txt\r\n"
    "diskpart.exe /s X:\\diskpart.txt || goto :fallo\r\n"
    "dism.exe /Apply-Image /ImageFile:%IMAGEN% /Index:1 /ApplyDir:W:\\ || goto :fallo\r\n"
    "bcdboot.exe W:\\Windows /s W: /f BIOS || goto :fallo\r\n"
    "mkdir W:\\Windows\\Panther\r\n"
    "copy /y %RESPUESTAS% W:\\Windows\\Panther\\unattend.xml || goto :fallo\r\n"
    "reg.exe load HKLM\\remany W:\\Windows\\System32\\config\\SYSTEM || goto :fallo\r\n"
    "for %%s in (Sense WdBoot WdFilter WdNisDrv WdNisSvc WinDefend) do reg.exe add HKLM\\remany\\ControlSet001\\Services\\%%s /v Start /t REG_DWORD /d 4 /f\r\n"
    "reg.exe unload HKLM\\remany\r\n"
    "wpeutil.exe reboot\r\n"
    "goto :eof\r\n"
    ":fallo\r\n"
    "echo La instalacion de la VM de remAny ha fallado en este paso.\r\n"
    "pause\r\n"
)
DEFENDER = ("Sense", "WdBoot", "WdFilter", "WdNisDrv", "WdNisSvc", "WinDefend")  # los servicios que INSTALAR apaga dentro de la VM

# El CD de VMware Tools se reconoce por VMwareToolsUpgrader.exe: el de Windows también tiene un setup.exe en la raíz. «/s /v /qn REBOOT=R», como
# resource/VMwareTools.ps1 del generador de Schneegans: con /v "/qn REBOOT=R" la VM se reinició al acabar
INSTALAR_TOOLS = (
    "@echo off\r\n"
    "for %%d in (D E F G H I J) do if exist %%d:\\VMwareToolsUpgrader.exe (start \"\" /wait %%d:\\setup.exe /s /v /qn REBOOT=R & goto :eof)\r\n"
)

RESPUESTAS = """<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>0c0a:0000040a</InputLocale>
      <SystemLocale>es-ES</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>es-ES</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserData><AcceptEula>true</AcceptEula></UserData>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>cmd.exe /c for %d in (C D E F G H I J) do if exist %d:\\instalar.cmd call %d:\\instalar.cmd</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>cmd.exe /c for %d in (D E F G H I J) do if exist %d:\\instalar-tools.cmd call %d:\\instalar-tools.cmd</Path>
          <Description>VMware Tools</Description>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Path>cmd.exe /c reg.exe add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v EnableLUA /t REG_DWORD /d 0 /f</Path>
          <Description>UAC apagado dentro de la VM</Description>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>0c0a:0000040a</InputLocale>
      <SystemLocale>es-ES</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>es-ES</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <TimeZone>Romance Standard Time</TimeZone>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{usuario}</Name>
            <Group>Administrators</Group>
            <Password><Value>{clave}</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <Username>{usuario}</Username>
        <Password><Value>{clave}</Value><PlainText>true</PlainText></Password>
        <LogonCount>9999999</LogonCount>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <CommandLine>powershell -NoProfile -Command "$a = Get-NetAdapter -Physical | Select-Object -First 1; $a | New-NetIPAddress -IPAddress {ip} -PrefixLength 24 -DefaultGateway {puerta} | Out-Null; $a | Set-DnsClientServerAddress -ServerAddresses {puerta}"</CommandLine>
          <Description>IP fija en el segmento aislado, con puerta de enlace: FakeNet-NG solo ve lo que tiene ruta</Description>
        </SynchronousCommand>
        <SynchronousCommand wcm:action="add">
          <Order>2</Order>
          <CommandLine>cmd /c mkdir {carpeta_marca} &amp; echo listo&gt; {marca}</CommandLine>
          <Description>Marca de lista para remAny</Description>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"""
# LogonCount: sin él, el AutoLogon vale para un solo inicio, y una muestra que reinicie la VM la dejaría en la pantalla de la contraseña

# El ISO con IMAPI2, que trae Windows: rutas por variables de entorno, nunca dentro de la orden
ORDEN_ISO = r"""
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;
public static class EscritorIso {
    public static void Escribir(string ruta, object flujo, int bloque, int bloques) {
        IStream i = (IStream)flujo;
        byte[] b = new byte[bloque];
        using (FileStream o = File.Create(ruta)) {
            while (bloques-- > 0) { i.Read(b, bloque, IntPtr.Zero); o.Write(b, 0, bloque); }
        }
    }
}
'@
$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate = 3
$fsi.VolumeName = "REMANY_INST"
$fsi.Root.AddTree($env:REMANY_ORIGEN, $false)
$r = $fsi.CreateResultImage()
[EscritorIso]::Escribir($env:REMANY_ISO, $r.ImageStream, $r.BlockSize, $r.TotalBlocks)
"""


class ErrorVM(Exception):
    """No se pudo crear o usar la VM; el texto es para el usuario."""


def vmx(iso, respuestas):
    segmento = secrets.token_hex(16)  # el Id del segmento LAN, como lo escribe VMware: «89 33 2a f5 61 da b1 9f-1a 25 86 0f db ef 4a b4»
    segmento = " ".join(segmento[i:i + 2] for i in range(0, 16, 2)) + "-" + " ".join(segmento[i:i + 2] for i in range(16, 32, 2))
    return VMX.format(nombre=NOMBRE, iso=iso, respuestas=respuestas, tools=ISO_TOOLS, segmento=segmento)


def respuestas(usuario, clave):
    carpeta_marca = MARCA.rsplit("\\", 1)[0]
    return RESPUESTAS.format(usuario=escape(usuario), clave=escape(clave), carpeta_marca=carpeta_marca, marca=MARCA, ip=IP_INVITADO, puerta=PUERTA)


def buscar_iso(carpeta=None):
    """La ISO de evaluación más reciente de la carpeta (Descargas si no se dice otra); None si no hay."""
    carpeta = Path(carpeta) if carpeta else Path.home() / "Downloads"
    isos = sorted(carpeta.glob(PATRON_ISO), key=lambda ruta: ruta.stat().st_mtime)
    return isos[-1] if isos else None


def leer_config():
    """{"vmx", "usuario", "clave"} de la VM creada; None si no hay."""
    try:
        return json.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _vmrun(*argumentos, config=None, espera=300):
    """(código, salida) de vmrun; con config, entra en el invitado con su usuario. La contraseña va en la orden: vmrun no la lee de otro sitio."""
    invitado = ["-gu", config["usuario"], "-gp", config["clave"]] if config else []
    try:
        r = subprocess.run([str(VMRUN), "-T", "ws", *invitado, *map(str, argumentos)], capture_output=True, text=True, errors="replace",
                           timeout=espera, creationflags=herramientas.SIN_VENTANA)
    except subprocess.TimeoutExpired:
        return None, f"vmrun {argumentos[0]} no respondió en {espera} s"
    return r.returncode, r.stdout.strip()


def _hacer_iso(origen, destino):
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ORDEN_ISO], check=True, capture_output=True,
                   env={**os.environ, "REMANY_ORIGEN": str(origen), "REMANY_ISO": str(destino)}, creationflags=herramientas.SIN_VENTANA)


def _lista(config):
    """True cuando VMware Tools corre en el invitado y el primer inicio dejó su marca."""
    codigo, salida = _vmrun("checkToolsState", config["vmx"], espera=60)
    if codigo != 0 or "running" not in salida:
        return False
    codigo, _ = _vmrun("fileExistsInGuest", config["vmx"], MARCA, config=config, espera=60)
    return codigo == 0


def crear(iso=None, aviso=print):
    """Crea la VM y su instantánea «limpia». Devuelve la ruta del .vmx; ErrorVM si no puede (falta VMware o la ISO, ya hay una VM, no termina...)."""
    if not VMRUN.is_file() or not VDISK.is_file():
        raise ErrorVM(f"no está VMware Workstation (se busca {VMRUN}). Es gratuito para uso personal: instálalo y vuelve a probar")
    iso = Path(iso) if iso else buscar_iso()
    if iso is None or not iso.is_file():
        raise ErrorVM(f"falta la ISO de Windows 11 IoT Enterprise LTSC 2024 de evaluación (x64). Bájala de {URL_ISO} y pásala con --iso, o déjala en Descargas")
    carpeta = CARPETA / NOMBRE
    if carpeta.exists():
        raise ErrorVM(f"ya hay una VM en {carpeta}: si quieres otra, bórrala antes (con VMware apagada)")
    carpeta.mkdir(parents=True)
    # red_aislada: la VM tiene la tarjeta del segmento aislado para FakeNet-NG (las creadas antes del 2026-11-03 no la tienen)
    config = {"vmx": str(carpeta / f"{NOMBRE}.vmx"), "usuario": USUARIO, "clave": secrets.token_urlsafe(18), "red_aislada": True}
    CONFIG.write_text(json.dumps(config), encoding="utf-8")  # antes de nada: sin ella, una VM a medias no tendría quien la abriera
    aviso("Creando el disco (64 GB, crece según se usa)...")
    subprocess.run([str(VDISK), "-c", "-s", "64GB", "-a", "lsilogic", "-t", "0", str(carpeta / f"{NOMBRE}.vmdk")], check=True, capture_output=True,
                   creationflags=herramientas.SIN_VENTANA)  # -a lsilogic: «para los demás adaptadores», dice vdiskmanager; la VM lo pone en SATA
    origen, respuestas_iso = carpeta / "respuestas", carpeta / "respuestas.iso"
    origen.mkdir()
    try:
        (origen / "autounattend.xml").write_text(respuestas(config["usuario"], config["clave"]), encoding="utf-8")
        (origen / "instalar.cmd").write_bytes(INSTALAR.encode("ascii"))
        (origen / "instalar-tools.cmd").write_bytes(INSTALAR_TOOLS.encode("ascii"))
        _hacer_iso(origen, respuestas_iso)
    finally:
        shutil.rmtree(origen)  # lleva la contraseña: solo queda dentro del ISO, que se borra al terminar
    Path(config["vmx"]).write_text(vmx(iso, respuestas_iso), encoding="utf-8")
    codigo, salida = _vmrun("start", config["vmx"], "nogui")
    if codigo != 0:
        raise ErrorVM(f"VMware no arrancó la VM: {salida}")
    aviso("Instalando Windows sin ventana (unos 20 minutos medidos; puedes verlo abriendo el .vmx en VMware)...")
    limite = time.monotonic() + ESPERA
    while not _lista(config):
        if time.monotonic() > limite:
            raise ErrorVM(f"la instalación no terminó en {ESPERA // 60} min: abre {config['vmx']} en VMware para ver dónde se quedó")
        time.sleep(PAUSA)
    for cd in CD:  # que la instantánea no lleve los CD: el del autounattend tiene la contraseña y el de Windows ofrecería reinstalar
        _vmrun("disconnectNamedDevice", config["vmx"], cd)
    codigo, salida = _vmrun("connectNamedDevice", config["vmx"], "ethernet0")  # la tarjeta del segmento aislado, ya con su IP fija: conectada en «limpia»
    if codigo != 0:
        raise ErrorVM(f"no se pudo conectar la tarjeta del segmento aislado: {salida}")
    respuestas_iso.unlink(missing_ok=True)
    time.sleep(ASENTAR)
    aviso(f"Guardando la instantánea «{INSTANTANEA}»...")
    codigo, salida = _vmrun("snapshot", config["vmx"], INSTANTANEA)
    if codigo != 0:
        raise ErrorVM(f"no se pudo guardar la instantánea: {salida}")
    return config["vmx"]


def borrar():
    """Apaga y borra la VM y su vm.json (para rehacerla, p. ej. cuando caduquen los 90 días de la evaluación). Devuelve la carpeta borrada; ErrorVM si no hay o no se puede."""
    config, carpeta = leer_config(), CARPETA / NOMBRE
    if config is None and not carpeta.exists():
        raise ErrorVM("no hay ninguna VM de remAny que borrar")
    if config and Path(config["vmx"]).is_file():
        _vmrun("stop", config["vmx"], "hard")  # apagada ya, falla y da igual
        codigo, salida = _vmrun("deleteVM", config["vmx"])
        if codigo != 0:
            raise ErrorVM(f"VMware no pudo borrarla ({salida}): ¿la tienes abierta en su ventana?")
    shutil.rmtree(carpeta, ignore_errors=True)
    if carpeta.exists():
        raise ErrorVM(f"no se pudo borrar {carpeta}: ¿la tienes abierta en VMware?")
    CONFIG.unlink(missing_ok=True)
    return carpeta


CERRANDO = "remAny se está cerrando: no se usa la VM"
# La VM con un análisis en marcha, y si se canceló o se cierra remAny: cancelar() y cortar() la devuelven a «limpia» (lo que corre dentro muere con ella)
_en_uso = None
_cancelado = False
_cortado = False
_cerrojo = threading.Lock()


class _Cancelado(Exception):
    """El usuario canceló: analizar() no da más pasos."""


def _seguir():
    if _cancelado:
        raise _Cancelado


def disponible():
    """(True, "") si se puede analizar en la VM (VMware, la VM creada y las herramientas del invitado); (False, motivo) si no. No toca la VM."""
    if not VMRUN.is_file():
        return False, "no está VMware Workstation"
    config = leer_config()
    if config is None or not Path(config["vmx"]).is_file():
        return False, "no hay VM de análisis: créala con «remany vm crear»"
    if herramientas.datos_invitado() is None:
        return False, "faltan herramientas del análisis dinámico (Python embebible, Noriben o Process Monitor): ejecuta «remany actualiza»"
    return True, ""


def _devolver():
    """Vuelve a «limpia» la VM que tenga un análisis en marcha: lo que corre dentro muere con ella y runProgramInGuest vuelve con error."""
    with _cerrojo:
        vmx = _en_uso
    if vmx:
        _vmrun("revertToSnapshot", vmx, INSTANTANEA)


def cancelar():
    """La del botón «Cancelar»: analizar() acaba como «cancelado» y no da más pasos hasta reanudar(). Vuelve con la VM ya en «limpia»."""
    global _cancelado
    with _cerrojo:
        _cancelado = True
    _devolver()


def reanudar():
    """Deshace cancelar(), cuando el análisis cancelado ya acabó."""
    global _cancelado
    with _cerrojo:
        _cancelado = False


def cortar():
    """Al cerrar la ventana: devuelve la VM a «limpia» y no deja empezar otro análisis. Irreversible a propósito, como dinamico.cortar: el proceso termina justo después."""
    global _cortado
    with _cerrojo:
        _cortado = True
    _devolver()


def _zip_herramientas(carpeta):
    """Las herramientas del invitado (herramientas.INVITADO) en carpeta/herramientas.zip, comprimidas y dentro de su carpeta («herramientas/python/...»):
    abierto en C:\\remany deja C:\\remany\\herramientas igual que copiar la carpeta."""
    destino = carpeta / ZIP_INVITADO.name
    nombre = PureWindowsPath(dinamico.INVITADO_HERRAMIENTAS).name
    with zipfile.ZipFile(destino, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:  # nivel 1: 25,9 MB en 3,6 s; el 6 solo baja a 24,9 MB y tarda 4,4 s
        for fichero in sorted(herramientas.INVITADO.rglob("*")):
            if fichero.is_file():
                z.write(fichero, f"{nombre}/{fichero.relative_to(herramientas.INVITADO).as_posix()}")
    return destino


def instantanea_capesolo():
    return f"capesolo-{actualiza.CAPESOLO['version']}"


def preparar_capesolo(config):
    """(nombre de la instantánea con CAPEsolo instalado, True si la acaba de hacer); si aún no existe, la hace desde «limpia» con lo que bajó «remany actualiza» (herramientas\\capesolo).
    ErrorVM si el usuario no lo ha aceptado o falta la copia. Al acabar, pase lo que pase, la VM vuelve a «limpia». Como analizar(), se corta con cancelar()."""
    vmx, nombre = config["vmx"], instantanea_capesolo()
    if not actualiza.capesolo_aceptado():
        raise ErrorVM("CAPEsolo no declara licencia y no lo has aceptado: si lo quieres, «setx REMANY_CAPESOLO acepto» y después «remany actualiza»")
    codigo, lista = _vmrun("listSnapshots", vmx)
    if codigo == 0 and nombre in lista.splitlines()[1:]:  # la primera línea es «Total snapshots: N»
        return nombre, False
    carpeta = herramientas.CARPETA / "capesolo"
    if not (carpeta / "version.txt").is_file() or (carpeta / "version.txt").read_text() != actualiza.CAPESOLO["version"]:
        raise ErrorVM(f"falta CAPEsolo {actualiza.CAPESOLO['version']}: bájalo con «remany actualiza»")
    with tempfile.TemporaryDirectory(prefix="remany-capesolo-") as temporal:
        paquete = Path(shutil.make_archive(str(Path(temporal) / "capesolo"), "zip", carpeta))
        try:
            _paso("revertToSnapshot", vmx, INSTANTANEA)
            _seguir()
            _paso("start", vmx, "nogui")
            limite = time.monotonic() + ARRANQUE
            while _vmrun("fileExistsInGuest", vmx, MARCA, config=config, espera=60)[0] != 0:
                _seguir()
                if time.monotonic() > limite:
                    raise ErrorVM(f"la VM no respondió en {ARRANQUE} s tras volver a «{INSTANTANEA}»")
                time.sleep(2)
            _paso("createDirectoryInGuest", vmx, CAPESOLO_INVITADO, config=config)
            _paso("CopyFileFromHostToGuest", vmx, paquete, rf"{CAPESOLO_INVITADO}\capesolo.zip", config=config, espera=1800)
            _paso("runProgramInGuest", vmx, TAR, "-xf", rf"{CAPESOLO_INVITADO}\capesolo.zip", "-C", CAPESOLO_INVITADO, config=config, espera=600)
            for vc in actualiza.URL_VC:
                _seguir()
                codigo, salida = _vmrun("runProgramInGuest", vmx, rf"{CAPESOLO_INVITADO}\{vc}", "/install", "/quiet", "/norestart", config=config, espera=600)
                if codigo != 0 and salida.rsplit(":", 1)[-1].strip() not in VC_BIEN:
                    raise ErrorVM(f"no se pudo instalar {vc} en la VM: {salida}")
            _seguir()
            _paso("runProgramInGuest", vmx, rf"{CAPESOLO_INVITADO}\{actualiza.CAPESOLO['python']['nombre']}", "/quiet", "InstallAllUsers=1", "PrependPath=1",
                  r"TargetDir=C:\Python312", "Include_test=0", config=config, espera=1200)
            _seguir()
            _paso("runProgramInGuest", vmx, PYTHON_CAPESOLO, "-m", "pip", "install", "--no-index", "--find-links", rf"{CAPESOLO_INVITADO}\wheels",
                  f"CAPEsolo=={actualiza.CAPESOLO['version']}", config=config, espera=1800)
            _paso("deleteDirectoryInGuest", vmx, CAPESOLO_INVITADO, config=config)
            _seguir()
            _paso("snapshot", vmx, nombre)  # con la VM en marcha y la sesión iniciada, como «limpia»: volver a ella es rápido
        finally:
            _vmrun("revertToSnapshot", vmx, INSTANTANEA)
    return nombre, True  # recién instalado: este análisis tardó además lo de instalarlo


def _paso(*argumentos, config=None, espera=300):
    """Una orden de vmrun que tiene que salir bien: ErrorVM con lo que dijo si no."""
    codigo, salida = _vmrun(*argumentos, config=config, espera=espera)
    if codigo != 0:
        raise ErrorVM(f"vmrun {argumentos[0]}: {salida.replace(config['clave'], '***') if config else salida}")


def analizar(fichero, clave, tiempo=dinamico.TIEMPO, maximo=None, aviso=None, motor="noriben", recoger=False, argumentos=()):
    """Lo mismo que dinamico.analizar, pero en la VM de VMware y con el mismo script del invitado (remany/invitado/analiza.py). Devuelve
    {"resultados": carpeta, "estado": ..., "motivo": ...}; ErrorVM si no hay VM o no se puede usar.
    motor: «noriben» o «capesolo» (vuelve a su instantánea, que preparar_capesolo hace la primera vez: unos 10 min).

    Vuelve a «limpia», copia dentro las herramientas y la entrada (la muestra tal cual: el zip CIFRADO, que se abre dentro), ejecuta el script y trae
    su carpeta de resultados; al final, pase lo que pase, vuelve a «limpia» y la muestra se va con lo que hiciera. aviso(fase) como en dinamico.analizar.
    El script corre con -interactive en la sesión del escritorio; la imagen apaga UAC, así que conserva el token de administrador que necesitan Process
    Monitor y ETW. Una muestra que necesite clics o ventanas ya tiene escritorio, pero no a nadie que se los dé.
    """
    global _en_uso
    if _cortado:  # sin cerrojo: solo para fallar antes de preparar nada; la comprobación que cuenta es la de justo antes de usar la VM
        raise ErrorVM(CERRANDO)
    config = leer_config()
    if config is None or not Path(config["vmx"]).is_file():
        raise ErrorVM("no hay VM de análisis: créala con «remany vm crear»")
    if herramientas.datos_invitado() is None:
        raise ErrorVM("faltan herramientas del análisis dinámico (Python embebible, Noriben o Process Monitor): ejecuta «remany actualiza»")
    if motor not in MOTORES:
        raise ErrorVM(f"motor desconocido: {motor}")
    if clave is None and Path(fichero).name.lower() in dinamico.NOMBRES_DE_REMANY:
        raise ErrorVM(f"el fichero se llama {Path(fichero).name}, como uno de los de remAny en la carpeta de entrada: cámbiale el nombre")
    vmx, aviso = config["vmx"], aviso or (lambda fase: None)
    # Con CAPEsolo, más margen: dentro, CAPEsolo ya tiene el suyo (invitado/analiza.py, MARGEN_CAPESOLO) y alrededor van ETW y la red falsa
    espera, codigo, traida, salida = maximo or tiempo + dinamico.MARGEN + (300 if motor == "capesolo" else 0), 0, 0, ""
    resultados = dinamico.nueva_carpeta_resultados()
    cancelado = {"resultados": resultados, "estado": "cancelado", "motivo": dinamico.CANCELADO, "maquina": "vm", "red_falsa": None}
    instalado = False  # True si este análisis instaló CAPEsolo en la VM (preparar_capesolo): su tiempo no vale para estimar los siguientes
    with tempfile.TemporaryDirectory(prefix="remany-entrada-") as entrada, tempfile.TemporaryDirectory(prefix="remany-herramientas-") as temporal:
        entrada = Path(entrada)
        dinamico.preparar_entrada(entrada, fichero, clave, tiempo, recoger, argumentos)
        zip_herramientas = _zip_herramientas(Path(temporal))
        ajustes = json.loads((entrada / "config.json").read_text(encoding="utf-8"))
        # sin apagar: sus resultados salen por vmrun. red_falsa: el script arranca FakeNet-NG, si la VM tiene la tarjeta aislada y «remany actualiza» lo bajó.
        # Con CAPEsolo, no (2026-11-12). FakeNet-NG desvía también el tráfico local y lee cada paquete en 1500 bytes; los locales van en trozos de hasta 64 KB y, al
        # reinyectarlos cortados, Windows los rechaza (WinError 87): el monitor de CAPEsolo, que manda lo que ve a 127.0.0.1:9999, no llegaba a mandar nada (en el pcap,
        # 1500 bytes de 41740). Bajar el MTU local no lo cambia, y sin desviar («DivertTraffic: No») FakeNet-NG 3.5 se cae al arrancar (fn_addr sin definir). Sin red
        # falsa, ETW sigue viendo sus consultas DNS e intentos de conexión
        red_falsa = config.get("red_aislada") is True and (herramientas.INVITADO / "fakenet" / "version.txt").is_file() and motor != "capesolo"
        cancelado["red_falsa"] = red_falsa
        (entrada / "config.json").write_text(json.dumps({**ajustes, "apagar": False, "red_falsa": red_falsa, "motor": motor}), encoding="utf-8")
        with _cerrojo:  # «mirar _cortado y _cancelado y apuntar la VM» sin que cortar() ni cancelar() se crucen
            if _cortado:
                resultados.rmdir()
                raise ErrorVM(CERRANDO)
            if _cancelado:  # cancelado antes de tocar la VM: la carpeta de resultados se queda como está
                return cancelado
            _en_uso = vmx
        try:
            aviso("arrancando")
            instantanea, instalado = preparar_capesolo(config) if motor == "capesolo" else (INSTANTANEA, False)
            _paso("revertToSnapshot", vmx, instantanea)
            _seguir()
            _paso("start", vmx, "nogui")
            limite = time.monotonic() + ARRANQUE
            while _vmrun("fileExistsInGuest", vmx, MARCA, config=config, espera=60)[0] != 0:  # dentro y con la sesión iniciada
                _seguir()
                if time.monotonic() > limite:
                    raise ErrorVM(f"la VM no respondió en {ARRANQUE} s tras volver a «{INSTANTANEA}»")
                time.sleep(2)
            _paso("CopyFileFromHostToGuest", vmx, zip_herramientas, ZIP_INVITADO, config=config)
            _paso("runProgramInGuest", vmx, TAR, "-xf", ZIP_INVITADO, "-C", ZIP_INVITADO.parent, config=config)  # deja C:\remany\herramientas como antes
            _seguir()
            _paso("CopyFileFromHostToGuest", vmx, entrada, dinamico.INVITADO_ENTRADA, config=config)
            _paso("createDirectoryInGuest", vmx, dinamico.INVITADO_RESULTADOS, config=config)
            _seguir()
            aviso("ejecutando")
            codigo, _ = _vmrun("runProgramInGuest", vmx, "-interactive", PYTHON_INVITADO, "-I", rf"{dinamico.INVITADO_ENTRADA}\analiza.py",
                               dinamico.INVITADO_ENTRADA, dinamico.INVITADO_RESULTADOS, config=config, espera=espera)
            _seguir()  # cancelar() devolvió la VM a «limpia» y con ella murió el script: no hay nada que traer
            aviso("apagando")
            # Lo que trae es dato NO fiable (lo ha podido escribir la muestra), como la carpeta compartida del Espacio aislado: informe() lo lee como texto
            resultados.rmdir()  # vmrun crea la carpeta de destino al copiar la del invitado
            traida, salida = _vmrun("CopyFileFromGuestToHost", vmx, dinamico.INVITADO_RESULTADOS, resultados, config=config)
            resultados.mkdir(exist_ok=True)
        except _Cancelado:
            pass
        except ErrorVM:
            if not _cancelado:  # un paso que falla porque cancelar() devolvía la VM a «limpia» a la vez no es un error
                raise
        finally:
            _vmrun("revertToSnapshot", vmx, INSTANTANEA)  # la muestra y todo lo que hiciera se van con la instantánea
            with _cerrojo:
                _en_uso = None
    if _cancelado:  # también si acabó justo antes de que llegara cancelar(): lo que se cancela se da por cancelado, como en el Espacio aislado
        return cancelado
    fin = dinamico._leer_fin(resultados)
    if fin:
        estado, motivo = fin
    elif codigo is None:
        estado, motivo = "tiempo agotado", f"el invitado no terminó en {espera} s"
    elif traida != 0:
        estado, motivo = "sin respuesta", f"no se pudieron traer los resultados de la VM: {salida}"
    else:
        estado, motivo = "sin respuesta", "la VM no dejó fin.json"
    return {"resultados": resultados, "estado": estado, "motivo": motivo, "maquina": "vm", "red_falsa": red_falsa, "capesolo_instalado": instalado}

