// Reglas propias de remAny (2026-11-23): scripts que descargan algo y lo ejecutan, o que esconden PowerShell. Son la forma más común de malware por correo (.js,
// .vbs, .hta, .ps1, .bat, .cmd, accesos directos .lnk) y lo demás no los veía: YARA Forge, Defender al escanear el fichero, capa y EMBER2024 (un .js de descargador
// de manual salía «sin indicios»). Solo en lo que NO es un ejecutable de Windows (un programa legítimo puede llevar estas cadenas en su código) y con combinaciones,
// no palabras sueltas. Cuentan como cualquier regla de YARA: «sospechoso», y la prueba es su nombre y su descripción. ascii y wide: un .lnk guarda su orden en UTF-16.

rule remany_powershell_codificado {
    meta:
        description = "Lanza PowerShell con la orden escondida en base64 (-EncodedCommand): lo típico del primer paso de una infección"
    strings:
        $ps = "powershell" nocase ascii wide
        $codificado = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/]{40,}={0,2}/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and $ps and $codificado
}

rule remany_descarga_y_ejecuta_powershell {
    meta:
        description = "PowerShell que descarga algo de Internet y lo ejecuta en la misma orden (Invoke-Expression con DownloadString o Invoke-WebRequest, o descargar y luego Start-Process)"
    strings:
        // Con la forma de una orden: la descarga justo detrás de «iex (», o su resultado entubado a iex, o bajar a un fichero y lanzarlo en la misma línea. Un manifiesto de
        // módulo o una lista de palabras clave (un resaltador de sintaxis en un .js empaquetado) no; un instalador que descarga en una línea y ejecuta en otra, tampoco
        // (medido el 2026-11-23 con los 38.151 scripts de este equipo: ver evaluacion/README.md)
        $ejecuta_descarga = /[^a-z0-9_-](iex|invoke-expression)\s*\(*\s*(new-object\s+(system\.)?net\.webclient|iwr\s|irm\s|invoke-webrequest\s|invoke-restmethod\s)/ nocase ascii wide
        $descarga_tuberia = /(\.downloadstring\s*\(|(iwr|irm|invoke-webrequest|invoke-restmethod)\s+[^\r\n|]{0,200})\|\s*(iex|invoke-expression)/ nocase ascii wide
        $descarga_y_lanza = /(\.downloadfile\s*\(|(iwr|invoke-webrequest)\s[^\r\n]{0,200}-outfile\s|start-bitstransfer\s)[^\r\n]{0,300}(start-process\s|saps\s|&\s*["']?\$env:|start\s+["']?\$env:)/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and any of them
}

rule remany_script_descarga_y_ejecuta {
    meta:
        description = "Script de Windows (JScript, VBScript, HTA) que descarga algo de Internet y lo ejecuta o lo guarda en el disco"
    strings:
        // La llamada de verdad, con el nombre del objeto: una lista de palabras clave (las de un resaltador de sintaxis, en un .js empaquetado) no basta
        $http = /(createobject|activexobject)\s*\(\s*["'][^"']{0,30}(xmlhttp|winhttprequest)/ nocase ascii wide
        $ejecuta = /(createobject|activexobject)\s*\(\s*["'](wscript\.shell|shell\.application)/ nocase ascii wide
        $guarda1 = /(createobject|activexobject)\s*\(\s*["']adodb\.stream/ nocase ascii wide
        $guarda2 = "SaveToFile" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and $http and ($ejecuta or all of ($guarda*))
}

rule remany_herramienta_windows_descarga {
    meta:
        description = "Usa una herramienta de Windows para bajar o lanzar algo de Internet (certutil, bitsadmin, mshta, regsvr32, rundll32 o msiexec): un truco de malware para no llevar su propio descargador"
    strings:
        $certutil = /certutil(\.exe)?["']?\s+[^\r\n]{0,60}-urlcache/ nocase ascii wide
        $bitsadmin = /bitsadmin(\.exe)?["']?\s+[^\r\n]{0,60}\/transfer/ nocase ascii wide
        $mshta = /mshta(\.exe)?["']?\s+["']?(https?:|javascript:|vbscript:)/ nocase ascii wide
        $regsvr32 = /regsvr32(\.exe)?["']?\s+[^\r\n]{0,60}\/i:\s*["']?https?:/ nocase ascii wide
        $rundll32 = /rundll32(\.exe)?["']?\s+[^\r\n]{0,40}javascript:/ nocase ascii wide
        $msiexec = /msiexec(\.exe)?["']?\s+[^\r\n]{0,40}\/(i|package)\s+["']?https?:/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and any of them
}

rule remany_carga_en_memoria {
    meta:
        description = "Script que decodifica base64 y lo ejecuta o lo carga en memoria sin escribirlo en el disco (Invoke-Expression o Assembly::Load)"
    strings:
        $base64 = "FromBase64String" nocase ascii wide
        $carga1 = /Assembly\]?::Load\b/ nocase ascii wide
        $carga2 = "Invoke-Expression" nocase ascii wide
        $carga3 = /\biex\b/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and $base64 and any of ($carga*)
}

// 2026-11-26, lo que el banco de juegos no cogía sin la lista de MalwareBazaar: un .ps1 de una «descarga de Steam» y el .pyc de un juego hecho con cx_Freeze
rule remany_powershell_excluye_defender {
    meta:
        description = "Script que añade una exclusión a Microsoft Defender (Add-MpPreference -ExclusionPath) y baja algo de Internet: para que Defender no mire lo que descarga"
    strings:
        $excluye1 = /(add|set)-mppreference/ nocase ascii wide
        $excluye2 = /-exclusion(path|process|extension)/ nocase ascii wide
        $baja1 = /[^a-z0-9_-](iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer)[^a-z0-9_-]/ nocase ascii wide
        $baja2 = /\.download(string|file|data)\s*\(/ nocase ascii wide
        $baja3 = "net.webclient" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and all of ($excluye*) and any of ($baja*)
}

rule remany_pyc_panel_por_ip {
    meta:
        description = "Python compilado (.pyc) con la dirección de una página PHP en una IP escrita en el código (http://IP:puerto/x.php): donde mandan lo robado muchos ladrones"
    strings:
        $panel = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(:[0-9]{2,5})?\/[A-Za-z0-9_\/.-]{0,80}\.php/ ascii
        $local = /https?:\/\/(127\.|10\.|192\.168\.|0\.0\.0\.0)/ ascii  // un servidor de desarrollo en este mismo equipo o en la red de casa, no
    condition:
        uint16(2) == 0x0a0d and filesize < 10MB and $panel and not $local  // la cabecera de un .pyc: su número mágico y «\r\n»
}

// Mods de Java (2026-11-26, el banco de juegos: ningún mod de Minecraft malicioso salía sin la lista de MalwareBazaar). Sobre UNA clase (.class): estatico.yara las
// pasa también por las clases de dentro de un jar (estatico.de_dentro). Combinaciones que un mod legítimo no lleva juntas en la misma clase; medidas contra los jar
// legítimos de este equipo (evaluacion/README.md). Las cadenas son las de la tabla de constantes de la clase: nombres de clases y métodos de Java, y literales
rule remany_java_relanza_su_jar {
    meta:
        description = "Clase Java que busca su propio jar y lo vuelve a lanzar como otro proceso, con datos en base64: el cargador de los mods de Minecraft maliciosos (SilentNet)"
    strings:
        $dominio = "getProtectionDomain"
        $codigo = "getCodeSource"
        $proceso = "java/lang/ProcessBuilder"
        $redirige = "redirectErrorStream"
        $base64 = "java/util/Base64$Encoder"
    condition:
        uint32be(0) == 0xCAFEBABE and all of them
}

rule remany_java_roba_navegador {
    meta:
        description = "Clase Java que lee las contraseñas o las cookies guardadas del navegador y las descifra (Login Data, Local State, encrypted_key)"
    strings:
        $nav1 = "Login Data"
        $nav2 = "Local State"
        $nav3 = "encrypted_key"
        $nav4 = /Network(\\|\/)Cookies/
        $nav5 = /User Data(\\|\/)Default/
        $cif1 = "javax/crypto/Cipher"
        $cif2 = "CryptUnprotectData"
        $cif3 = "AES/GCM/NoPadding"
        // La función de Firefox (NSS) que descifra sus contraseñas guardadas: un programa de Java no la llama para nada más (el RAT de un mod del banco de juegos)
        $nss = "PK11SDR_Decrypt"
    condition:
        uint32be(0) == 0xCAFEBABE and (2 of ($nav*) and any of ($cif*) or $nss)
}

rule remany_java_powershell_oculto {
    meta:
        description = "Clase Java que lleva dentro órdenes de PowerShell para lanzarlo oculto y bajar algo de Internet (un modpack ladrón del banco de juegos)"
    strings:
        $oculto = /-WindowStyle\s+Hidden|-WindowStyle/ nocase
        $politica = /-ExecutionPolicy|-NoProfile/ nocase
        $baja1 = "System.Net.WebClient" nocase
        $baja2 = /DownloadFile|DownloadString|Invoke-WebRequest|Invoke-RestMethod/ nocase
    condition:
        uint32be(0) == 0xCAFEBABE and $oculto and $politica and any of ($baja*)
}

rule remany_java_webhook_escrito {
    meta:
        description = "Clase Java con un webhook de Discord escrito en el código, con su token: a donde mandan lo robado los ladrones en mods (uno legítimo lo leería de su configuración)"
    strings:
        $webhook = /discord(app)?\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_\-]{60,}/
    condition:
        uint32be(0) == 0xCAFEBABE and $webhook
}

rule remany_java_sesion_fuera {
    meta:
        description = "Clase Java que toma la sesión de Minecraft (el token de la cuenta) y tiene a mano dónde mandarla: un webhook de Discord, un bot de Telegram, un pegado o una base de datos de terceros"
    strings:
        $ses1 = "func_111286_b"
        $ses2 = "func_148254_d"
        $ses3 = "net/minecraft/class_320"
        $ses4 = "net/minecraft/client/util/Session"
        $ses5 = "net/minecraft/util/Session"
        $ses6 = "getAccessToken"
        $fuera1 = /discord(app)?\.com\/api\/webhooks/
        $fuera2 = "api.telegram.org"
        $fuera3 = ".supabase.co/"
        $fuera4 = /pastebin\.com|paste\.ee|hastebin\.com|ngrok/
    condition:
        uint32be(0) == 0xCAFEBABE and any of ($ses*) and any of ($fuera*)
}

rule remany_java_descarga_y_ejecuta {
    meta:
        description = "Clase Java que baja algo de un alojamiento de ficheros (Dropbox, adjuntos de Discord, gofile, transfer.sh) o un Java aparte, y lanza procesos: un mod que hace de descargador"
    strings:
        $url = "java/net/URL"
        $proceso1 = "java/lang/ProcessBuilder"
        $proceso2 = "java/lang/Runtime"
        $de1 = "dropbox.com/"
        $de2 = "cdn.discordapp.com/attachments"
        $de3 = /gofile\.io|transfer\.sh|anonfiles|catbox\.moe|mediafire\.com\/file/
        $de4 = "corretto.aws/downloads"
    condition:
        uint32be(0) == 0xCAFEBABE and $url and any of ($proceso*) and any of ($de*)
}

rule remany_java_espia_webhook {
    meta:
        description = "Clase Java que captura la pantalla o la cámara, o toma los tokens de Discord, y tiene un webhook de Discord al que mandarlo: un troyano de acceso remoto en un mod"
    strings:
        $webhook = /discord(app)?\.com\/api\/webhooks/
        $esp1 = "createScreenCapture"
        $esp2 = "com/github/sarxos/webcam"
        $esp3 = /Local Storage(\\|\/)+leveldb/
        $esp4 = "dQw4w9WgXcQ:"  // el prefijo de los tokens de Discord cifrados; sin los dos puntos es el vídeo del «rickroll», que cita la librería JDA
    condition:
        uint32be(0) == 0xCAFEBABE and $webhook and any of ($esp*)
}
