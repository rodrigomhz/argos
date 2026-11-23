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
