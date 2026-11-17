<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-oscuro.svg">
    <img src="docs/logo-claro.svg" alt="Logo de remAny" width="96">
  </picture>
</p>

<h1 align="center">remAny</h1>

<p align="center">
  <b>Analizador de malware para Windows que explica su veredicto.</b><br>
  Identifica el fichero, lo examina por dentro, lo ejecuta en una máquina aislada y dice si es malicioso, con la prueba de cada regla.
</p>

<p align="center">
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="Windows 10 y 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?logo=windows&logoColor=white">
  <img alt="22 de 22 tests" src="https://img.shields.io/badge/tests-22%2F22-2ea44f">
  <img alt="Muestras que salen de tu equipo: ninguna" src="https://img.shields.io/badge/muestras%20que%20salen-ninguna-6f42c1">
</p>

<p align="center">
  <img src="docs/img/03-malicioso-azorult.png" alt="remAny con AZORult: veredicto MALICIOSO con cuatro reglas, cada una con su prueba" width="860">
</p>

> Un analizador local de ficheros sospechosos, una alternativa sin conexión a any.run, VirusTotal y CAPE: **por defecto, ninguna muestra sale de tu equipo**. Antes se llamaba Argos.

## De un vistazo

- **Cuatro capas, siempre.** Identificación (huellas, el tipo real con Magika, listas de MalwareBazaar y CIRCL); análisis estático (PE, firma Authenticode, suplantación de fabricante, Microsoft Defender, más de 5.000 reglas YARA-X, capacidades con capa y su técnica de MITRE ATT&CK, Detect It Easy y el modelo EMBER2024); análisis dinámico (la muestra se ejecuta de verdad en una VM de VMware que remAny monta sola, o en el Espacio aislado de Windows, con Noriben, Process Monitor, ETW y FakeNet-NG); y reputación en línea (VirusTotal, URLhaus y ThreatFox: solo sale la huella o el host, nunca el fichero).
- **Un veredicto que se puede auditar.** Malicioso, sospechoso o sin indicios: cada regla con su prueba, y siempre con la lista de lo que no se pudo comprobar.
- **Mapa de conexiones y guía de limpieza.** Qué procesos lanzó la muestra, en cuáles se inyectó y con qué hosts habló, coloreado por riesgo; y qué dejaría en un equipo real y cómo quitarlo.
- **Seguro por diseño.** La muestra nunca se ejecuta en tu equipo: un zip cifrado se lee en memoria y, si una herramienta necesita el fichero en el disco, la copia pasa antes por Defender y se borra al acabar. La VM vuelve a su instantánea limpia pase lo que pase. La ventana no levanta ningún servidor y va con una CSP con nonce y un puente mínimo. Lo que vuelve de la máquina aislada se trata como dato no fiable.
- **Sin instalar nada.** Un zip con su propio Python oficial (`empaquetar.py`), probado en un Windows limpio.

## Capturas

| Estático de `notepad.exe` | Dinámico en la VM |
|---|---|
| ![Estático de notepad.exe: sin indicios, con EMBER2024 en 0,03 frente al umbral de 0,63](docs/img/02-estatico-notepad.png) | ![Mapa de conexiones de una muestra de prueba: cmd.exe lanza nslookup y curl, que hablan con remany-prueba.example y 198.51.100.7](docs/img/04-dinamico-mapa.png) |
| Sin indicios, EMBER2024 en 0,03 (umbral 0,63) y las huellas | El mapa de conexiones de una muestra de prueba, con FakeNet-NG contestando |

## Cómo funciona

```mermaid
flowchart LR
    M([Fichero o zip cifrado]) --> I[Identificación<br/>huellas · Magika · MalwareBazaar · CIRCL]
    I --> E[Estático<br/>PE · firma · Defender · YARA-X · capa · DIE · EMBER2024]
    E --> D{¿Máquina aislada?}
    D -- VMware --> V[VM limpia con FakeNet-NG<br/>Noriben · Process Monitor · ETW]
    D -- Windows Pro --> S[Espacio aislado<br/>Noriben · Process Monitor · ETW]
    I -. solo la huella .-> L[(VirusTotal · MalwareBazaar · CIRCL)]
    V -. solo los hosts .-> H[(URLhaus · ThreatFox · VirusTotal)]
    S -. solo los hosts .-> H
    E --> R{{Veredicto con reglas}}
    V --> R
    S --> R
    R --> O[Informe · mapa de conexiones · guía de limpieza]
```

## Resultados medidos

| Qué se midió | Resultado |
|---|---|
| Umbral de EMBER2024 | 0,63: 1,02 % de falsos positivos y 96,8 % de detección en su test oficial (539.940 muestras) |
| Malware real de 2026 (100 PE de cuatro familias, de MalwareBazaar) | 100 de 100; sin contar MalwareBazaar, 98 de 100 con YARA o EMBER2024 |
| Benignos: 100 de System32 y 61 de 28 editores distintos | 0 falsas alarmas |
| Umbrales de VirusTotal (261 muestras) | el malware da de 17 a 71 motores y ningún benigno pasa de 1: sospechoso desde 2, malicioso desde 5 |
| Análisis dinámico en la VM con una muestra de prueba | 195 s (eran 261: las herramientas entran en un zip comprimido) |

El método y los límites de cada cifra, en [`evaluacion/README.md`](evaluacion/README.md).

## Calidad

- 22 suites de tests, que se ejecutan una a una. Los cambios importantes se prueban además con mutaciones: si un test no falla cuando se rompe el código, no prueba nada.
- Cada commit se prueba en una copia aparte del repo antes de darlo por bueno.
- El paquete se prueba en un Espacio aislado nuevo, que es un Windows limpio: `python empaquetar.py --probar`.

## Qué hace

- **Identificación**: huellas SHA-256 y SHA-1, tipo real del fichero con Magika (avisa si la extensión engaña) y si figura en listas locales de malware conocido (MalwareBazaar) y de software conocido (CIRCL hashlookup). Analiza ficheros dentro de zips cifrados sin extraerlos al disco.
- **Análisis estático**: cabeceras PE, firma, secciones y entropía, funciones importadas, reglas YARA, detección de empaquetadores, Microsoft Defender en local y el modelo de detección EMBER2024.
- **Análisis dinámico**: la muestra se ejecuta en una máquina desechable sin red. Con Windows Sandbox (el «Espacio aislado de Windows») y Noriben con Process Monitor (`remany dinamico`), o en una máquina virtual de VMware que remAny monta sola (`remany vm crear`, y luego `remany dinamico --vm`). En la VM, CAPEsolo puede ser el motor en lugar de Noriben (`--motor capesolo`, ver «CAPEsolo en la VM»). Con la red apagada, los intentos de conexión (DNS, TCP y UDP) y las inyecciones en otros procesos se graban con ETW.
- **Indicadores y guía de limpieza**: los hosts que tocó la muestra, contra las listas locales de URLhaus y ThreatFox y, opcionalmente, su reputación en línea; y una guía de limpieza con las persistencias, los ficheros dejados, las inyecciones y los hosts. La guía es solo texto: remAny no limpia ni ejecuta nada.
- **Informe**: árbol de procesos, conexiones de red y cambios en ficheros y registro, en una ventana propia (pywebview sobre WebView2, sin servidor HTTP ni puertos).
- **Veredicto**: malicioso, sospechoso o sin indicios, dado por reglas explícitas (nunca por una IA) que combinan todas las capas. Cada regla que se dispara lleva la prueba que la produjo, y «sin indicios» nunca es «seguro» (ver «Veredicto»). El umbral de EMBER2024 está medido (0,63); los de VirusTotal siguen por calibrar con muestras reales (hito 7).

**Modo conectado:** por defecto, `remany identifica` y `remany estatico` consultan [CIRCL hashlookup](https://hashlookup.circl.lu/), [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) y [VirusTotal](https://www.virustotal.com/) enviando SOLO la huella SHA-256 del fichero: una huella no publica la muestra, y el fichero y su contenido nunca se suben. Su resultado sale en su propia sección («En línea») y entra en el veredicto (ver «Veredicto»); que un servicio conozca un fichero no quiere decir que sea seguro. `--sin-red` lo apaga (y apaga también el aviso de datos nuevos). CIRCL no pide clave; MalwareBazaar y VirusTotal piden una gratuita, que se guarda en una variable de entorno con `setx` y vale en una terminal nueva:

```
setx REMANY_ABUSECH_KEY tu-clave     (clave gratuita en https://auth.abuse.ch/)
setx REMANY_VT_KEY tu-clave          (cuenta gratuita en VirusTotal: la clave está en tu perfil)
```

Las variables `ARGOS_ABUSECH_KEY` y `ARGOS_VT_KEY`, de cuando la app se llamaba Argos, siguen valiendo: se usan si no está la `REMANY_` equivalente. Sin la clave de un servicio, remAny no le pregunta nada y lo dice. La clave nunca se imprime. VirusTotal gratuito admite 4 consultas por minuto y 500 al día: con un zip grande, los últimos ficheros saldrán con «límite». Los hosts que aparezcan en el análisis dinámico se consultan igual: solo el host, nunca la muestra, y `remany dinamico --sin-red` lo apaga. Ahí, si VirusTotal contesta «límite», remAny le vuelve a preguntar solo a él por ese mismo host cada 15 s, como mucho 60 s por análisis; pasado ese tiempo, los hosts que falten salen con VirusTotal «sin consultar», que no cuenta como algo no comprobado. «Cancelar» corta la espera.

**Indicadores de red:** `remany indicador <dominio|IP|ip:puerto|URL> [--sin-red]` contrasta un indicador con las listas locales de [URLhaus](https://urlhaus.abuse.ch/) y [ThreatFox](https://threatfox.abuse.ch/) (abuse.ch, ver «Descargar los datos») y, salvo con `--sin-red`, pregunta además por su reputación a la API de URLhaus (por host), a la de ThreatFox (`search_ioc`) y a VirusTotal (por dominio o IP), con las mismas claves de arriba. Solo sale el indicador, y de una URL únicamente su host: la ruta y la consulta pueden llevar identificadores o claves, y nunca sale ni un fichero. Lo que no sea un dominio, una IP o una URL bien formados (ni una URL con usuario y contraseña) y las IP privadas no salen del equipo. Que un host figure en estas listas es un dato, no un veredicto: URLhaus recoge también hosts legítimos que alguien ha usado o sondeado (`example.com` sale por un honeypot, con sus etiquetas a la vista).

## Veredicto

El veredicto lo dan **reglas explícitas, nunca una IA**. Todas las capas se ejecutan siempre; cada regla que se dispara dice qué ha visto y la **prueba** (el dato concreto: «Defender: TrojanSpy:MSIL/AgentTesla.SP!MTB», «VirusTotal: 60 de 71 motores»), y el veredicto es el nivel más alto de las reglas disparadas: **malicioso**, **sospechoso** o **sin indicios**. Las notas se enseñan pero no lo cambian.

**«Sin indicios» no es «seguro»**: solo dice que, en lo que se pudo comprobar, ninguna regla encontró nada. Por eso va siempre con la lista de lo que NO se pudo comprobar (sin red, sin clave de un servicio, listas o reglas sin descargar, Defender omitido, herramientas sin aplicar, el análisis dinámico sin ejecutar, o una muestra que no llegó a arrancar o que se cerró sola con un fallo). Una muestra nueva, o una que sepa que la miran, puede salir limpia.

Las reglas son la tabla `REGLAS` de `remany/veredicto.py`; cambiar una o un umbral es tocar esa tabla. Las de `RED-` y las de inyección y persistencia necesitan el análisis dinámico.

**EMBER2024** (un modelo que puntúa de 0 a 1 un ejecutable de Windows solo por su estructura) salta desde **0,63**, medido con el test de EMBER2024 (539.940 muestras): 1,02 % de falsos positivos y 96,8 % de detección (ver `evaluacion/`). Tiene límites: de su malware evasivo solo detecta el 58 % (el 23 % en las semanas del periodo de test), la deriva es leve y casi toda en Win32, y con un solo umbral el FPR real de .NET es del 2,5 %. Por eso solo llega a «sospechoso», y por debajo de 0,63 no dice «limpio».

| Nivel | Regla | Se dispara cuando |
|---|---|---|
| malicioso | `MB` | MalwareBazaar lo tiene como malware (lista local o consulta en línea) |
| malicioso | `DEFENDER` | Microsoft Defender lo detecta |
| malicioso | `CERTIFICADO-MALWARE` | lo firma un certificado de la CSCB de MalwareBazaar (certificados que abuse.ch ha visto firmar malware; número de serie + emisor). La baja `remany actualiza` cada día con la clave de abuse.ch (~480 certificados, unos 170 KB). Medido el 2026-11-17: ninguna de las 30 muestras firmadas del corpus usa uno de esa lista, que solo guarda certificados recientes |
| malicioso | `VT-MALICIOSO` | VirusTotal: 5 o más motores lo detectan |
| malicioso | `RED-MALWARE` | la muestra intentó contactar con un host que URLhaus o ThreatFox dan como malware (consulta en línea) |
| malicioso | `CAPE-FAMILIA` | solo con CAPEsolo: reconoce la familia de malware con sus reglas y saca su configuración (firmas `cape_detected_threat` y `cape_extracted_config`; medido el 2026-11-12: 4 de 19 muestras, 0 de 5 legítimos) |
| sospechoso | `YARA` | coincide alguna regla de YARA |
| sospechoso | `SUPLANTACION` | indicios de suplantación (empresa conocida sin su firma, bytes añadidos a la firma...) |
| sospechoso | `EXTENSION` | la extensión no corresponde al contenido |
| sospechoso | `FIRMA` | lleva firma, pero rota o de un certificado que Windows no reconoce |
| sospechoso | `VT-SOSPECHOSO` | VirusTotal: de 2 a 4 motores lo detectan |
| sospechoso | `CIRCL-MALWARE` | CIRCL lo tiene marcado como malicioso |
| sospechoso | `EMBER-ALTO` | EMBER2024 puntúa 0,63 o más (solo, nunca da «malicioso») |
| sospechoso | `INYECCION` | la muestra creó un hilo remoto en otro proceso |
| sospechoso | `PERSISTENCIA` | la muestra dejó una persistencia de las de la guía de limpieza (clave Run, servicio, tarea...) |
| sospechoso | `SUELTA-EJECUTABLE` | la muestra escribió un ejecutable o un script (.exe, .dll, .bat, .ps1, .vbs...) en AppData, la Temp del usuario o ProgramData, donde no hace falta ser administrador. `C:\Windows\Temp` no cuenta: ahí dejan su motor los instaladores que corren como administrador (Python y VC++ salían sospechosos). Tampoco las carpetas donde se desempaquetan PyInstaller (`Temp\_MEI…\`) y NSIS (`Temp\ns….tmp\`). Un instalador legítimo también puede soltarlos en la Temp del usuario: por eso es sospechoso y no malicioso |
| sospechoso | `RED-FICHADO` | la muestra intentó contactar con un servidor que las listas locales de ThreatFox o URLhaus tienen fichado: el indicador exacto (dominio, URL o ip:puerto) o, si es una IP, una entrada de esa misma IP. Un dominio que solo coincide como host se queda en `RED-LISTAS`. Pinta el host de ámbar en el mapa |
| sospechoso | `RED-VT-ALTO` | la muestra intentó contactar con un host que 5 o más motores de VirusTotal marcan (sospechoso y no malicioso: los umbrales de VirusTotal se midieron para ficheros, no para hosts) |
| sospechoso | `RED-TUNEL` | la muestra intentó contactar con un servicio gratuito de túnel o de DNS dinámico (`portmap.host`, ngrok, Cloudflare Tunnel, DuckDNS, No-IP, Dynu…): dan un nombre fijo a un PC casero y los usan los troyanos de control remoto para su servidor. Lista fija de los más conocidos (`veredicto.TUNELES`); un legítimo que los use saldría sospechoso |
| sospechoso | `CAPE-DESEMPAQUETA` | solo con CAPEsolo: la muestra desempaquetó código en memoria (firma `Unpacker`; medido el 2026-11-12: 16 de 19 muestras, 0 de 5 legítimos sencillos y 2 de 15 legítimos sin firma de los difíciles, los que el estático ya marcaba) |
| nota | `VT-UNO` | VirusTotal: un solo motor lo detecta (rockyou.txt dio 1: un falso positivo) |
| nota | `CIRCL-CONOCIDO` | CIRCL lo conoce como software publicado (conocido no es lo mismo que legítimo) |
| nota | `INDICIO` | la muestra abrió otro proceso con permiso para inyectar, sin llegar a crearle un hilo |
| nota | `RED-INTENTOS` | la muestra intentó contactar con hosts y ninguno sale como malo en lo consultado |
| nota | `RED-VISTA` | la muestra intentó contactar con un host que URLhaus tuvo («visto antes», sin URL activa): un dato, sin alarma, y no pinta el host en el mapa |
| nota | `RED-VT` | VirusTotal marca algún host que contactó la muestra, con menos de 5 motores |
| nota | `RED-LISTAS` | algún host de la muestra figura en las listas locales de URLhaus o ThreatFox (no dicen si la URL sigue activa) |

Medido el 2026-11-11 con 17 muestras de malware ejecutadas en la VM (sin red, 60 s): solo con el dinámico, antes de `SUELTA-EJECUTABLE` y `RED-FICHADO` subía el veredicto 1 de 17 (`PERSISTENCIA`); con ellas, 7 de 17 (dos RedLine contactaron con 146.19.49.35, C2 de RedLine en ThreatFox; un Vidar, con su C2 en telegram.me; tres QuasarRAT y un AsyncRAT soltaron ejecutables en AppData o Temp). Con la tanda entera del hito 7 (2026-11-12, 5 muestras por familia), 9 de 20. Falsos positivos, medidos el 2026-11-12 con 5 programas legítimos en la VM (los instaladores firmados de Python 3.12.10 y VC++ x64 y x86, notepad y whoami), cada uno con Noriben y con CAPEsolo: 0 de 10 (antes de sacar `C:\Windows\Temp` de `SUELTA-EJECUTABLE`, los 3 instaladores salían sospechosos con CAPEsolo). Con 15 legítimos sin firma de los difíciles (los que el estático marcaba), con CAPEsolo, `SUELTA-EJECUTABLE` dio 3: dos programas hechos con PyInstaller sacan sus DLL a `Temp\_MEI…\` y un desinstalador NSIS deja su plugin en `Temp\nsi….tmp\`; esas carpetas ya no cuentan, y ninguna muestra de malware soltaba ahí.

Con todas las reglas del dinámico (2026-11-12, también `RED-TUNEL`, `CAPE-FAMILIA` y `CAPE-DESEMPAQUETA`), solo ejecutando la muestra: **Noriben 10 de 20, CAPEsolo 16 de 20 y los dos juntos («ambos») 17 de 20**. Falsas alarmas con 25 ejecuciones de legítimos (10 sencillos con los dos motores y 15 sin firma difíciles con CAPEsolo): 2, la misma herramienta de un SDK en x86 y x64 (`CAPE-DESEMPAQUETA`). Las 3 muestras que se escapan no hacen nada visible en 60 s: probablemente notan la VM.

Cuando el dinámico no llega a ver la muestra, lo dice (2026-11-13). De esas 20 ejecuciones con Noriben, una muestra no llegó a arrancar y 4 se cerraron solas con un fallo a los 25-56 s; acababan «ok» y con un «sin indicios» que no lo contaba. Ahora las dos cosas salen en «No se pudo comprobar». Además, el informe de errores que Windows lanza cuando un proceso se cierra así (`WerFault.exe -u -p <pid>`) ya no cuenta como la muestra: sus ficheros y los hosts de Microsoft a los que avisa salían a su nombre, y la guía de limpieza mandaba bloquearlos. Tampoco manda ya bloquear el bucle local ni la IP de la red falsa de la VM. Con «ambos» pasa igual: si ninguno de los dos motores llegó a ver bien a la muestra, se dice. Las tasas de arriba no cambian y ya salen de un comando (`evaluacion/evaluar_entero.py calcular` las recalcula desde lo que trajo la VM, sin ejecutar nada); el detalle, en `evaluacion/README.md`.

## Por qué en local

Requisito de partida: las muestras no se envían a servicios externos. remAny sustituye a any.run, VirusTotal o CAPE en laboratorios sin salida a internet o cuando la muestra es confidencial.

## Arquitectura

```
muestra ──► identificación ──► huellas · tipo (Magika) · listas locales
        │
        ├─► estático ───────► PE · firma · entropía · importaciones · YARA · Defender · EMBER2024
        │
        └─► dinámico ───────► Espacio aislado de Windows o VM de VMware (vmrun) ──► Noriben + Process Monitor + ETW
                                                     │
                                    informe ◄────────┘
                                       │
                                       └──► veredicto (reglas explícitas) ──► terminal y ventana
```

## Tecnología

- **Anfitrión**: Windows 10/11
- **Lenguaje**: Python 3.12
- **Identificación**: hashlib, Magika, pyzipper
- **Estático**: pefile, YARA-X, capa, Detect It Easy, Microsoft Defender, EMBER2024 (LightGBM)
- **Dinámico**: Windows Sandbox (CLI `wsb`) o VMware Workstation (`vmrun`, con Windows 11 IoT Enterprise LTSC de evaluación), con Noriben y Process Monitor y un Python embebible dentro; quizá CAPEsolo
- **Interfaz**: pywebview 6.2 sobre WebView2, con HTML, CSS y JavaScript propios: sin servidor, con CSP con nonce y sin nada externo
- **IA**: solo modelos locales para analizar (Magika, EMBER2024); un modelo de lenguaje opcional, solo para explicar el informe
- **Empaquetado**: el Python embebible de python.org con todo instalado dentro y dos lanzadores `.cmd` (`empaquetar.py`), sin PyInstaller

## Estado

En desarrollo, por hitos. Hechos: entorno de desarrollo, identificación de ficheros, análisis estático (probado con una muestra real de malware: secciones, entropía, importaciones, firma, suplantación, Defender, reglas YARA, capa, Detect It Easy y EMBER2024), interfaz en ventana propia (informe completo, pestañas por fichero de un zip, progreso con botón para cancelar, aviso de datos nuevos y botón para actualizarlos), veredicto con reglas explícitas (paso 7.1 del hito 7; el umbral de EMBER2024 se midió en el 7.2 con el test de EMBER2024, los de VirusTotal, 2 y 5 motores, se midieron el 04-11-2026 con las 261 muestras de la 7.3: el malware da de 17 a 71 y ningún benigno pasa de 1) y análisis dinámico con Windows Sandbox y Noriben: `remany dinamico` enseña lo que hizo la muestra (procesos, ficheros, registro y red), graba con ETW los intentos DNS/TCP/UDP e inyecciones aunque el Espacio aislado vaya sin red, contrasta los hosts con URLhaus y ThreatFox y genera una guía de limpieza. En la ventana, el dinámico va siempre que haya VM de VMware o Espacio aislado (en la VM, si la hay); si el equipo no tiene ninguno de los dos, el informe lo dice. Todo probado a mano con `notepad.exe`, AZORult y `argos-red-inyeccion.cmd`. Primera evaluación (7.3, opción 1, solo con lo que funciona en memoria): 100 PE de 2026 de cuatro familias conocidas, de MalwareBazaar, y 100 `.exe` de System32. EMBER2024 detecta 98 y YARA 33, y no salta con ningún benigno; el 93 % de MalwareBazaar no cuenta, porque las muestras salieron de allí, y unos benignos todos de Microsoft son el caso fácil. Repetida el 04-11-2026 con 61 benignos variados más (los programas instalados con firma válida de 28 editores que no son Microsoft): sin MalwareBazaar, YARA o EMBER2024 detectan 98 de 100 y no hay ninguna falsa alarma en los 161 benignos; faltan los legítimos sin firma. El detalle y sus límites, en `evaluacion/README.md`. La máquina virtual de VMware ya la monta remAny sola (`remany vm crear`) y `remany dinamico --vm` analiza en ella (probado con notepad.exe); la ventana la usa sola cuando la hay, y si no, el Espacio aislado. Después: evaluación con muestras reales (para calibrar el resto de umbrales del veredicto). El empaquetado ya está (hito 8): ver «Llevarlo a otro equipo».

## Uso (lo que funciona hoy)

**1. Instalar**

```
python -m venv %USERPROFILE%\venvs\argos
%USERPROFILE%\venvs\argos\Scripts\pip install -e .
```

**2. Descargar los datos**

```
%USERPROFILE%\venvs\argos\Scripts\remany actualiza
```

Al acabar enseña una **lista de comprobación**: lo que ya tiene el equipo `[x]` y, de lo que falta `[ ]`, qué hacer. Lo que se descarga lo pone `remany actualiza`; las claves de abuse.ch y VirusTotal y una máquina para el dinámico (VM de VMware o Espacio aislado) las tiene que poner el usuario, y la lista dice cómo. `remany comprueba` la enseña sin bajar nada (no usa la red), y en la ventana la abre el botón «Qué falta…» (con cuántas faltan, p. ej. «Qué falta (2)…») en una ventana emergente; se recalcula al abrirla y tras «Actualizar».

Si vienes de Argos, la primera vez que se lance remAny (la terminal, la ventana o `remany mcp`) la carpeta `%USERPROFILE%\argos-datos\` se renombra a `%USERPROFILE%\remany-datos\` si esta aún no existe: es instantáneo, no se copia ni se vuelve a bajar nada. Si no se puede renombrar (hay un fichero de dentro abierto), remAny lo dice y no arranca.

Baja a `%USERPROFILE%\remany-datos\` las reglas YARA (paquete core de YARA Forge), las listas de MalwareBazaar y CIRCL y las dos herramientas externas, cada una de su repositorio oficial de GitHub y con su licencia: [capa](https://github.com/mandiant/capa) de Mandiant (Apache-2.0), que dice qué sabe hacer un ejecutable y con qué técnica de MITRE ATT&CK, y [Detect It Easy](https://github.com/horsicq/DIE-engine) (MIT), que dice compilador, lenguaje y empaquetador. capa se instala con remAny (es una dependencia de pip, `flare-capa`) y `remany actualiza` solo baja sus reglas y firmas, siempre de la misma versión que la librería instalada; Detect It Easy se baja entero. `remany estatico` las ejecuta por su cuenta (capa tarda de uno a dos minutos con un ejecutable como notepad.exe). Baja también el modelo [EMBER2024](https://huggingface.co/joyce8/EMBER2024-benchmark-models) (3,8 MB, de HuggingFace, Apache-2.0): un modelo de LightGBM que da a un ejecutable de Windows una puntuación de 0 (parece legítimo) a 1 (parece malware) solo por su estructura, sin ejecutarlo; `remany estatico` la enseña con su umbral (0,63) y, desde ahí, `EMBER-ALTO` la cuenta como sospechosa (ver «Veredicto»). La versión está fijada y se comprueba con su huella SHA-256 antes de guardarla, y saber si la copia está al día no usa la red; su código de extracción de características va dentro de remAny (`remany/ember2024`, copiado sin cambios de EMBER2024, con su licencia Apache-2.0), sin el paquete `thrember` entero, que arrastraba polars, matplotlib y huggingface_hub. Solo descarga lo que haya cambiado, así que puedes repetirlo cuando quieras. El filtro de CIRCL pesa 1 GB; `remany actualiza --sin-circl` se lo salta. La lista de MalwareBazaar necesita la clave gratuita `REMANY_ABUSECH_KEY` (la misma del modo conectado, ver arriba): sin ella se omite y remAny lo dice. Baja el volcado completo de abuse.ch (~226 MB, se regenera cada hora) y guarda solo las huellas. Con la misma clave baja también los volcados de [URLhaus](https://urlhaus.abuse.ch/) (las URL activas o añadidas en los últimos 90 días, ~85.000) y de [ThreatFox](https://threatfox.abuse.ch/) (sus IOC, ~119.000), de unos 3 y 4 MB, y guarda de cada uno solo los dominios, `ip:puerto` y URL (más el host de cada URL), con su familia o etiquetas, tipo de amenaza y fecha, en un zip de ~1-2 MB que `remany indicador` lee en unos 75 ms; los hashes de ThreatFox no se guardan (ya los cubre MalwareBazaar). Una fila rara del volcado se salta sin tirar la descarga. Las rutas antiguas de abuse.ch (`urlhaus.abuse.ch/downloads/csv/`, `threatfox.abuse.ch/export/...`) dan 410.

Las reglas YARA se guardan cifradas (`yara-forge-rules-core.yarz`: un zip con AES y la clave fija «argos», que no es un secreto y que se queda así aunque la app ya no se llame Argos: cambiarla dejaría ilegibles las reglas ya descargadas) porque Microsoft Defender marcó el paquete oficial de YARA Forge como `Trojan:Win32/Suschil!rfn` y lo puso en cuarentena; son patrones de detección, no malware. remAny baja el zip a memoria, comprueba su SHA-256 con el que da GitHub para ese fichero (si la API no lo da, solo el tamaño) y escribe solo las reglas, ya cifradas: el zip original nunca toca el disco. remAny no cambia la configuración de Defender ni le añade exclusiones, y las muestras pasan por Defender igual.

Para el análisis dinámico baja también lo que corre DENTRO del Espacio aislado, a `remany-datos\herramientas\invitado\` (ninguna se puede redistribuir con el repositorio): [Python embebible](https://www.python.org/downloads/windows/) 3.12.10 de python.org (licencia de la PSF; versión y SHA-256 fijadas, con `pyzipper` y `pycryptodomex` copiados del entorno virtual para abrir zips AES), [Noriben](https://github.com/Rurik/Noriben) (Apache-2.0) del commit fijado `4c84a98` (versión 2.1.0), con su licencia y comprobando el SHA-256 de `Noriben.py`, y [Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon) de Sysinternals, que no tiene huella fija porque cambia de versión: se compara la fecha del zip y, tras bajarlo, se exige una firma Authenticode válida de Microsoft Corporation. Process Monitor no arranca sin aceptar la licencia de Sysinternals: dentro del Espacio aislado (una máquina que se tira al terminar), el script del invitado lo anota en su registro.

**3. Usar**

```
%USERPROFILE%\venvs\argos\Scripts\remany identifica <fichero>
%USERPROFILE%\venvs\argos\Scripts\remany estatico <fichero>
%USERPROFILE%\venvs\argos\Scripts\remany estatico muestra.zip --clave infected
%USERPROFILE%\venvs\argos\Scripts\remany-ventana.exe
%USERPROFILE%\venvs\argos\Scripts\remany dinamico muestra.zip --clave infected --tiempo 60
%USERPROFILE%\venvs\argos\Scripts\remany dinamico muestra.exe
%USERPROFILE%\venvs\argos\Scripts\remany vm crear
%USERPROFILE%\venvs\argos\Scripts\remany dinamico muestra.zip --clave infected --vm
%USERPROFILE%\venvs\argos\Scripts\remany vm borrar
```

`remany vm crear` monta sola la máquina virtual de análisis con VMware Workstation (gratuito para uso personal), sin que nadie toque su ventana: VMware no hace caso de clics ni teclas simulados, así que la instalación es desatendida. Solo necesita la ISO de evaluación de [Windows 11 IoT Enterprise LTSC 2024](https://www.microsoft.com/es-es/evalcenter/download-windows-11-iot-enterprise-ltsc-eval) (x64, 90 días, pide un registro en la web de Microsoft), que busca en Descargas o se le da con `--iso`; esa edición no exige TPM ni Secure Boot, así que la VM no hay que cifrarla. En unos 20 minutos (medido) deja en `%USERPROFILE%\remany-datos\vm\`:
- una VM sin red, sin USB, sonido, impresora ni 3D, y sin copiar, pegar ni arrastrar con el anfitrión;
- Microsoft Defender apagado DENTRO de la VM (decisión de Calvo, 2026-11-02: si no, borraría la muestra antes de que se ejecute; el Defender de tu equipo no se toca). Como con Windows en marcha la protección contra alteraciones no deja, Windows no lo instala `setup.exe` sino un script en WinPE que aplica la imagen con DISM y, antes del primer arranque, deshabilita sus servicios, como el generador de autounattend de Christoph Schneegans;
- una cuenta generada por remAny (contraseña aleatoria en `vm.json`, que nunca se imprime y que `vmrun` necesita para trabajar dentro) que entra sola, y VMware Tools;
- la instantánea «limpia», con el escritorio en marcha.

**La VM no se activa nunca** (no tiene red), así que, pasado el periodo de gracia de la evaluación, el servicio de licencias de Windows (`wlms.exe`) la apaga sola más o menos cada hora (visto el 2026-11-17: suceso 1074 de `wlms.exe`, 42 min después de arrancar). A un análisis no le afecta, porque cada uno empieza desde «limpia» y dura minutos; un trabajo largo dentro de la VM (como `evaluacion/evaluar_recomposicion.py`) tiene que poder reanudarse.

`remany dinamico --vm` vuelve a «limpia» (unos 23 s), copia dentro las herramientas y la muestra tal cual, ejecuta el mismo script del invitado que el Espacio aislado y trae su carpeta de resultados (dato no fiable, como siempre); al terminar, pase lo que pase, vuelve a «limpia» y la muestra desaparece con lo que hiciera. Las herramientas entran en un solo zip comprimido que abre dentro el `tar` de Windows, porque `vmrun` copia a ~1 MB/s: medido el 04-11-2026, una tras otra y con la misma muestra de prueba y `--tiempo 30`, copiar la carpeta tardaba 108 s y el zip, 35; el análisis entero, de 261 s a 195 s, viendo lo mismo. La imagen apaga UAC dentro de la VM (`EnableLUA=0`) y el script se lanza con `-interactive`, así que la muestra puede usar el escritorio y conserva el token de administrador que necesitan Process Monitor y ETW; una muestra que necesite interacción manual sigue sin tenerla. `remany vm borrar` la apaga y la borra, para rehacerla cuando caduquen los 90 días.

**FakeNet-NG en la VM.** `remany actualiza` baja FakeNet-NG 3.5 (Apache-2.0) y lo guarda **cifrado** en `%USERPROFILE%\remany-datos\herramientas\invitado\fakenet\fakenet.zip`, porque Defender lo confunde con un troyano; el zip original nunca queda en claro en el disco. La VM lleva una tarjeta en un segmento LAN privado (`pvn`, 192.168.249.123, puerta de enlace .254) que solo se conecta durante el análisis: FakeNet-NG contesta DNS y HTTP falsos para que la muestra no necesite red real. El invitado lo arranca antes de Noriben y lo para al terminar; en la carpeta de resultados deja `fakenet.log` y `packets_*.pcap`. `dinamico.informe()` lee el registro y se queda con las consultas DNS y las peticiones HTTP de los procesos de la muestra (método, host, ruta y User-Agent); las URLs completas pasan a los indicadores para cotejarlas con URLhaus, y `remany dinamico` las enseña. En la ventana salen en su propia fila y sus conexiones entran en el mapa. En el Espacio aislado, o en una VM sin `red_aislada` o sin FakeNet-NG, no hay red falsa: el veredicto añade «peticiones HTTP/DNS de la muestra: sin red falsa (FakeNet-NG), no se ven».

**CAPEsolo en la VM (opcional).** [CAPEsolo](https://github.com/CAPESandbox/CAPEsolo) es el monitor de CAPE para una VM Windows. **No declara licencia** (a 2026-11-10), así que remAny no lo trae: si lo quieres, acéptalo con `setx REMANY_CAPESOLO acepto` (en una terminal nueva) y `remany actualiza` baja CAPEsolo 0.5.38 y sus 80 dependencias de PyPI, el instalador de Python 3.12.10 de python.org (cada fichero con su SHA-256 fijado en `remany/capesolo.json`) y los VC++ de Microsoft (con su firma comprobada) a `%USERPROFILE%\remany-datos\herramientas\capesolo\` (~160 MB). La primera vez que analizas con él (`remany dinamico <fichero> --vm --motor capesolo`, o «Motor: CAPEsolo» en la ventana), remAny lo instala dentro de la VM, que no tiene red, y guarda una instantánea `capesolo-0.5.38` a la que vuelve cada análisis (medido: ~7 min de instalación más la copia). Corre en su modo sin interfaz (`--headless-analyze`) con el mismo ETW alrededor, pero **sin la red falsa**: ETW sigue viendo las consultas DNS y los intentos de conexión de la muestra (medido el 2026-11-12: el servidor de control de RedLine, los de Vidar en telegram.me y steamcommunity.com), pero no el contenido de sus peticiones HTTP. FakeNet-NG 3.5 no convive con CAPEsolo: desvía también el tráfico local y lee cada paquete en 1500 bytes, los locales van en trozos de hasta 64 KB y, al reinyectarlos cortados, Windows los rechaza; por ahí, a 127.0.0.1:9999, manda el monitor de CAPEsolo lo que ve, y su informe salía sin ningún proceso. Bajar el MTU local no lo cambia, y sin desviar el tráfico (`DivertTraffic: No`) FakeNet-NG se cae al arrancar. Para ver las peticiones HTTP, Noriben o «ambos». Si el informe de CAPEsolo sale sin procesos, el análisis acaba en error, no en «sin indicios». Su informe se reduce dentro (sin las llamadas a la API) y `dinamico.informe()` lo lee como el de Noriben, así que el veredicto, el mapa y la guía de limpieza son los mismos. Sus firmas de comportamiento salen en el informe, pero no cuentan para el veredicto. Con `--motor ambos` (o «Motor: Ambos») la muestra se ejecuta dos veces, primero con Noriben y después con CAPEsolo, cada una desde su instantánea limpia: a la vez se estorbarían (Process Monitor grabaría lo que hace CAPEsolo para inyectarse). Tarda el doble, enseña los dos informes y el veredicto los junta (`veredicto.combinar`: una regla cuenta si salta en cualquiera de los dos, y en «no se pudo comprobar» queda solo lo que no comprobó ninguno; cómo le fue a cada ejecución, que cada motor cuenta con sus palabras, se queda si a ninguno de los dos le fue bien). Limitación: sus eventos de ficheros y registro no dicen qué proceso los hizo y van a nombre de la muestra. Solo en la VM de VMware: en el Espacio aislado habría que instalarlo en cada análisis.

**Qué máquina se elige.** La ventana usa la VM si `vm.disponible()` dice que está lista y, si no, el Espacio aislado; si no hay ninguna, no ejecuta el dinámico y lo dice con los dos motivos. Los mensajes `dinamico` llevan `"maquina": "vm"` o `"sandbox"`. En la terminal, `remany dinamico --vm` usa la VM y `remany dinamico` sigue usando el Espacio aislado.

`remany-ventana.exe` abre la ventana: se suelta un fichero (o se elige con el diálogo de Windows), se escribe la contraseña si es un zip y se pulsa «Analizar». Arriba hay dos pestañas que trabajan sobre el mismo fichero elegido (con la misma contraseña y el mismo «Sin red»): «Analizar», la de siempre, y «Recomponer», que se habilita al elegir un fichero y no exige haber analizado antes; es experimental y no cambia el veredicto. No se puede cambiar de pestaña mientras hay una tarea en marcha. Una tercera, «Info», no es de ningún fichero y se puede abrir siempre: qué hace cada herramienta en una línea, qué motor elegir para el dinámico (Noriben, CAPEsolo o ambos) y cómo se decide el veredicto. Junto a los segundos del dinámico (60 por defecto) va el «Motor», si CAPEsolo está listo, y un «Tiempo aprox.» con la mediana de lo que tardaron los últimos análisis en ESTE equipo (el estático y cada motor en su máquina, más los segundos pedidos; se apunta solo en `remany-datos\tiempos.json`). Lo que aún no se ha medido en el equipo lo dice en vez de dar una cifra. Mientras analiza el estático solo se ve el recuadro de progreso (con un botón «Cancelar»); el informe sale en cuanto acaba el estático, aunque el dinámico siga en marcha (y con el dinámico, sin esperar a capa: es la parte lenta, 56 s con notepad.exe y 324 s con mstsc.exe, medido el 04-11-2026, así que corre a la vez que la máquina aislada, su fila dice «en curso» hasta que acaba y el veredicto final ya la lleva), con una pestaña por fichero del zip y, en cada una, el veredicto (rojo si es malicioso, ámbar si es sospechoso, verde «sin indicios» y sin garantía de nada), las reglas que lo dan con su prueba, lo que no se pudo comprobar y la barra de EMBER2024 (con una raya en su umbral, 0,63). Con el análisis dinámico en marcha, el veredicto de cada pestaña lleva «Provisional: falta el análisis dinámico» y la sección «Análisis dinámico» enseña la fase en curso con su cronómetro; al acabar, el veredicto se recalcula con lo que hizo la muestra y la nota desaparece. «Cancelar» para el análisis que esté en marcha (solo el de «Analizar»: ni «Actualizar» ni «Recomponer» se cancelan): mata las herramientas que haya lanzado (capa, Detect It Easy, el escaneo de Defender), para el Espacio aislado o devuelve la VM a su instantánea limpia, y vuelve a dejar usar todo. Si estaba en el estático, la ventana descarta lo parcial y dice «Análisis cancelado» en gris; si estaba en el dinámico, el informe estático se queda con su veredicto y la sección dice «Análisis dinámico cancelado». La carpeta de resultados del dinámico cancelado no se borra: queda donde estaba y anotada en `remany-datos\remany-ventana.log`. Cancelar no suena ni hace parpadear la barra de tareas, y el siguiente análisis arranca con normalidad. «Actualizar» comprueba y baja lo que falte (reglas, listas, herramientas y modelo), con la opción de saltarse CIRCL (1 GB). El análisis dinámico se ejecuta siempre que el equipo tenga una máquina aislada con sus herramientas (con un campo de segundos, de 10 a 900): la VM de VMware (`remany vm crear`) si la hay y, si no, el Espacio aislado de Windows; la elección es automática, no hay selector, y la nota de debajo del fichero elegido dice cuál toca. Si no hay ninguna, se omite y el informe lo dice («no disponible en este equipo» y los dos motivos, sin cuadro de error) y el veredicto lo cuenta en lo que no se pudo comprobar. Tras el estático, la muestra se EJECUTA de verdad dentro de esa máquina, sin red (la VM, con Defender apagado dentro y devuelta a su instantánea limpia al acabar), y una sección «Análisis dinámico», con la máquina en su título, enseña la fase en curso con su cronómetro (con la VM, «volviendo a la instantánea limpia» al empezar) y, al terminar, el estado, la carpeta de resultados (solo como texto: ni enlace ni botón que la abra), lo que hizo la muestra según Noriben, un «Mapa de conexiones» (a la izquierda el árbol de procesos de la muestra, en medio los procesos de fuera en los que inyectó o que abrió con permiso para inyectar y a la derecha los hosts que intentó contactar, cada nodo del color de su riesgo: rojo malicioso, ámbar sospechoso, gris sin datos, y el de un host el que deciden las reglas `RED-`; va el primero de la sección si algo es malicioso; cada caja dice su papel para leerlo sin leyenda («Proceso principal: la muestra», «Soltado en %Temp%», «Lanzado por X», «Inyectado por la muestra», «Servidor contactado»), lleva un icono (una diana para la muestra, una ventana para un proceso, un globo para un servidor) y un «!» si tiene riesgo, y cada columna su título), los hosts que tocó contrastados con URLhaus y ThreatFox («Indicadores de la muestra») y una «Guía de limpieza» con lo que dejaría en un equipo real y cómo quitarlo a mano (solo texto: remAny no limpia nada). Un .exe suelto entra tal cual; un zip con contraseña se abre dentro y solo se admite un fichero; un zip sin contraseña entra como un fichero suelto (lo que se ejecuta es el propio .zip). Los documentos de Office (.docx, .xlsx, .pptx), los de OpenDocument, los APK y los JAR también son zips por dentro, pero no «un zip con contraseña»: la ventana los reconoce por los nombres de dentro (sin extraer nada) y los analiza como un fichero, sin campo de contraseña. La máquina de análisis (la VM o el Espacio aislado) no tiene Office, ni Java, ni Android: el documento no se abre, sus macros no se ejecutan y un APK no corre en Windows, y la sección «Análisis dinámico» de esos ficheros lo avisa. Cerrar la ventana a mitad de un análisis dinámico para el Espacio aislado (`wsb stop`) o devuelve la VM a su instantánea limpia (`vmrun revertToSnapshot`) antes de que remAny termine, y puede tardar unos segundos (la VM, unos 23 s); si no se pudiera parar, queda dicho en `remany-datos\remany-ventana.log`.

`remany dinamico` (provisional) lleva la muestra tal cual a un Espacio aislado de Windows nuevo, y la ejecuta allí dentro con Noriben y Process Monitor durante `--tiempo` segundos (de 10 a 900; 60 por defecto). Con `--clave`, la muestra es un zip CIFRADO que se abre allí dentro; sin ella, el fichero entra suelto con su nombre (un .exe, o un zip sin contraseña como un fichero más). El Espacio aislado va sin red, sin portapapeles, impresoras, audio, vídeo ni GPU virtual y con el cliente protegido; ve las herramientas y la entrada en solo lectura y UNA carpeta de resultados nueva, `%USERPROFILE%\remany-datos\dinamico\<fecha-hora>\`, donde solo se copian los registros de texto de Noriben. Se apaga solo al terminar y, si no, remAny lo para pasado un tiempo máximo. La muestra no se descomprime ni se abre nunca en tu equipo, y lo que vuelve de la carpeta de resultados es dato no fiable (lo ha podido escribir la propia muestra): remAny lee el JSON de Noriben como texto, se queda con lo que hizo el árbol de procesos de la muestra (procesos, ficheros, registro y red; el informe completo sigue en esa carpeta) y lo enseña escapado. Como el Espacio aislado va sin red, Process Monitor no ve las consultas DNS ni las conexiones que fallan (ni Sysmon tampoco): por eso el invitado graba además con ETW, el seguimiento de eventos que trae Windows (una sesión de `logman` con los proveedores DNS-Client, Winsock-AFD, Kernel-Audit-API-Calls y Kernel-Process, sin instalar nada), y deja solo un `etw.json` compacto con los procesos, las consultas, los intentos de conexión (con su resultado, p. ej. «red inalcanzable»), las aperturas de procesos y los hilos remotos de todo el sistema. En DNS, el `9701` de la consulta a la caché se muestra como «sin registros en la caché», y si la respuesta real de red llega en el evento `3020`, manda su estado. remAny se queda con lo del árbol de la muestra, que sigue también cuando se inyecta en otro proceso (un hilo remoto en `explorer.exe`, por ejemplo): de ese proceso solo se atribuye lo que ocurre desde la inyección, y una apertura de otro proceso con permiso para escribir su memoria o crearle hilos, sin llegar a crearlos, sale como indicio. El límite: con permisos de administrador la propia muestra puede parar la sesión ETW (como puede matar Process Monitor); remAny avisa si no pudo pararla limpiamente, pero un `etw.json` vacío no demuestra que no hiciera nada. Solo se graba en una máquina declarada desechable, y se sigue por número de proceso (uno que Windows reutilice se puede colar). Necesita Windows 11 24H2 o posterior en edición Pro, Enterprise o Education con «Espacio aislado de Windows» activado (si no, remAny lo dice y cómo activarlo), y Windows solo admite un Espacio aislado a la vez.

`remany identifica` y `remany estatico` empiezan por una cabecera «Veredicto:» con las reglas que se han disparado, cada una con su prueba, y «No se pudo comprobar:». `remany estatico` hace también la identificación y la consulta en línea de la huella (salvo con `--sin-red`) para que el veredicto no se quede a medias; `remany identifica` no ejecuta el análisis estático y lo dice en «No se pudo comprobar». `remany dinamico` lo pone justo tras «Estado:», con lo que hizo la muestra; el análisis estático no se hace ahí y el veredicto también lo dice.

Antes de analizar, remAny comprueba (como mucho una vez cada 24 horas) si hay datos nuevos y, si los hay, te lo dice y te ofrece actualizarlos al momento; con `--sin-red` no comprueba nada por red, ni datos nuevos ni las huellas en CIRCL, MalwareBazaar y VirusTotal (ver «Modo conectado»).

## Aspecto

La ventana tiene un solo estilo: claro, con tarjetas redondeadas, canales grises y acentos cian y naranja. No usa imágenes, logos ni fuentes externas: todo son degradados y formas CSS, así que la CSP sigue cerrada y se empaqueta sin nada más. Hasta el 2026-11-12 había un selector de tema (con el estilo Windows XP de antes); se quitó, y con él `ventana.json`, que ya no se lee ni se escribe.

## Recomponer (experimental)

`remany recompone` es un paso aparte del análisis: solo se ejecuta cuando lo pides, coge un fichero o un zip y escribe una copia sin lo malicioso. **Nunca cambia el veredicto del análisis.** Es la rama A del diseño: con `--sin-red` funciona sin conexión y da siempre el mismo resultado con la misma entrada (sin él, como en el resto de remAny, comprueba si hay datos nuevos y pregunta la huella de cada componente: ver «Modo conectado»). Está en la terminal y en la ventana: en la pestaña «Recomponer» (sin analizar antes), «Recomponer…» propone con casillas y escribe solo lo que confirmes. Hace cuatro cosas:

1. **Quitar componentes enteros de un zip**, solo los que tú nombras con `--quitar NOMBRE` (repetible). remAny propone cuáles según las evidencias del mismo motor que `remany estatico`, medidas sobre los bytes que se quedan (la lista local de MalwareBazaar, YARA, Defender, avisos de suplantación que no sean de la zona de firma, servicios por huella que digan «malware» y nombres peligrosos dentro del zip: absolutos, con unidad o con `..`), pero no quita nada por su cuenta. EMBER2024 y capa no deciden: una puntuación con umbral ya medido y una capacidad no son una prueba. El motor solo calcula las partes que deciden (PE, firma, Defender y YARA), así que no arrastra los minutos de capa ni ejecuta DIE o EMBER.
2. **Recortar la zona de firma** de un ejecutable con firma Authenticode incrustada cuando lleva bytes que no son del certificado: pegados tras la tabla, en un hueco o como relleno dentro del certificado (la forma de CVE-2013-3900, que Windows sigue dando por válida). Esto sí se aplica solo, porque se verifica: la tabla de certificados, su entrada del directorio y el CheckSum quedan fuera del hash de Authenticode, así que se pueden reescribir sin romper la firma. Si lo único añadido estaba en esa zona, el resultado es idéntico, byte a byte, a lo que firmó el fabricante: la alineación a 8 queda dentro del certificado, como la deja signtool (los 40 firmados del banco de evaluación la llevan así), y el CheckSum se recalcula. Caso real: un CoinMiner de MalwareBazaar es el instalador de WireGuard, firmado, con 13,2 MB metidos en el relleno del certificado; sale de 13,6 MB a 428 KB, `VERIFICADO`.
3. **Quitar las macros de un documento de Office moderno** (Word, Excel y PowerPoint: `.docm`, `.xlsm`, `.pptm`, sus plantillas y `.xlsb`), suelto o dentro de un zip. Un documento moderno es un zip de «partes» con dos índices (qué tipo tiene cada parte y qué parte usa a cuál), y las macros VBA viven en una parte propia: remAny rehace el zip sin esa parte ni lo que solo ella usaba, la borra de los dos índices y cambia el tipo del documento al equivalente sin macros, que es lo que hace Office con «Guardar como» (`factura.docm` sale como `factura.docx`). Las demás partes se quedan byte a byte. También se aplica solo, como el recorte: del texto, las imágenes y los datos no se pierde nada, y la entrada no se toca. Las macros se reconocen por cualquiera de tres señas (el tipo de la relación, el tipo de contenido o el nombre de la parte), aunque las otras dos mientan, y lo que sale se vuelve a leer: si aún se viera alguna macro, no se entrega nada. Ante un paquete raro (dos partes con el mismo nombre, un índice ilegible o con DTD, datos delante del zip, un tamaño de bomba zip) no se toca nada y se dice por qué. **Lo que ve y todavía no quita lo cuenta en el motivo**, para que nadie lo dé por limpio: macros de Excel 4.0, objetos OLE incrustados, controles ActiveX, plantilla remota y otro contenido de fuera que se carga solo al abrir; los campos DDE, las fórmulas y las acciones de PowerPoint aún no se miran. Medido el 2026-11-16 con los 22 documentos de Office de este equipo (7 de Word, 7 de Excel y 8 de PowerPoint): a cada uno se le puso una macro de relleno y se le quitó, y los 22 salen diciendo lo mismo que el original (mismas partes, mismos bytes, mismos índices); el lector de paquetes de .NET (`System.IO.Packaging`) abre los 22 sin ninguna relación rota (976 partes y 958 relaciones). En este equipo no hay Office; uno de los resultados se subió a Google Drive y abría. En Word de escritorio falta probarlo.
4. **Abrir un ejecutable que lleva otros dentro** (`--abrir`; en la ventana, la casilla «Abrir el ejecutable», y `--solo-verificados` es «Solo lo verificado»; las dos van marcadas por defecto y, si «Abrir el ejecutable» no aplica (un zip con varios ficheros, algo sin ejecutables dentro), la ventana recompone el fichero tal cual y lo dice). Un «lanzador» que suelta otros programas (un instalador casero, un programa legítimo al que le han pegado otro) los suele llevar a la vista, sin cifrar ni comprimir: en un recurso, en una sección o pegados detrás. Con `--abrir`, remAny trata el ejecutable como un paquete: saca cada ejecutable de dentro sin ejecutar nada, lo mide por separado con el mismo motor (su firma, su huella en las listas, YARA, Defender) y escribe un zip con ellos. Con `--clave`, la entrada puede ser un zip cifrado con un solo ejecutable dentro (como llegan las muestras de malware): se abre en memoria y el ejecutable no toca el disco en claro. **El envoltorio nunca se conserva**: es lo que los lanzaría a todos. Con `--solo-verificados` (vale también para un zip) se va además todo lo que no esté verificado por la firma de su fabricante, de modo que de un programa legítimo envuelto con otra cosa sale solo el programa legítimo, `VERIFICADO` e idéntico byte a byte a lo que se firmó. También saca los que van en **base64**, como texto o como cadena de .NET (UTF-16): así guardan su carga muchos «binders» hechos en .NET (de 7 binders reales de MalwareBazaar, 6 son .NET con un ejecutable en base64; uno lleva un programa firmado por Acro Software); salen como `base64-0x…`. Y un **zip pegado** detrás del ejecutable (un autoextraíble de zip) se lee en memoria con Python, sin 7-Zip ni disco. Cada uno se llama según dónde estaba y en qué posición (`recurso-0x003dae80.sys`, `seccion-…`, `pegado-…`). Uno que está en un recurso sale con el tamaño exacto del recurso; en otro sitio, hasta donde dicen sus cabeceras o su tabla de certificados, así que uno sin firma que llevara datos pegados detrás sale sin ellos. Sin `--abrir` nada cambia, pero el motivo avisa: «lleva dentro 4 ejecutables a la vista». **Instaladores:** si el ejecutable es un instalador que 7-Zip sabe abrir (NSIS, autoextraíble de 7-Zip, WinRAR o zip, cabinet), `--abrir` saca lo que instala, que va comprimido y no se ve a la vista, y se queda solo con los ejecutables (el resto de ficheros no se conserva, y el motivo del envoltorio dice cuántos son); los nombres son las rutas de dentro (`$PLUGINSDIR/System.dll`). Usa el `7z.exe` instalado en el equipo (https://7-zip.org; remAny no lo descarga) y lo necesita en el disco: el instalador va a la misma copia temporal que el escaneo de Defender (con su misma puerta), lo de dentro se saca en esa carpeta, se lee a memoria y se borra con ella; un instalador que diga llevar más de 2 GB no se abre. 7-Zip abre cualquier ejecutable como tipo «PE» y encadena el instalador que reconozca dentro («PE → Nsis»): remAny mira el último tipo de la cadena. Medido el 2026-11-16 con los 61 instaladores y desinstaladores de este equipo: 10 NSIS abiertos; Steam sale con sus 3 ejecutables verificados por Valve, y los *plugins* de NSIS sin firmar (`UAC.dll`, `WinShell.dll`) salen propuestos por EMBER2024 o YARA. Medido el 2026-11-16 con los ejecutables de este equipo: de 689 de System32 llevan alguno dentro 2, y de 2017 de `Program Files`, 15 (83 ejecutables de dentro: 15 en recursos y 68 pegados); en un programa legítimo es raro. `pefile` lee los 177 sacados y los 9 que llevan firma incrustada la tienen válida para Windows, así que salen bien cortados. Mira entre 45 y 85 MB por segundo, contando leer el fichero del disco. Ejemplo real: del `FTK Imager.exe` instalado salen sus 4 controladores, firmados por AccessData y por Microsoft, `VERIFICADO`.

**Estados:**

| Estado | Qué quiere decir |
|---|---|
| `VERIFICADO` | Hubo cambios y todo lo que queda es un ejecutable con firma incrustada válida, zona de firma limpia y sin evidencias, medido sobre los bytes finales. El texto dice «íntegro: idéntico a lo que firmó «X»», no «seguro». |
| `SIN VERIFICAR` | Hubo cambios, pero algo de lo que queda no se puede verificar (un texto, un ejecutable sin firma incrustada, un documento al que se le quitaron las macros...). Nunca se llama «limpio». |
| `SIN CAMBIOS` | No se quitó ni se recortó nada (un documento sin macros, por ejemplo). Si hay componentes con evidencias, propone el `--quitar` exacto. |
| `NO RECUPERABLE` | No queda nada, o un fichero suelto tiene evidencias que la recomposición no arregla, también después de quitarle las macros (lo malicioso estaría dentro de su código o de su contenido y esta versión no opera ahí). |

**Salida**, junto a la entrada y solo si hubo cambios: `<nombre>-recompuesto.json` (el manifiesto: entrada y fecha, estado y, por componente, huellas antes y después, el nombre con el que queda, evidencias, decisión, firma y si está verificado; lo que se quita no se escribe en ningún sitio, solo sus datos van al manifiesto) y la copia. **Solo sale en claro lo `VERIFICADO`**: un ejecutable suelto verificado sale como `<nombre>-recompuesto.exe`, y un zip verificado como zip sin cifrar. Todo lo demás, también un documento sin sus macros, sale como `<nombre>-recompuesto.zip` cifrado con AES (con la clave de entrada o `infected`), para que nadie lo abra por accidente. Nunca sobrescribe: si una salida ya existe, da error. Con el envío automático de muestras de Windows activado no escribe nada, igual que Defender.

**Dónde queda y cómo se lee.** En la terminal, junto al fichero de entrada, o en la carpeta de `--salida`. En la ventana, en el Escritorio salvo que se elija otra carpeta con «Cambiar…» (el diálogo de carpetas de Windows; la ruta la fija remAny, no la página), y al acabar sale una caja como la del veredicto: verde «Recompuesto sin malware» (o ámbar sin verificar, o roja si no hay nada que salvar), lo que se queda con el programa que es y quién lo firma (por ejemplo «CutePDF Writer Setup 4.0.1.2 — firmado por Acro Software Inc»), lo que se quita con su porqué, la ruta de la copia y un botón «Abrir la carpeta». Cada pieza dice qué programa es (su bloque de versión), también en la terminal.

**Límites de esta versión:** los zips se abren con `--clave`, como en el resto de remAny (un zip sin contraseña se trata como un fichero suelto); los instaladores de Inno Setup no se abren (7-Zip no sabe, haría falta innoextract), ni los MSI, ni los paquetes de WiX (Burn), ni un instalador sin 7-Zip en el equipo; lo que va cifrado (un binder .NET con su carga en RC4, `rc4:` + base64, visto en un MarsStealer) no se descifra: eso es ingeniería inversa, la rama B; de un instalador solo salen sus ejecutables, así que lo recompuesto no se instala: sirve para sacar el programa firmado; la verificación es por la firma incrustada o por la huella en un catálogo de Windows de este equipo (lo de System32 y los controladores; el hash del catálogo cubre el fichero entero) (CIRCL podría servir de referencia más adelante, sin contar lo marcado `KnownMalicious`, porque conocido no es seguro) y tiene que llegar a una raíz de confianza de Windows, así que un programa legítimo firmado con su propia autoridad no sale verificado y `--solo-verificados` lo quita (Notepad++ 8.x, comprobado el 2026-11-16); no toca el código de un ejecutable; y de un documento solo quita las macros VBA: los documentos de antes (`.doc`, `.xls`, `.ppt`), los que llevan contraseña, los complementos (`.xlam`, `.ppam`), los PDF y los de OpenDocument todavía no se desarman. **La rama B** del diseño (reconstrucción con IA y análisis dirigido) empieza por `remany mcp`: remAny expone su análisis a Claude y Claude usa REA para la ingeniería inversa; el resultado de la B es siempre `SIN VERIFICAR` y se prueba en la máquina virtual, nunca se llama «limpio».

```
%USERPROFILE%\venvs\argos\Scripts\remany recompone factura.docm
%USERPROFILE%\venvs\argos\Scripts\remany recompone instalador.exe --abrir --solo-verificados
%USERPROFILE%\venvs\argos\Scripts\remany recompone muestra.zip --clave infected --abrir --solo-verificados
%USERPROFILE%\venvs\argos\Scripts\remany recompone muestra.zip --clave infected --abrir --solo-verificados --salida %USERPROFILE%\Desktop
%USERPROFILE%\venvs\argos\Scripts\remany recompone muestra.zip --clave infected
%USERPROFILE%\venvs\argos\Scripts\remany recompone muestra.zip --clave infected --quitar "../escape.bat" --sin-red
```

### Tasa de éxito con ejecutables troyanizados

`evaluacion/evaluar_recomposicion.py` mide si de un programa legítimo firmado al que se le ha pegado malware real sale el programa legítimo: monta cada caso EN MEMORIA (técnicas: binder pegado, binder .NET con el legítimo en base64, autoextraíble de zip, un ejecutable de System32 firmado por catálogo, el malware tras la tabla de firma y dentro del relleno del certificado) y lo guarda solo en un zip cifrado; cuenta como éxito que salga `VERIFICADO`, con el legítimo idéntico byte a byte, su firma válida para Windows al escribirlo, sin ningún byte del malware y, en los que se pueden lanzar sin peligro (herramientas de consola), que el recuperado arranque y responda igual que el original. Los controles (solo malware) no pueden salir `VERIFICADO`. Escribe la copia temporal del malware como el análisis, así que se lanza en la VM (`--sin-puerta` solo allí); es reanudable (`resultados.jsonl`) porque la VM se apaga sola cada hora.

Medido el 2026-11-17 en la VM con el código final, sin red y sin Defender (el caso más difícil), con 40 programas firmados de fabricantes distintos, 10 de System32 y 189 muestras reales (89 droppers y 100 de la evaluación del hito 7): **180 de 181 casos (99,4 %)**; binder 28/28, binder .NET base64 28/28, autoextraíble zip 27/28, catálogo 10/10, tras la firma 28/28, relleno del certificado 29/29 y controles 30/30 (de 3 de ellos salen solo programas legítimos que la propia muestra llevaba: Apple, Cisco WebEx, Microsoft .NET). Aparte, 9 casos con dos ejecutables de Nextcloud cuya cadena de firma la VM sin red no puede montar. El único fallo: un Amadey **firmado con un certificado válido** («Global Microtrading PTE. LTD», de GoGetSSL) salió `VERIFICADO`, porque sin red y sin Defender no hay nada que lo delate; conectado, MalwareBazaar y VirusTotal (41 de 71) lo paran. Por eso, sin red, un `VERIFICADO` sale con un aviso. Sin red no hay forma de separarlos: se midió exigir a lo verificado un respaldo local (estar en CIRCL o ser de un fabricante conocido) y solo lo tenían 12 de los 40 programas legítimos (CIRCL, de octubre, solo conocía 1), y la antigüedad del certificado tampoco los distingue (el del Amadey es de 2024; los legítimos, de 2019 a 2026). `--consultas` reproduce en la VM el modo conectado con las respuestas en línea de cada huella (MalwareBazaar y CIRCL), sacadas en un equipo con red: solo sale la huella. Así, en modo conectado, los mismos 181 casos salen **181 de 181 (100 %)**: el Amadey firmado se va porque MalwareBazaar lo conoce. Antes de las mejoras de esa noche (código del 2026-11-16) eran 31 de 38 con una mediana de 50 s por caso; después, 7 s.

## MCP: análisis para un agente (rama B, experimental)

`remany mcp` abre un servidor MCP por stdio y expone dos herramientas de solo lectura: `identifica` (huella, tipo, listas y veredicto) y `estatico` (el análisis completo, con `partes` para dejar fuera las caras, como `capa`). Nunca ejecuta la muestra y su `sin_red` viene activado por defecto; el veredicto sigue siendo el de remAny, no el del agente. La salida es la misma que la de la terminal, así que el agente puede citar la prueba de cada regla.

```
%USERPROFILE%\venvs\argos\Scripts\python.exe -m remany mcp
```

Para Claude Code, en la carpeta del proyecto, se registran remAny y REA (REA necesita Node 24.22.1 o posterior, Ghidra 12.1.4 y un JDK 21 o posterior; el proveedor de Ghidra en Windows es experimental). Los `.cmd` evitan que Claude interprete `-m` como una opción suya y fijan `GHIDRA_INSTALL_DIR` y `JAVA_HOME`:

```
claude mcp add --scope local remany -- cmd.exe /d /c C:\ruta\remany-mcp.cmd
claude mcp add --scope local rea -- cmd.exe /d /c C:\ruta\rea-mcp.cmd
```

Con las dos conectadas, Claude pide a remAny el informe y a REA el desensamblado y el pseudocódigo; puede explicar y proponer una reconstrucción, pero **no decide el veredicto**. El informe y lo que REA lea salen hacia el proveedor del modelo: úsalo solo con muestras ya públicas o software propio. Lo que proponga la B es siempre `SIN VERIFICAR` y se prueba en la máquina virtual; aquí no hay ninguna herramienta que escriba una copia «limpia».

El contenido de la muestra es **dato no fiable**: `remany mcp` lo marca así y no lo interpreta. No uses con malware las herramientas de captura en vivo de REA (procesos, navegador, aplicaciones): solo las de Ghidra son estáticas. Claude Code puede ejecutar comandos y escribir por su cuenta, así que para la B se abre en modo plan, sin administrador y solo con las herramientas MCP (si tu versión no acepta el comodín de REA, enumera sus herramientas estáticas); para malware no público, el agente va dentro de la máquina virtual, no en el anfitrión:

```
claude --permission-mode plan --allowedTools "mcp__remany__identifica mcp__remany__estatico mcp__rea__*"
```

## Llevarlo a otro equipo

`python empaquetar.py`, con el venv de desarrollo, deja en `%USERPROFILE%\remany-datos\empaquetado\` la carpeta `remAny\` (514 MB) y su zip, `remAny-0.2.0.zip` (172 MB; eran 786 y 261 MB antes de llevar solo el extractor de EMBER2024 en lugar de thrember entero). En el otro equipo no se instala nada: se descomprime y se abre `remany-ventana.cmd` (la ventana) o `remany.cmd` (la terminal, con las mismas órdenes que `remany`). Dentro van:

- el Python embebible oficial de python.org, 3.12.10, comprobado con su huella (el mismo que `remany actualiza` baja para el invitado);
- remAny y sus librerías, instaladas desde PyPI con las versiones exactas del venv de desarrollo (lo que se empaqueta es lo que se ha probado), ya compiladas y sin rutas de este equipo;
- tres ficheros del runtime de Visual C++, `msvcp140`, `msvcp140_1` y `vcomp140`, que piden LightGBM y onnxruntime (el de Magika). Un Windows recién instalado no los trae (el Espacio aislado solo tiene las copias privadas de .NET), y Microsoft permite copiarlos junto al programa.

Los datos (reglas, listas, herramientas y modelo) no van dentro: en el otro equipo se bajan con «Actualizar», a su `%USERPROFILE%\remany-datos\`.

No es un `.exe` de PyInstaller, como decía el plan: un ejecutable nuevo y sin firma es justo lo que Defender y SmartScreen miran con lupa (en el hito 4, Defender borró el `.exe` de capa hecho con PyInstaller), y `python.exe` y `pythonw.exe` van firmados por la Python Software Foundation. Cada lanzador es una línea de texto; si Windows avisa al abrirlo de que no puede comprobar quién lo publica, basta con «Ejecutar». El de la ventana enseña un instante una consola, que se cierra sola.

`python empaquetar.py --probar` prueba la carpeta en un Espacio aislado nuevo: un Windows limpio, sin Python, sin el runtime de Visual C++ y sin red, con el paquete y los datos de este equipo en solo lectura (sin red no se pueden bajar). Ejecuta `remany.cmd --version` y `identifica` y `estatico` sobre `cmd.exe`, abre la ventana, la fotografía desde dentro y apaga el Espacio aislado (si no se apaga solo, lo para `--probar`); deja todo en `empaquetado\prueba-<fecha-hora>\`. El 04-11-2026, en tres pasadas de 5 a 7 minutos: Magika reconoce el ejecutable, salen la firma, YARA, capa (36 capacidades), Detect It Easy y EMBER2024 (0,00) y la ventana sigue abierta a los 40 s con el motor de WebView2. Defender sale «no disponible»: dentro del Espacio aislado remAny no puede usarlo.

## Requisitos

- Windows 10/11 de 64 bits. Python 3.12 solo para desarrollar: el paquete de `empaquetar.py` lleva el suyo
- Para el análisis dinámico: VMware Workstation (la máquina virtual la monta `remany vm crear`) o Windows 11 24H2 o posterior (Pro, Enterprise o Education) con «Espacio aislado de Windows» activado

---

*Proyecto de la asignatura Proyectos de Ciberseguridad (U-tad) y parte de un laboratorio personal para aprender análisis de malware e ingeniería de detección.*
