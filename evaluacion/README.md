# Evaluación: el umbral de EMBER2024 (hito 7, paso 7.2)

`calibrar_ember.py` mide con el test de EMBER2024 desde qué puntuación el modelo de remAny acierta o se equivoca. Resultado: **0,63**, que es `veredicto.EMBER_UMBRAL` (la regla `EMBER-ALTO`, «sospechoso»). `calibracion.json` (45 KB) guarda todo lo medido.

## Cómo se lanza

Hace falta el entorno de remAny (LightGBM, scikit-learn y NumPy) con `thrember` entero, que ya no viene con remAny (`pip install -e .[evaluacion]`: lo usa para bajar el conjunto de datos), y el modelo (`remany actualiza`; el script comprueba que su SHA-256 es el de `remany/ember.py`). El script escribe `datos/`, `parciales/`, `hf-cache/` y `calibracion.json` **junto a sí mismo**: cópialo a una carpeta de trabajo fuera del repositorio (y fuera de Nextcloud) con unos 25 GB libres, y lánzalo allí.

```
copy evaluacion\calibrar_ember.py D:\trabajo\ember2024\
%USERPROFILE%\venvs\argos\Scripts\python.exe -I D:\trabajo\ember2024\calibrar_ember.py [descargar|puntuar|calcular|todo]
```

Las etapas son idempotentes (relanzar no repite lo ya hecho). `-I` porque lee datos descargados: así no importa nada de su carpeta.

## Qué baja

Con `thrember.download_dataset` (HuggingFace, `joyce8/EMBER2024`, sin cuenta): el test de Win32, Win64 y .NET y el challenge. Son **4 GB de zips** (se borran al descomprimir) y **17,8 GB descomprimidos**, y solo contienen características de los ficheros (JSONL): ni ficheros PE ni malware. Medido: la descarga tardó 558 s; puntuar 1.084.868 muestras, 683 s con 6 procesos (el script deja 2 núcleos libres); `parciales/` ocupa 89 MB.

## Lo medido

El test de EMBER2024 trae cada muestra dos veces; con una sola, 539.940 (269.940 benignas y 270.000 maliciosas), puntuadas con el mismo modelo y camino que `remany/ember.py`.

| Umbral | Falsos positivos (FPR) | Detección (TPR) |
|---|---|---|
| **0,63** (el de remAny) | 1,02 % | 96,8 % |
| 0,96 | 0,09 % | 88,0 % |

AUC 0,998 (Win32 0,998, Win64 0,999, .NET 0,997).

- **Un solo umbral para los tres tipos de PE**, como el modelo: con 0,63 el FPR real es 0,7 % en Win32, 1,1 % en Win64 y **2,5 % en .NET**.
- **Malware evasivo** (el challenge de EMBER2024, 4.868 PE): con 0,63 solo detecta el 58 %; en las semanas del periodo de test, el 23 % (en el JSON, con el umbral exacto del 1 %, 0,634). El 42 % pasa por debajo: por eso EMBER nunca da «malicioso» y por debajo del umbral no dice «limpio».
- **Deriva** durante las 12 semanas del test, con el umbral fijo: leve y casi toda en Win32 (su FPR pasa de 0,4 % a 1,4 %; la detección, de 97,0 % a 95,6 %).
- Los benignos de EMBER no son un Windows limpio: el FPR es el de ese conjunto, no el que tendrá un equipo real.
- Las dos puntuaciones medidas con remAny: `notepad.exe` da 0,03 (no salta) y AZORult, 0,93 (salta).

## Qué hay en `calibracion.json`

`duplicados`, `test` (umbrales propios de cada tipo con su intervalo, AUC, tabla de umbrales y el umbral PE aplicado a cada tipo), `deriva` (semana a semana), `challenge`, `puntuaciones_argos`, `meta` (fecha, versiones y SHA-256 del modelo) y `medidas` (tiempos y tamaños). Generado el 2026-10-24 con Python 3.12.10 y NumPy 2.5.3.

## Evaluación 7.3, opción 1 (24-10-2026)

`evaluar_73.py` baja 100 PE de MalwareBazaar (25 de RedLineStealer, AsyncRAT, QuasarRAT y Vidar), en su zip cifrado a `remany-datos\evaluacion-7.3\`, y los compara con 100 `.exe` de `C:\Windows\System32`. Solo mide lo que funciona en memoria: listas locales, YARA y EMBER2024 (sin Defender, capa ni DIE, que necesitan el fichero en disco). Las muestras no se extraen ni se ejecutan: las lee el motor de remAny dentro del zip.

| Capa | Malware detectado (100) | Benignos marcados (100) |
|---|---|---|
| MalwareBazaar local | 93 % | 0 % |
| YARA (core de YARA Forge) | 33 % | 0 % |
| EMBER2024 (umbral 0,63) | 98 % | 0 % |
| Cualquiera de las tres | 100 % | 0 % |

Veredictos: 93 maliciosos y 7 sospechosos; ningún «sin indicios». Los 7 sospechosos no estaban en la lista local de MalwareBazaar y los marcó EMBER/YARA. Los 100 benignos salieron «sin indicios».

Cómo leerlo:

- **MalwareBazaar no se está midiendo de verdad:** las muestras se eligieron en MalwareBazaar, así que su 93 % solo dice lo al día que estaba la lista local (la del 2026-10-23). Los 7 fallos son muestras que MalwareBazaar vio por primera vez el 23 y el 24-10. Por eso el 100 % de «cualquiera de las tres» sale sobre todo de ahí.
- **EMBER2024 sí dice algo:** las muestras llegaron a MalwareBazaar entre el 21-05 y el 24-10-2026, después de los datos con los que se entrenó el modelo, y aun así detecta 98 de 100. Con estas cuatro familias no se ve deriva.
- **YARA core:** 33 de 100, en la línea de AZORult (ninguna regla).
- **Los benignos son optimistas:** son los 100 primeros `.exe` de System32 por orden alfabético (de `ARP.EXE` a `LicenseManagerShellext.exe`), todos de Microsoft. El plan del hito 7 pide software legítimo reciente y variado, no solo de Microsoft; con eso el 0 % de falsas alarmas puede subir.

Límites: son familias conocidas y frecuentes, no un conjunto evasivo (el challenge de EMBER2024 sí lo es: arriba, 58 %); y esta opción no mide Defender, capa ni DIE. La opción 2 (remAny entero en el Espacio aislado) queda para más adelante. El resultado completo, por muestra, está en `resultados-7.3.json`, que lleva las rutas de cuando la carpeta se llamaba `argos-datos`: es el registro de lo que se midió y no se reescribe.

## Evaluación 7.3 con benignos variados (04-11-2026)

La misma opción 1 (solo lo que funciona en memoria), con las mismas 100 muestras y dos cambios:

- **Benignos variados:** además de los 100 de System32, los ejecutables de los programas instalados en el equipo de pruebas (`Program Files`, `Program Files (x86)` y `%LOCALAPPDATA%\Programs`) con firma Authenticode **válida** de un editor que **no es Microsoft**, como mucho 2 por programa para que ninguno pese más. Se pidieron 100 y en ese equipo había **61**, de **32 programas y 28 editores**. Solo se leen: ni se ejecutan ni se cambian.
- **MalwareBazaar fuera de la cuenta:** como las muestras salen de MalwareBazaar, su lista local las conoce por eso. `alguno_sin_mb` es la detección solo con YARA y EMBER2024.

| Capa | Malware detectado (100) | System32 marcados (100) | Variados marcados (61) |
|---|---|---|---|
| MalwareBazaar local | 100 % | 0 % | 0 % |
| YARA (core de YARA Forge) | 31 % | 0 % | 0 % |
| EMBER2024 (umbral 0,63) | 98 % | 0 % | 0 % |
| Cualquiera de las tres | 100 % | 0 % | 0 % |
| **YARA o EMBER2024 (sin MalwareBazaar)** | **98 %** | 0 % | 0 % |

Veredictos: los 100 de malware, «malicioso»; los 161 benignos, «sin indicios».

Cómo leerlo:

- **Sin MalwareBazaar, remAny detecta 98 de 100**: lo que de verdad mide esta evaluación es EMBER2024 (98) con YARA (31) de apoyo. La lista local de MalwareBazaar ya las tiene todas (100, frente a 93 el 24-10) porque es más nueva que las muestras.
- **YARA baja de 33 a 31** con el paquete core de YARA Forge que había el 04-11: las reglas cambian con cada actualización.
- **Ninguna falsa alarma en los 61 variados.** Con 0 de 61, el intervalo del 95 % deja la tasa real de falsas alarmas por debajo del ~5 % (regla del 3/n): es poco para afinar el umbral de EMBER2024, pero confirma que no se dispara con software firmado de muchos editores (el FPR medido en el test de EMBER2024 era del 1 %).
- **Siguen siendo optimistas:** son programas firmados y conocidos. Faltan los legítimos sin firma (herramientas de código abierto, portables, ejecutables empaquetados con UPX), que es donde EMBER2024 tiene más riesgo de equivocarse; no se pueden etiquetar como benignos con la misma seguridad sin una fuente de confianza.

Se lanza con `evaluar_73.py evaluar --variados 100` (19 min 30 s medidos). Escribe `resultados-7.3-variados.json` sin rutas, programas ni editores (solo huellas y resultados: dice qué hay instalado en el equipo); el detalle, con rutas y editores, queda en `remany-datos\evaluacion-7.3\benignos-variados.json`, fuera del repositorio. Las muestras se buscan por su huella en la carpeta actual: `muestras.json` guarda las rutas de cuando la carpeta se llamaba `argos-datos`.

## Umbrales de VirusTotal (04-11-2026)

`calibrar_vt.py` pregunta a VirusTotal, con el mismo código que remAny (solo sale la huella), cuántos motores detectan cada una de las 261 muestras de la evaluación de arriba. Las tiene todas.

| Grupo | Motores que lo detectan |
|---|---|
| Malware (100) | de 17 a 71; mediana 52 |
| System32 (100) | 0 en todos |
| Variados (61) | 0 en 59; 1 en 2 |

| Umbral (motores) | Malware detectado | Benignos marcados |
|---|---|---|
| 1 | 100 | 2 (los dos variados con 1) |
| 2 a 17 | 100 | 0 |

- **Los umbrales del veredicto se quedan como están:** `VT-SOSPECHOSO` desde 2 motores y `VT-MALICIOSO` desde 5. Cualquier umbral de 2 a 17 separa los dos grupos; 1 no, porque un motor suelto marca software legítimo (2 de 61 programas de otros editores, y antes `rockyou.txt`).
- **Se eligen bajos a propósito:** el malware de familias conocidas ya acumula muchas detecciones, pero uno reciente puede tener pocas, y subir `VT-MALICIOSO` a 10 no ganaría nada con estos benignos.
- **Límites:** familias conocidas (detecciones altas); y es para ficheros: el umbral de los hosts (`RED-VT-ALTO`) sigue sin medir.

La clave gratuita admite 4 consultas por minuto, así que tarda unos 68 minutos (medido: 261 consultas). Lo ya preguntado se guarda en `remany-datos\evaluacion-7.3\vt-cache.json` y relanzarlo sigue por donde iba. `calibracion-vt.json` lleva solo huellas y cuentas.

### Hosts: el umbral de RED-VT-ALTO (23-11-2026)

`calibrar_vt_red.py` pregunta a VirusTotal, con el mismo código que remAny (`enlinea.virustotal_red`: solo sale el dominio o la IP), por 200 hosts: **100 servidores de malware** sacados al azar, con semilla fija, de las listas locales de abuse.ch (40 dominios y 40 IP de mando de ThreatFox y 20 hosts de descarga de URLhaus) y **100 legítimos** escritos a mano: sitios muy visitados, los de Windows y Microsoft y, sobre todo, los difíciles, los servicios legítimos que el malware usa para esconderse (GitHub, Discord, Telegram, Pastebin, Dropbox, Mega, CDN, nubes, servicios de «cuál es mi IP», DNS dinámico, escritorio remoto, DNS públicos). Los 200 tenían datos.

| Umbral (motores) | Servidores de malware detectados (100) | Legítimos marcados (100) |
|---|---|---|
| 1 | 99 | 15 |
| 2 | 95 | 1 |
| 3 | 89 | 1 |
| 4 | 82 | 0 |
| **5 (el actual, el mismo que para ficheros)** | **72** | **0** |
| 6 | 65 | 0 |
| 10 | 38 | 0 |

Los legítimos con alguna detección son casi todos de un motor (DNS públicos, servicios de IP, Telegram, Mega, Steam, AnyDesk, PyPI, el inicio de sesión de Microsoft); el más alto, `dl.dropboxusercontent.com`, con 3. **Se queda 5**: con 4 se detectarían 10 más sin ninguna falsa alarma aquí, pero a un solo motor del legítimo más alto, y con 100 legítimos eso no da margen. RED-VT-ALTO no va sola: esos mismos servidores están en URLhaus o ThreatFox (de ahí salieron), y RED-MALWARE y RED-FICHADO los dan como «malicioso»; VirusTotal es la segunda opinión para lo que aún no está en las listas. Límite: los de malware salen de las listas de abuse.ch, así que son servidores ya fichados (con detecciones más altas que uno recién montado). Detalle por host en `calibracion-vt-red.json`.

### Malware reciente (04-11-2026)

Para no medir solo familias conocidas, `calibrar_vt_recientes.py` pide a MalwareBazaar las 100 últimas recepciones (`get_recent`, `selector=100`) y se queda con los **28 ejecutables** (`file_type == exe`); no baja ningún fichero. Pregunta sus huellas a VirusTotal con la misma caché y el mismo ritmo que `calibrar_vt.py`.

| Grupo | Motores que lo detectan |
|---|---|
| Ejecutables recientes (28) | de 17 a 55; mediana 48 |

- **Por debajo de 5 motores: 0 de 28. Por debajo de 2: 0 de 28.** Todos tienen VirusTotal con datos; los 28 superan de sobra `VT_MALICIOSO` (5).
- **No se cambia el umbral:** con esta muestra reciente no aparece el caso que buscábamos; `VT_MALICIOSO` sigue en 5 y `VT-SOSPECHOSO` en 2. La decisión de bajarlo queda pendiente de una muestra más amplia o de otro momento.
- **Límite:** son las últimas 100 recepciones, no una muestra aleatoria ni familias seleccionadas; y solo hay 28 ejecutables. El detalle, con las huellas y sus cuentas, está en `calibracion-vt.json` (`recientes`).

## Evaluación 7.3, opción 2: remAny entero (12-11-2026)

`evaluar_entero.py` pasa remAny entero (`analisis.analizar`, sin red: las listas locales sí, las consultas en línea no) por cada fichero, con todas las capas: MalwareBazaar, CIRCL, Authenticode, Defender, YARA, EMBER2024, Detect It Easy y capa. Cada fichero va en su propio proceso, con 20 minutos como mucho (pasado eso se mata con sus hijos): con tres análisis a la vez, capa agotó la memoria con las muestras de Vidar, y otra vez la tanda se quedó 4 horas colgada sin ningún error. Ningún fichero llegó al límite.

- **Malware (100, las de la opción 1):** en un Espacio aislado nuevo, sin red; allí no hay Defender (`estatico`).
- **System32 (100) y legítimos sin firma (100):** en el equipo de pruebas, donde sí hay Defender; no son malware (`anfitrion` y `sinfirma`).
- **Legítimos sin firma:** los `.exe` sin firma Authenticode de los programas instalados (las mismas carpetas que los variados), sin repetir huella y repartidos entre programas con el mismo tope para todos, el más pequeño que llega a 100. En el equipo había 2133 `.exe`, 495 sin firma en **12 programas**: 5 aportan 15 o 17 cada uno y los otros 7, de 1 a 4 (el tope salió en 17). Son lo que la opción 1 dejó pendiente: donde EMBER2024 más puede equivocarse. Como en los variados, aquí no se nombran los programas: dirían qué hay instalado en el equipo; la lista está en `remany-datos\evaluacion-7.3\benignos-sin-firma.json`.
- **Dinámico (20, 5 por familia):** en la VM, sin red y 60 s cada una.

| Grupo | «malicioso» | «sospechoso» | «sin indicios» | Errores |
|---|---|---|---|---|
| Malware (100) | 100 | 0 | 0 | 0 |
| System32 (100) | 0 | 0 | 100 | 0 |
| **Legítimos sin firma (100)** | 0 | **18** | 82 | 0 |

Por capa, en el malware: MB 100, EMBER-ALTO 98, YARA 31 y SUPLANTACION 11; sin MalwareBazaar, 99 de 100 dan alguna alarma. Defender: «sin amenazas» en 96 de System32 (en 4, «no disponible») y en los 100 sin firma. capa agotó su tiempo en 12 muestras de malware y en 4 sin firma.

**Falsas alarmas con legítimos sin firma: 18 de 100, todas «sospechoso»** (con firma eran 0 de 161):

- **EMBER-ALTO, 12:** seis lanzadores de Python (los `.exe` pequeños que lanzan un script o un entorno virtual), dos desinstaladores, dos herramientas empaquetadas con su intérprete dentro (una con 1,0) y dos utilidades de línea de órdenes o de un periférico.
- **SUPLANTACION, 6:** tres herramientas de un SDK sin firma que dicen ser de Microsoft en sus datos de versión, y tres con una firma incrustada que Windows ya no reconoce (dos desinstaladores y una utilidad de línea de órdenes).

Lo que costaría subir el umbral de EMBER2024 (puntuaciones ya medidas en esta tanda):

| Umbral | Malware detectado por EMBER2024 | Sin firma marcados | System32 marcados |
|---|---|---|---|
| **0,63 (el actual)** | 98 | 12 | 0 |
| 0,75 | 97 | 8 | 0 |
| 0,80 | 95 | 6 | 0 |
| 0,85 | 88 | 3 | 0 |
| 0,90 | 83 | 1 | 0 |

**No se cambia el umbral:** quitar la mitad de estas falsas alarmas cuesta 3 muestras de malware, y el umbral se calibró con el conjunto de test de EMBER2024 (1 % de falsos positivos). Los programas sin firma son justo donde vive el malware.

**Dinámico.** Las 20 terminaron «ok» y el veredicto de fichero entero es «malicioso» en las 20. Solo con el dinámico, 1 de 20 con las reglas del hito 8, y **9 de 20** con `SUELTA-EJECUTABLE` y `RED-FICHADO` (rama `hito-6-capesolo`). Falsas alarmas de esas dos reglas, con 5 legítimos en la VM (los instaladores firmados de Python 3.12.10 y VC++ x64 y x86, notepad y whoami), cada uno con Noriben y con CAPEsolo: **0 de 10**, después de sacar `C:\Windows\Temp` de `SUELTA-EJECUTABLE` (con CAPEsolo, los tres instaladores salían sospechosos por dejar ahí su motor).

**CAPEsolo con las mismas 20 (12-11-2026).** Va sin red falsa: FakeNet-NG 3.5 le cortaba a su monitor la conexión local (127.0.0.1:9999), y sin desviar el tráfico FakeNet-NG se cae al arrancar (detalle en el README principal). 19 terminaron «ok» y una Vidar en error (CAPEsolo salió con código 1). Al compararlas con Noriben apareció un fallo de remAny, ya arreglado: como CAPEsolo no da la hora de cada proceso, lo que ETW vio hacer a la muestra no se le atribuía, y RedLine contactando con su servidor fichado no contaba. Las 20 se recalcularon desde lo que trajo la VM, sin volver a ejecutarlas.

| Solo con el dinámico (20) | Noriben (con red falsa) | CAPEsolo (sin red falsa) |
|---|---|---|
| Alarma («sospechoso») | 9 | 4 |
| RED-FICHADO | 6 | 3 |
| SUELTA-EJECUTABLE | 4 | 1 |
| Firmas propias de CAPEsolo (no cuentan) | — | 17 de 19 (0 de 5 legítimos) |

- **Por qué CAPEsolo ve menos:** sin red falsa no hay peticiones HTTP, y Vidar se queda en «visto en las listas» (RED-LISTAS) en vez de la URL exacta fichada; y la mayoría de las muestras casi no escriben ficheros con su monitor dentro.
- **Lo que aporta:** sus firmas. «Unpacker» (desempaqueta código) sale en 16 de 19, y en 4 reconoce la familia y saca su configuración (`cape_detected_threat`, `cape_extracted_config`). Contarlas en el veredicto queda para decidir: con solo 5 legítimos no hay base para medir sus falsas alarmas.
- **Legítimos con CAPEsolo, con la atribución arreglada:** 0 de 5 falsas alarmas.

**Firmas de CAPEsolo en el veredicto (12-11-2026, decidido por Calvo).** `CAPE-FAMILIA` («malicioso»: CAPE reconoce la familia y saca su configuración) y `CAPE-DESEMPAQUETA` (nota, la firma `Unpacker`). Con ellas, CAPEsolo por sí solo da la alarma en **8 de 20** (antes, 4). Para medir `Unpacker` con legítimos difíciles, los 18 sin firma que el estático marcaba pasaron por CAPEsolo en la VM: 15 «ok» y 3 en error.

| Con CAPEsolo | Malware (19) | Legítimos sin firma difíciles (15) | Legítimos sencillos (5) |
|---|---|---|---|
| `CAPE-FAMILIA` | 4 | 0 | 0 |
| `CAPE-DESEMPAQUETA` (`Unpacker`) | 16 | 2 (la misma herramienta de un SDK, x86 y x64) | 0 |
| `SUELTA-EJECUTABLE` | 1 | **3** (PyInstaller en `Temp\_MEI…\`, NSIS en `Temp\nsi….tmp\`) | 0 |

Los legítimos difíciles salen de solo 12 programas y el estático ya los daba como «sospechoso», así que su veredicto final no empeora.

**Mejoras del dinámico con esas medidas (12-11-2026, Calvo: «mejóralo, porque veo que detecta muy pocas cosas»).** Tres cambios, cada uno sacado de lo que hicieron las muestras que se escapaban:

1. `CAPE-DESEMPAQUETA` (`Unpacker`) pasa de nota a «sospechoso»: atrapa las muestras que no hacen nada visible (seguramente notan la VM), con 16 de 19 aciertos frente a 2 de 15 en legítimos difíciles.
2. `RED-TUNEL`, nueva («sospechoso»): servicios gratuitos de túnel y DNS dinámico (`*.portmap.host`, ngrok, DuckDNS, No-IP…). Las QuasarRAT llamaban a `portmap.host`, una 26 veces, y ninguna regla lo veía. 0 falsas alarmas.
3. `SUELTA-EJECUTABLE` deja fuera las carpetas donde se desempaquetan PyInstaller y NSIS: quita sus 3 falsas alarmas y ninguna muestra de malware soltaba ahí.

| Solo ejecutando la muestra (20) | Antes | Ahora |
|---|---|---|
| Noriben | 9 | **10** |
| CAPEsolo | 4 (8 con las firmas de familia) | **16** |
| Los dos («ambos») | 13 | **17** |
| Falsas alarmas en 25 ejecuciones de legítimos | 5 | **2** (la misma herramienta de un SDK, x86 y x64) |

Las 3 que se escapan no hacen nada visible en 60 s con ninguno de los dos motores. **Con 180 s (13-11-2026, permiso de Calvo: «Sí, pruébalas»), tampoco:**

- Una Vidar ni arranca. Es un ejecutable de 64 bits hecho en Go, pero Windows contesta «Access is denied» al lanzarlo y CAPEsolo sale con código 1, las dos veces. Es un fallo de ejecución de la muestra, no de detección.
- La otra Vidar y la AsyncRAT arrancan y se quedan quietas: 1 proceso, sin ficheros ni red, y la AsyncRAT solo toca claves de caché de Internet del registro. Es el comportamiento de malware evasivo, que nota la VM o espera más.

Las tres salen «malicioso» con el estático (MalwareBazaar y EMBER2024), así que remAny entero no las pierde. Para la memoria cuentan como el caso evasivo que pide el hito 7: lo que no se ve ejecutando lo cubre el estático.

**Cuando el dinámico no llega a ver la muestra (13-11-2026).** Repasando lo que trajo la VM de las 20 ejecuciones con Noriben, sin volver a ejecutar nada, en 5 el «sin indicios» del dinámico callaba algo, y el informe le apuntaba a la muestra cosas que no eran suyas:

| Qué pasaba (Noriben, 20 muestras) | Muestras | Antes | Ahora |
|---|---|---|---|
| La muestra no llegó a arrancar (Windows contesta «Access is denied») | 1 (Vidar) | acababa «ok» y «sin indicios», sin más | «No se pudo comprobar» dice que no se vio ningún proceso suyo |
| La muestra se cerró sola con un fallo, a los 25-56 s de arrancar | 4 (3 AsyncRAT y una QuasarRAT) | no se decía | «No se pudo comprobar» dice que se cerró con un fallo |
| El informe de errores de Windows (WerFault) contaba como la muestra | esas 4 | en las 3 AsyncRAT, 20 ficheros, 29 cambios en el registro y 2 hosts de Microsoft a su nombre; la guía de limpieza mandaba bloquear `watson.events.data.microsoft.com` y `ctldl.windowsupdate.com` | no cuenta: 0 ficheros, 0 cambios y ningún host |
| La guía de limpieza mandaba bloquear la IP de la red falsa (`192.0.2.123`) | 5 | sí | no |

- **Las tasas no cambian** (Noriben 10, CAPEsolo 16 y «ambos» 17 de 20; 2 falsas alarmas en 25 ejecuciones de legítimos): no son reglas nuevas, es el informe diciendo lo que no vio. La QuasarRAT que se cierra sigue saliendo «sospechoso» por el ejecutable que suelta antes.
- **Cómo se reconoce el fallo:** el proceso que se cierra lanza él mismo `WerFault.exe -u -p <su pid>`. Ese WerFault deja de contar como la muestra solo si es el de Windows y lleva el pid de su padre; cualquier otro `WerFault.exe` sigue siendo de la muestra, porque es un destino habitual para esconder código en otro proceso.
- **Las 3 AsyncRAT se cierran a los ~25 s sin haber tocado ni el disco ni la red.** Con CAPEsolo se cierran igual (a los 24-35 s), pero antes CAPEsolo reconoce la familia y las tres salen «malicioso» (`CAPE-FAMILIA`): para esas muestras, el motor que sirve es CAPEsolo.
- **Límite:** con CAPEsolo el fallo no se avisa todavía. ETW ve el WerFault, pero CAPEsolo no lo lista y ETW solo guarda el nombre del programa, no su orden.
- **Dynu en `RED-TUNEL` (15-11-2026).** La QuasarRAT que se cierra llamaba a `buildthework.theworkpc.com`, un nombre gratuito del DNS dinámico de Dynu, y `RED-TUNEL` no lo conocía. Se añaden `theworkpc.com`, `freeddns.org`, `mywire.org` y `ddnsfree.com`. Recalculado con `calcular`, sin ejecutar nada: la regla salta en esa muestra con Noriben y con «ambos», pero las tasas no cambian, porque ya salía «sospechoso» por el ejecutable que suelta; ahora el informe dice además a dónde llamaba.
- **Con «ambos» también se dice.** Al juntar los dos motores solo quedaba en «No se pudo comprobar» lo que los dos decían con la misma frase, y cada uno cuenta a su manera cómo le fue: la Vidar que no arranca daba «no se vio ningún proceso» con Noriben y «sin informe legible» con CAPEsolo, y juntos, un «sin indicios» sin ninguna de las dos. Ahora, si a ninguno de los motores le fue bien, se quedan las dos frases; si uno sí vio a la muestra, ninguna.

**Las cifras del dinámico salen de un comando (13-11-2026).** `evaluar_entero.py calcular` vuelve a sacar el informe de cada ejecución de lo que trajo la VM, con el código y las listas locales del momento y sin ejecutar nada (de 9 a 18 s medidos). Antes, «ambos» y las falsas alarmas se calculaban a mano, y los resultados guardados de los legítimos llevaban el veredicto del día en que se ejecutaron, anterior a los arreglos. Así, cambiar una regla o `dinamico.informe()` se mide con relanzarlo, y dos pasadas seguidas escriben el mismo fichero byte a byte. En `resultados-7.3-entero.json`:

| Solo con el dinámico (`resumen`) | Alarma | El veredicto avisa de que no la vio |
|---|---|---|
| `dinamico` (Noriben, 20) | 10 | 5 (1 sin ningún proceso y 4 cerradas con un fallo) |
| `dinamico_capesolo` (20) | 16 | 1 (la que acaba en error) |
| `dinamico_ambos` (20) | 17 | 1 (la Vidar que no arranca con ninguno) |
| `dinamico_legitimos` (25 «ok» y 3 en error) | 2 falsas alarmas (Noriben 0 de 5, CAPEsolo 2 de 20) | — |

Los hosts se contrastan con las listas locales que haya al calcular (`listas_locales`: las del 2026-10-26), así que `RED-FICHADO` puede moverse si se actualizan. De las 40 ejecuciones de malware, 39 se recalculan desde la VM; la que CAPEsolo dejó sin informe se queda como estaba. Los legítimos son los que ya se ejecutaron el 12-11-2026 (`LEGITIMOS_DINAMICO`, en `remany-datos\experimentos\`): `calcular` los lee, no los vuelve a ejecutar.

Límites: los legítimos sin firma lo son por su procedencia (instalados en el equipo de pruebas, Defender sin amenazas), no por una fuente externa, y salen de solo 12 programas. El malware son cuatro familias conocidas, no un conjunto evasivo. Se lanza con `evaluar_entero.py estatico --n 100 --sin-system32`, `anfitrion`, `sinfirma`, `dinamico` y `calcular`, que escribe `resultados-7.3-entero.json` (sin nombres ni huellas de los benignos: dirían qué hay instalado). El detalle de cada fichero, con rutas, está en `remany-datos\evaluacion-7.3\`.

## Malware evasivo: lo que EMBER2024 no ve (23-11-2026)

El conjunto evasivo que pide el hito 7. De las 2.747 muestras de malware de 2024-2026 que hay en `ember-entreno`, **136 puntúan por debajo de 0,63** con el modelo de remAny: EMBER2024 no las detecta. Se eligen puntuando las *features* que ya trae EMBER2024, sin abrir ninguna muestra (`evasivos-candidatos.json`); los zips se copian tal cual, cifrados. `evaluar_entero.py evasivos` pasa el estático entero de remAny (el mismo que `estatico`: Defender, firma, YARA, capa, DIE, EMBER2024 y las listas) en un Espacio aislado sin red, y `calcular-evasivos` cuenta qué capas las cogen **sin contar MalwareBazaar**, porque las muestras salen de allí y MB las tiene todas.

| | Muestras (las 136, con informe) |
|---|---|
| Veredicto con MalwareBazaar | 136 «malicioso» |
| **Alguna alarma sin MalwareBazaar** | **67 (49 %)**: 66 «sospechoso» y 1 «malicioso» |
| Sin indicios sin MalwareBazaar | 69 |

Por regla, sin MB: FIRMA (lleva firma, pero no es válida) 39, YARA 16, SUPLANTACION 15 y CERTIFICADO-MALWARE 1 (el único «malicioso»). Solas, sin otra regla: FIRMA 35, YARA 16 y SUPLANTACION 11. CIRCL-CONOCIDO sale en 1, pero es una nota, no una alarma. Mediana de 204 s por muestra (la más lenta, 707 s, casi todo capa).

Lo que dice: donde EMBER2024 falla, el resto del estático coge la mitad (49 %), sobre todo por la firma rota; la otra mitad solo la da MalwareBazaar (o el dinámico, que aquí no se midió). Por eso remAny no dice «limpio» por debajo del umbral de EMBER2024. Las 4 últimas no acabaron antes del tope de 10 h del Espacio aislado y se pasaron aparte el mismo día (ninguna dio alarma sin MB). Límites: no hay benignos en esta tanda (las falsas alarmas de FIRMA, YARA y SUPLANTACION se midieron arriba, en la opción 2); y «evasivo» aquí quiere decir «evade a EMBER2024», no a remAny entero. Resultado por muestra (huellas y reglas) en `resultados-evasivos.json`; los informes, en `remany-datos\evaluacion-7.3\entero\evasivos\`.

## Reglas propias para scripts (23-11-2026)

Un `.js` descargador de manual (`WScript.Shell` que lanza PowerShell oculto con `IEX ... DownloadString`) salía «sin indicios» en el estático: YARA Forge, Defender al escanear el fichero, capa y EMBER2024 no decían nada. Desde entonces remAny lleva sus propias reglas (`remany/scripts.yar`: descargar y ejecutar en PowerShell, PowerShell en base64, JScript o VBScript que descarga y ejecuta, herramientas de Windows que bajan algo, base64 que se carga en memoria), solo para lo que no es un ejecutable de Windows. Se midieron con un script de la sesión, fuera del repositorio:

| | Resultado |
|---|---|
| Muestras inofensivas fabricadas (.js, .vbs, .bat, .hta, .cmd, .ps1 y un .lnk simulado en memoria) | **9 de 9** |
| Scripts legítimos de este equipo (Windows, Program Files, AppData: 35.044 .js, 1.028 .ps1, 695 .psd1, 521 .lnk, 297 .psm1, 230 .bat, 198 .cmd, 135 .vbs, 3 .wsf) | **4 de 38.151** (0,01 %) |

Las 4 son el mismo fichero en cuatro versiones de nvm (`install_tools.bat`), que lleva la orden oficial de Chocolatey: `iex ((New-Object System.Net.WebClient).DownloadString('https://chocolatey.org/install.ps1'))`. Es exactamente lo que la regla describe (bajar un script de Internet y ejecutarlo), así que se deja: sale «sospechoso», nunca «malicioso». La primera versión de las reglas daba 24: los manifiestos de módulos de PowerShell, que listan juntos los nombres `Invoke-Expression` e `Invoke-WebRequest`, instaladores que descargan en una línea y ejecutan en otra (vcpkg, PowerShellGet) y la lista de palabras clave de un resaltador de sintaxis dentro de un `.js` de VS Code; por eso ahora la descarga y la ejecución tienen que ir en la misma orden, y las de JScript o VBScript exigen la llamada de verdad con su nombre de objeto.

Límites: las muestras de acierto son fabricadas, no malware real (no se ha bajado ningún script de MalwareBazaar); un script ofuscado (cadenas partidas, nombres de objeto construidos) no coincide, y para eso sigue estando el dinámico. Escribir el .lnk de prueba en el disco hizo saltar a Defender (`TrojanDownloader:PowerShell/Ploprolo.K`), así que se simula en memoria.

## Paquetes grandes y juegos (25-11-2026)

Desde el 2026-11-25 remAny no tiene topes de tamaño ni de número de ficheros (ver el README: «Paquetes grandes y juegos»). Medido con un juego instalado, Wallpaper
Engine (Steam, 5.664 ficheros, 1,5 GB), en este equipo y con un script de la sesión (`medir_carpeta.py`, fuera del repositorio):

| | Resultado |
|---|---|
| `remany identifica` (huellas, tipo y listas de cada fichero) | 194 s, **0 falsas alarmas** (antes del ajuste de la regla de extensión: 1.890) |
| Estático completo, sin red | 5664 ficheros en 52 min: 264 a fondo (40 min; el más lento, libcef.dll, 296 s) y 5400 de datos por su huella y YARA (12 min, 129 ms cada uno); 3 «sospechoso» (UnityEngine.UI.dll, dxcompiler.dll) |
| Lo mismo el 2026-11-27, con el código de ese día | 5664 ficheros en 35 min: 264 a fondo (29 min; libcef.dll, 230 s) y 5400 de datos (4 min, 46 ms cada uno); **los mismos 3 «sospechoso»**: los cambios del 26 y el 27 en cómo se mira un paquete (la regla de extensión de paquete, DIE solo en ejecutables) no añaden ninguna falsa alarma |

Las tres «sospechoso» son de SUPLANTACION: dos `dxcompiler.dll` (la versión dice Microsoft y lo firma Skutta Software, que lo redistribuye) y
`UnityEngine.UI.dll` (dice «Microsoft», el valor por defecto de .NET, y no lleva firma); se deja así. El banco con
malware real con temática de juegos (`evaluar_juegos.py`: 88 muestras de MalwareBazaar con las etiquetas crack, cheat, game, keygen, roblox, minecraft, steam...;
779 MB en zips cifrados) analiza cada muestra y la recompone de las dos maneras de la ventana. Abrir contenedores e instaladores escribe malware en claro, así que va en
el Espacio aislado (`remany-datos\pruebas\juegos-banco\lanzar.ps1`); el 2026-11-25 no se pudo correr: el Espacio aislado de este equipo no arrancaba (`wsb start`
fallaba con 0x80070103 incluso sin configuración). Se corrió el 2026-11-26, tras reiniciar: abajo.

## Banco de juegos con malware real (26-11-2026)

88 muestras de MalwareBazaar con etiquetas de juegos (56 exe, 15 jar, 10 zip, 2 dll, y un rar, un 7z, un sys, un pyc y un ps1), en el Espacio aislado sin red,
con `evaluar_juegos.py`: cada una se analiza (el estático sin capa) y se propone su recomposición con «Abrir el paquete», como la ventana, de las dos maneras: con
«Solo lo verificado» (lo de serie) y sin él (lo que se haría con un juego, para no perder sus datos). Todas son malware, así que lo que se quede sin verificar es lo
que el usuario se llevaría sin garantía.

**Detección.** 88 de 88 (87 maliciosas y 1 sospechosa), pero la lista de MalwareBazaar las reconoce por la huella y las muestras salen de allí: esa cifra es
circular. **Sin la lista, 53 de 88**: 49 de los 56 exe, las 2 dll y el sys, por EMBER2024 (51), YARA (3) o la extensión (2); **ningún mod de Minecraft** (0 de 15
jar) y 1 de los 10 zip. Defender no dice nada dentro del Espacio aislado: el «crack frente a troyano» (`DEFENDER-HERRAMIENTA`) se queda sin medir aquí.

**Recomposición, primera vuelta (sin los cambios de hoy).** Con «Solo lo verificado», 81 NO RECUPERABLE y 7 VERIFICADO, y en ninguna se queda nada sin firma:
lo que sale de las 7 son librerías legítimas firmadas que el malware lleva consigo (de Microsoft, Valve, Adobe, IObit, la Python Software Foundation, Unity). Sin
esa casilla, 55 NO RECUPERABLE, 3 VERIFICADO y **30 SIN VERIFICAR, y en 27 de esas 30 remAny solo quitaba el envoltorio y se quedaba todo lo de dentro, el malware
también**: ninguna pieza lo delataba por sí sola (en un mod de Minecraft el jar entero está en la lista; cada una de sus clases, no). «0 con evidencias» no
quería decir «sin malware». Tardó 122 min (mediana, 19 s por muestra; un jar de 9.003 clases, 35 min).

**Dos cambios por eso:**

1. **Un paquete con malware no devuelve su código sin firma** (README, «Recomponer», punto 7): si algo del paquete es malware según una evidencia fuerte, de
   lo que no está verificado solo se quedan los datos que no se ejecutan solos.
2. **Reglas YARA propias para clases de Java**, y YARA mirando por dentro de un zip o un jar (las clases, los scripts de Windows y los jar de dentro, hasta tres
   niveles: un modpack lleva sus mods en `overrides/mods/`). Para escribirlas se leyó, en el Espacio aislado y sin ejecutar nada, la tabla de constantes de las
   clases de los 25 jar y zip del banco (`remany-datos\pruebas\jar_cadenas.py`): las 10 muestras de SilentNet llevan el mismo cargador (una clase del mod que
   busca su propio jar, lo vuelve a lanzar como otro proceso y le pasa datos en base64), y al lado un recurso cifrado de nombre al azar (`assets/ylrwqhxv.cache`).
   Cinco reglas, cada una con una combinación que un programa legítimo no lleva junta en una misma clase: ese cargador, el robo de contraseñas del navegador, la
   sesión de Minecraft con un sitio a donde mandarla (un webhook, un bot de Telegram, una base de datos de terceros), un mod descargador y un espía con webhook.

**Falsas alarmas de las reglas de Java**: **0** en los 2.826 jar legítimos de este equipo, mirando por dentro 1.621.159 ficheros (22 min; menos de 1 ms cada
uno). Límite: ninguno de esos jar es un mod de Minecraft (son de los IDE de JetBrains, Autopsy, el SDK de Android y Gradle); falta medirlas con mods legítimos.

**Segunda vuelta, con los dos cambios** (el mismo banco, 132 min, sin errores):

| | Primera vuelta | Segunda vuelta |
|---|---|---|
| Detectadas sin la lista de MalwareBazaar | 53 de 88 | **64 de 88** |
| ... de ellas, mods de Minecraft (jar) | 0 de 15 | **10 de 15** (9 SilentNet por su cargador; 1 descargador) |
| Con «Solo lo verificado»: NO RECUPERABLE / VERIFICADO | 81 / 7 | 81 / 7 (igual: lo que sale, firmado por su fabricante) |
| Sin él: NO RECUPERABLE / SIN VERIFICAR / VERIFICADO | 55 / 30 / 3 | 59 / 26 / 3 |
| Sin él, **código sin verificar que se queda** | todo lo de dentro en 27 paquetes | **0 en las 88** |
| Sin él, ficheros sin verificar que se quedan | 17.008 (con el malware) | 3.026 (solo datos: texturas, textos, configuración) |
| Paquetes con «con_malware» | (no existía) | 87 de 88 (el otro sale solo por EMBER2024: NO RECUPERABLE igual) |

Lo que queda sin verificar en las 26 SIN VERIFICAR son ficheros que no se ejecutan solos y sin evidencias; en un juego falso de Ren'Py (ACRStealer), 1.673 de sus
2.937 ficheros.

**Tercera tanda de reglas** (lo que se escapaba, leído igual en el Espacio aislado): un modpack ladrón (StaCraft, dos muestras) lleva en una clase órdenes de
PowerShell para lanzarse oculto y bajar algo; un RAT lleva un webhook de Discord escrito en el código con su token, y llama a `PK11SDR_Decrypt`, la función de
Firefox que descifra las contraseñas guardadas. Tres reglas más (`remany_java_powershell_oculto`, `remany_java_webhook_escrito` y el descifrado de Firefox en la
del navegador), y la del espía ya no busca el «rickroll» sin los dos puntos (la librería legítima JDA lo cita). Medido otra vez: los 25 jar y zip del banco,
analizados en el Espacio aislado (209 s), **15 detectados sin la lista** (eran 11), y las 8 reglas de Java, **0 falsas alarmas** en los mismos 2.826 jar
legítimos. **En total, sin la lista: 67 de 88** (mods de Minecraft, **11 de 15**).

**Tercera vuelta, el banco entero con el código final** (131 min, sin errores; `remany-datos\pruebas\juegos-resultados-2026-11-26\resultados-v3.json`). La demo del mod
(`demo_mod.py`) enseñó que en un paquete con malware se quedaba su recurso cifrado (`assets/wsoezfax.tmp`): no se ejecuta solo, pero es la carga. Ahora también
sale lo que no es de ningún formato de datos conocido: la demo, pasada otra vez, en `evaluacion/demo-mod.txt` (de 19 ficheros se van 15, y se quedan el icono, la
licencia, `fabric.mod.json` y el manifiesto). Confirmado en las 88: **67 de 88 sin la lista** (jar, 11 de 15), los estados de la recomposición iguales
que en la segunda vuelta, 0 con evidencias y **0 piezas de código sin verificar**. Los ficheros sin verificar que se quedan bajan de 3.026 a **2.383** (el juego
falso de Ren'Py, de 1.673 a 1.592; dos mods grandes, de 353 a 92 y de 520 a 238).

Siguen sin detectarse sin la lista 4 jar y 6 zip: un ladrón de sesión que la manda a una base de datos de terceros (el token y el envío van en clases distintas) y
otros con su carga cifrada o en un recurso (sin cadenas que mirar). De esos, la recomposición se lleva igual el código, porque el paquete entero está en la lista.
Sin la lista y sin ninguna regla que salte, un paquete así saldría «sin indicios» y su recomposición lo dejaría como está: ese es el límite que queda, y para eso
está el dinámico.

### Lo que se escapaba: las 21 de 88 (26-11-2026, por la tarde)

Para ver qué capa podría coger las 21 que no salen sin la lista, se abrió cada una entera en el Espacio aislado (`remany-datos\pruebas\escapadas.py`: zip, rar, 7z
e instaladores, hasta tres niveles) y se pasó el estático de remAny por todo lo de dentro. A este equipo solo vuelven rasgos (tipo, EMBER2024, firma, YARA, DIE e
indicios de los scripts), nunca el contenido (`juegos-resultados-2026-11-26\escapadas.json`). Lo que salió:

- **Un zip dentro de otro iba como un fichero más.** Abiertos, dos tenían lo suyo a la vista: un keygen con dos ejecutables que EMBER2024 puntúa 1,00 y 0,99 (uno,
  con una regla de YARA Forge) y una «descarga de Steam» con un ejecutable sin firma que suplanta a otro y puntúa 0,85 (en los modpacks, el JavaScript «con otra extensión» era
  un fichero de error del propio `escapadas.py`, no de la muestra, y el PowerShell, el `MANIFEST.MF` de un jar, que el análisis no abre como paquete). Y no es solo cosa del banco: **un zip sin contraseña, el de un juego bajado de una web, se analizaba como un fichero
  suelto**, sin mirar sus ejecutables. Desde hoy el análisis lo abre como paquete: el zip entero (su huella, YARA) y cada fichero de dentro, en memoria; y un `.zip`
  de dentro, también, hasta tres niveles (`analisis._con_zips`; un jar, un documento o un zip con algo cifrado siguen yendo como un fichero).
- **Un `.ps1` que excluye una carpeta de Defender y baja algo** (`Add-MpPreference -ExclusionPath` e `irm`): ninguna regla lo cogía porque no lleva `iex`. Regla
  nueva, `remany_powershell_excluye_defender`.
- **Un juego hecho con cx_Freeze** lleva en `lib/library.zip` un `__main__windowsupdateservice.pyc` con la dirección de una página PHP en una IP y un puerto. Regla
  nueva, `remany_pyc_panel_por_ip` (sin las IP locales), y YARA mira ahora también los `.pyc` de dentro de un zip.
- **Cuatro ejecutables se quedan en EMBER2024 0,62**, justo debajo del umbral (0,63). El umbral no se toca: está medido con el test de EMBER2024, y bajarlo para que
  salgan estos sería ajustarlo al banco.
- **El resto no tiene nada estático que lo delate**: un .NET y ejecutables de LLVM o MinGW con EMBER2024 bajo, un rar con otro rar cifrado dentro con su propia
  contraseña, el `.pyc` suelto (lleva `subprocess`, `base64` y `ctypes`, como cualquier programa) y los mods de Java con la carga cifrada. Para eso, el dinámico.

**Falsas alarmas de las dos reglas nuevas: 0 en 141.365 scripts legítimos de este equipo** (64.526 `.py`, 38.827 `.pyc`, 34.903 `.js`, 1.029 `.ps1` y el resto, en
Windows, Program Files, AppData y los venvs; 32 min). Las muestras fabricadas, 11 de 11, y una página PHP en `127.0.0.1` no salta. Al medir por primera vez los
`.py` y `.pyc`, la regla antigua de descargar y ejecutar en PowerShell salta en 7 más: `hcli` y `huggingface_hub` llevan escrita su orden de instalación oficial
(`irm … | iex`), lo mismo que el `install_tools.bat` de nvm con Chocolatey. Se dejan: es lo que la regla describe, y sale «sospechoso», nunca «malicioso».

### Cuarta vuelta: el banco con lo de la tarde (26-11-2026, por la noche)

Las 88 con el zip sin contraseña abierto y las dos reglas nuevas (`resultados-v4.json` y `consola-juegos-v4.txt`, 164 min frente a 131: abrir los zips cuesta).
**Sin la lista, 73 de 88** (antes, 67). La recomposición, igual que en la tercera vuelta (con «Solo lo verificado», 81 NO RECUPERABLE y 7 VERIFICADO; sin ella,
26 SIN VERIFICAR, 59 NO RECUPERABLE y 3 VERIFICADO; código sin verificar, 0). De las 6 nuevas, 4 salen por la propia carga: el keygen (EMBER2024 y YARA en
`Keygen.exe` y `Patch.exe`), la «descarga de Steam» (un `SDL3.dll` sin firma que suplanta y EMBER2024), el juego de cx_Freeze (la regla del `.pyc`) y el `.ps1`
(la de Defender). Las otras 2, por ficheros legítimos, y al mirarlas aparecieron falsas alarmas que traía abrir los zips:

- **Los «._nombre» de un zip hecho en un Mac** (`__MACOSX/`, los metadatos de macOS): 100 «sospechoso» por la extensión en el juego de Ren'Py. Ya no cuentan
  (`identificacion.APPLEDOUBLE`: el nombre empieza por «._» y los bytes, por la firma de AppleDouble).
- **La configuración y los datos de un paquete del usuario**: un modpack pequeño (menos de 50 ficheros) seguía con el aviso de extensión estricto, el de una
  muestra suelta, y su `iris.properties` (INI) salía «sospechoso»; en los grandes, un `.txt` que es un CSV (la base de mandos de SDL de Ren'Py) también. Ahora lo de
  una carpeta o de un zip sin contraseña (también dentro del zip cifrado con que lo da MalwareBazaar) lleva el aviso de paquete, y CSV, TSV, JSON, YAML y TOML no
  engañan en un paquete (`identificacion.SOLO_DATOS`). Un ejecutable con `.txt` sigue saltando, y un fichero suelto, con el estricto.

Con eso, los 10 zip otra vez (`resultados-v4c-zips.json`, solo el análisis): **72 de 88 sin la lista**. El modpack ya no sale (lo único que saltaba era su
configuración), y el juego de Ren'Py sale solo por su `libpython3.9.dll`, sin firma y diciendo ser de la Python Software Foundation, como lo trae
Ren'Py: es la misma regla que en Wallpaper Engine, y se deja. **Contando solo lo que delata a la propia muestra, 71 de 88.** Siguen sin salir 16: 7 exe (EMBER2024
por debajo del umbral, cuatro a 0,62), 4 mods de Java con la carga cifrada, 2 zip, el rar con otro rar cifrado dentro, el 7z y el `.pyc` suelto.

**Un zip legítimo grande: el propio paquete de remAny** (171,9 MB, 16.248 ficheros con el `python312.zip` de dentro). `remany identifica`, en 388 s: **4
«sospechoso», 0,02 %**, todos texto que Magika confunde: la gramática de `lib2to3` (le parece Python) y tres datos de prueba de SciPy (le parecen un archivo de
NumPy y una base de proteínas). Se dejan: un `.txt` sí puede esconder un script que otro componente ejecuta. El estático completo de ese zip, con
`medir_carpeta.py` (un script de la sesión que apunta el tiempo y el veredicto de cada fichero, 27-11-2026): **12 «sospechoso» de 16.248, 0,07 %**, en unas 5,3 h
de trabajo (el PC se suspendió 10,5 h a mitad y ese rato no cuenta). Son los 4 de Magika; el propio zip, `update.py` e `install.py` de `ida_hcli` con sus dos `.pyc`
y su `METADATA` (`remany_descarga_y_ejecuta_powershell`: el actualizador de la herramienta de Hex-Rays baja su instalador de PowerShell y lo ejecuta, que es justo lo que
busca la regla); el `Python.Runtime.dll` de pythonnet (SUPLANTACION: dice ser «Python.Runtime» y no lleva firma, la misma regla que el `libpython3.9.dll` de Ren'Py); y
el `scripts.yar` de remAny, que coincidía con sus propias reglas porque lleva escritas las cadenas que buscan. Ese último ya no sale (commit `1dc3b00`: se salta el
fichero idéntico byte a byte, no uno que diga serlo), así que con el código de hoy son **11**. El tiempo es de capa: 308 ejecutables sin firma (267 `.pyd`, 33
`.dll`, 8 `.exe`) se llevan 289 de los 318 min, y 8 llegan a su tope de 600 s sin resultado (las openblas de NumPy y SciPy, `pydantic_core`, `lightgbm`,
`yara_x`...). Los 13.639 `.py` y `.pyc` van a 0,1 s cada uno desde que DIE, que no saca nada de ellos, solo mira los ejecutables de un paquete grande (commits
`03231d3` y `06110d4`; antes, 1,05 s cada uno).

### Quinta vuelta: el dinámico de los 7 exe que se escapaban (27-11-2026, con permiso de Calvo para esta tanda)

Los 7 ejecutables que el estático dejaba «sin indicios», cada uno con `remany dinamico <zip> --clave infected --sin-red`: un Espacio aislado nuevo por muestra, sin
red, 60 s (lo que trae remAny por defecto, lo mismo que vería un usuario). El zip cifrado entra tal cual y se abre dentro; el anfitrión no lo descomprime.

- **Primera pasada: 2 de 7 «sospechoso»**, y otros 3 con «0 procesos de la muestra» aunque el informe completo de Noriben sí los veía arrancar y soltar ficheros.
  **Era un fallo de remAny**: Procmon apunta el CreateProcess de la muestra unos milisegundos antes o después que su arranque en ETW (medido: de 4 ms antes a 82 ms
  después), y cuando lo apuntaba antes la raíz caía en la instancia anterior de su pid y nada de lo que hacía contaba. Arreglado en `90a5f91`: la raíz es el
  arranque de ETW más cercano (a menos de 1 s, con `bisect` para que un informe hostil no lo vuelva cuadrático; test con el caso). Los informes se recalculan desde
  lo que trajo el Espacio aislado, sin volver a ejecutar nada.
- **Con el arreglo: 4 de 7 «sospechoso»** (SUELTA-EJECUTABLE). Tres de 615.936 bytes, de la misma familia, sueltan un zip en `%LocalAppData%\Temp\SteamApp`, lo
  abren con PowerShell y dejan DLL; el de 88 MB es una aplicación Electron que se instala en `%LocalAppData%\Temp` como `Launcher.exe` (200 procesos y 549 ficheros
  suyos) y lista los procesos una y otra vez con `tasklist`.
- **2 son DLL con extensión .exe** (la cabecera lo dice: característica `0x2000`, mirada dentro del Espacio aislado con `pe_tipo.py`): una dice ser
  `Qt5Widgets.dll` y otra, .NET, `UnityPlayer.dll`. Windows no las lanza como programa (las carga otro, el juego legítimo junto al que van), así que el dinámico
  no ve ningún proceso y lo dice: «no se vio ningún proceso de la muestra».
- **1 (9,7 KB, de consola) arranca y en 60 s sin red no hace nada visible.**

Así, de los 88 del banco, **76 con el estático y el dinámico de esos 7** (el resto de los que se escapan, 4 jar, 2 zip, el rar, el 7z y el `.pyc`, no se ha
ejecutado). La evaluación dinámica anterior (`evaluar_entero.py calcular`, 20 muestras en la VM con Noriben y CAPEsolo, y 25 legítimos) da las mismas cifras con y sin el
arreglo, y ninguna falsa alarma nueva.
