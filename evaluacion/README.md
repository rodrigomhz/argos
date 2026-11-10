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

### Malware reciente (04-11-2026)

Para no medir solo familias conocidas, `calibrar_vt_recientes.py` pide a MalwareBazaar las 100 últimas recepciones (`get_recent`, `selector=100`) y se queda con los **28 ejecutables** (`file_type == exe`); no baja ningún fichero. Pregunta sus huellas a VirusTotal con la misma caché y el mismo ritmo que `calibrar_vt.py`.

| Grupo | Motores que lo detectan |
|---|---|
| Ejecutables recientes (28) | de 17 a 55; mediana 48 |

- **Por debajo de 5 motores: 0 de 28. Por debajo de 2: 0 de 28.** Todos tienen VirusTotal con datos; los 28 superan de sobra `VT_MALICIOSO` (5).
- **No se cambia el umbral:** con esta muestra reciente no aparece el caso que buscábamos; `VT_MALICIOSO` sigue en 5 y `VT-SOSPECHOSO` en 2. La decisión de bajarlo queda pendiente de una muestra más amplia o de otro momento.
- **Límite:** son las últimas 100 recepciones, no una muestra aleatoria ni familias seleccionadas; y solo hay 28 ejecutables. El detalle, con las huellas y sus cuentas, está en `calibracion-vt.json` (`recientes`).
