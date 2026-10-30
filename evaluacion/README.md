# Evaluación: el umbral de EMBER2024 (hito 7, paso 7.2)

`calibrar_ember.py` mide con el test de EMBER2024 desde qué puntuación el modelo de remAny acierta o se equivoca. Resultado: **0,63**, que es `veredicto.EMBER_UMBRAL` (la regla `EMBER-ALTO`, «sospechoso»). `calibracion.json` (45 KB) guarda todo lo medido.

## Cómo se lanza

Hace falta el entorno de remAny (thrember, LightGBM, scikit-learn y NumPy) y el modelo (`remany actualiza`; el script comprueba que su SHA-256 es el de `remany/ember.py`). El script escribe `datos/`, `parciales/`, `hf-cache/` y `calibracion.json` **junto a sí mismo**: cópialo a una carpeta de trabajo fuera del repositorio (y fuera de Nextcloud) con unos 25 GB libres, y lánzalo allí.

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
