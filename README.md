<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-oscuro.svg">
    <img src="docs/logo-claro.svg" alt="Logo de remAny" width="96">
  </picture>
</p>

<h1 align="center">remAny</h1>

<p align="center">
  <b>Analizador de malware para Windows que explica su veredicto y saca una copia limpia.</b><br>
  Local, en español, y sin que la muestra salga de tu equipo.
</p>

<p align="center">
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="Windows 10 y 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?logo=windows&logoColor=white">
  <img alt="31 suites de tests" src="https://img.shields.io/badge/tests-31%2F31-2ea44f">
  <img alt="Muestras que salen de tu equipo: ninguna" src="https://img.shields.io/badge/muestras%20que%20salen-ninguna-6f42c1">
</p>

<p align="center">
  <img src="docs/img/veredicto.png" alt="remAny con AZORult real: veredicto MALICIOSO con cuatro reglas, cada una con su prueba" width="820">
</p>

## Qué hace

Le das un fichero (un `.exe`, un documento, un zip, la carpeta de un juego) y remAny:

1. **Lo identifica**: huellas, tipo real con Magika (avisa si la extensión engaña) y listas de malware conocido.
2. **Lo mira por dentro sin ejecutarlo**: firma, Microsoft Defender, más de 5.000 reglas YARA, capa (MITRE ATT&CK), Detect It Easy y el modelo EMBER2024.
3. **Lo ejecuta en una máquina aislada** (Espacio aislado de Windows o una VM de VMware que monta solo) y apunta qué procesos lanza, qué ficheros suelta y con quién intenta hablar.
4. **Da un veredicto que se puede auditar**: malicioso, sospechoso o sin indicios, con la prueba de cada regla y lo que no se pudo comprobar. Lo deciden reglas fijas, nunca una IA.
5. **Saca una copia sin lo malicioso** («Recomponer»): quita macros y JavaScript de documentos, recorta lo pegado a un ejecutable firmado y, de un paquete con malware, se queda solo con lo verificado por su fabricante.

| Mapa de conexiones | Recomponer | ¿Es un enlace? |
|---|---|---|
| ![Mapa de conexiones de AZORult: la muestra, el proceso que lanzó y el servidor con el que intentó hablar](docs/img/mapa-conexiones.png) | ![Recompuesto sin malware: se queda Git for Windows firmado, se va el lanzador](docs/img/recompuesto.png) | ![Un dominio de ClearFake: MALICIOSO, con lo que dice cada servicio](docs/img/enlace.png) |

## Instalar (sin instalar nada)

1. Descarga `remAny-1.0.1.zip` de la [última release](../../releases/latest) y descomprímelo.
2. Doble clic en **`remany-ventana.cmd`**. Si Windows avisa de que no puede comprobar quién lo publica, pulsa «Ejecutar» (es un lanzador de texto; dentro va el Python oficial, firmado).
3. La primera vez, pulsa **«Actualizar»**: baja las reglas, las listas, las herramientas y el modelo a `%USERPROFILE%\remany-datos\` (necesita red una vez).

Para el análisis dinámico hace falta **Windows 11 Pro, Enterprise o Education con el «Espacio aislado de Windows» activado** (o VMware Workstation). Sin eso, remAny hace todo lo demás y dice que el dinámico no se ejecutó.

Opcional: claves gratuitas de [abuse.ch](https://auth.abuse.ch/) y [VirusTotal](https://www.virustotal.com/) para consultar la huella en línea (`setx REMANY_ABUSECH_KEY tu-clave` y `setx REMANY_VT_KEY tu-clave`). Solo sale la huella, nunca el fichero.

## Usar

**La ventana:** arrastra un fichero o una carpeta, escribe la contraseña si es un zip cifrado y pulsa «Analizar». La pestaña «Recomponer» propone la copia limpia.

**La terminal** (`remany.cmd` del paquete, con las mismas órdenes):

```
remany.cmd identifica fichero.exe
remany.cmd estatico muestra.zip --clave infected
remany.cmd dinamico muestra.zip --clave infected
remany.cmd recompone descarga.zip --clave infected --abrir --solo-verificados
remany.cmd indicador dominio-sospechoso.com
```

`--sin-red` hace cualquier orden sin conexión.

**Con una IA (MCP):** remAny se puede conectar a un agente como Claude Code. Le da las herramientas `identifica`, `estatico` y `recomposicion` y unas directrices de análisis: el veredicto es de remAny, lo que viene de la muestra es dato no fiable y la IA no escribe ni ejecuta nada.

```
claude mcp add --scope local remany -- cmd.exe /d /c C:\ruta\remAny\remany.cmd mcp
```

## Cómo funciona

```mermaid
flowchart LR
    M([Fichero, carpeta o zip]) --> I[Identificación<br/>huellas · Magika · listas]
    I --> E[Estático<br/>firma · Defender · YARA · capa · DIE · EMBER2024]
    E --> D[Dinámico<br/>Espacio aislado o VM · Noriben · ETW]
    I -. solo la huella .-> L[(VirusTotal · MalwareBazaar · CIRCL)]
    E --> R{{Veredicto con reglas}}
    D --> R
    R --> O[Informe · mapa de conexiones · guía de limpieza]
    R --> C[Recomponer: copia sin lo malicioso]
```

## Resultados medidos

| Prueba | Resultado |
|---|---|
| Malware real de 2026 (100 ejecutables, 4 familias) | sin contar MalwareBazaar, 98 de 100 |
| Juegos, cracks y mods falsos con malware real (88) | 72 de 88 solo con el estático; 76 con el dinámico |
| Recomposición de ejecutables troyanizados (330, malware real) | 330 de 330 |
| Falsas alarmas: 161 programas legítimos | 0 |
| Falsas alarmas: Wallpaper Engine (5.664 ficheros) y el propio paquete de remAny (16.248) | 3 y 11, cada una con su motivo |

El método y los límites de cada cifra, en [`evaluacion/README.md`](evaluacion/README.md).

## Límites

- «Sin indicios» no es «seguro»: una muestra nueva, o una que note que la miran, puede salir limpia.
- Lo que solo actúa dentro de otro programa (un mod de Minecraft, una DLL que carga un juego) o va cifrado con una contraseña que no se conoce no se ve en el dinámico.
- Un malware firmado con un certificado válido sale verificado sin red; con red lo paran las listas.

## Para desarrollar

```
python -m venv %USERPROFILE%\venvs\argos
%USERPROFILE%\venvs\argos\Scripts\pip install -e .
%USERPROFILE%\venvs\argos\Scripts\remany actualiza
```

Los tests son scripts sueltos: `python tests\test_<nombre>.py` (cada uno acaba en `OK`). `python empaquetar.py` hace el paquete y `python empaquetar.py --probar` lo prueba en un Espacio aislado limpio.

**Toda la documentación** (cada regla del veredicto, la recomposición, la VM, el MCP, paquetes grandes, decisiones de diseño): [`docs/detalle.md`](docs/detalle.md).

---

*Proyecto de la asignatura Proyectos de Ciberseguridad (U-tad, 2026-27). Antes se llamaba Argos.*
