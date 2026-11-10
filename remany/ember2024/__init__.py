"""El extractor de rasgos de EMBER2024, copiado sin cambios para no depender del paquete thrember entero.

Origen: https://github.com/FutureComputing4AI/EMBER2024, commit 0ef753e81d98bf209f71b03cd331dfc190b5b54d (2025-08-22), ficheros
thrember/features.py y thrember/pefile_warnings.txt, con licencia Apache-2.0 (en LICENSE, junto a este fichero). remAny solo usa
PEFeatureExtractor para puntuar con el modelo; thrember arrastraba además polars, matplotlib, huggingface_hub y tqdm, que solo sirven
para entrenar o bajar el conjunto de datos (unos 260 MB del paquete). Medido el 2026-11-05: los mismos vectores y la misma puntuación en
250 ejecutables de System32, y el import, de 4,7 s con thrember a 3,4 s con esta copia (procesos limpios).
"""
from remany.ember2024.features import PEFeatureExtractor

__all__ = ["PEFeatureExtractor"]
