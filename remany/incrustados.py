"""Los ejecutables de Windows (PE) que un ejecutable lleva dentro a la vista, sin cifrar ni comprimir: en un recurso, en una sección o pegados detrás;
y los que lleva en base64 (codificados), como texto o como cadena de .NET (UTF-16), que es como los guardan muchos «binders» hechos en .NET; y, en un
programa .NET, los que lleva en base64 cifrados con RC4 o XOR con una clave que es otra de sus cadenas (cifrados).

Un «lanzador» que suelta otros programas (un instalador casero, un programa legítimo al que le han pegado otro) los suele llevar así. Encontrarlos permite
medir cada uno por separado (su firma, su huella en las listas) y quedarse solo con los que firmó su fabricante. No se ejecuta nada: es leer bytes.
"""
import base64
import binascii
import re

import pefile

MAQUINAS = {0x14C, 0x8664, 0xAA64, 0x1C0, 0x1C4}  # x86, x64, ARM64 y los dos ARM de 32 bits
TOPE = 500  # ejecutables de dentro que se listan: un instalador de verdad lleva decenas
RECURSOS = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]
# Un PE en base64 empieza por «TV» (de «MZ») y una de estas letras según el byte que sigue; 200 caracteres son 150 bytes: menos no es un PE entero
BASE64 = re.compile(rb"TV[opqr][A-Za-z0-9+/]{200,}={0,2}")
# En UTF-16 va una clase de caracteres y no «(?:[A-Za-z0-9+/]\x00){200,}»: un grupo repetido le cuesta a `re` memoria por cada vuelta (medido el
# 2026-11-20: 76 MB de texto, 4,9 GB de pico y MemoryError en el Espacio aislado; con la clase, 160 MB y 0,2 s). codificados() corta donde deja de ser UTF-16
BASE64_UTF16 = re.compile(rb"T\x00V\x00[opqr]\x00[A-Za-z0-9+/=\x00]{400,}")
# Una carga cifrada en una cadena de .NET: base64 de 200 caracteres o más, con una etiqueta corta delante o no («rc4:...», medido en un MarsStealer)
CARGA = re.compile(r"(?:(\w{1,8})[:|])?([A-Za-z0-9+/]{200,}={0,2})", re.A)
# ponytail: claves que se prueban como mucho (las cadenas cortas del programa); un binder con más cadenas no se mira entero
TOPE_CLAVES = 4000
# Las recetas con clave derivada del binder del MarsStealer del lote («CryptorStub», leídas de su IL el 2026-11-22, sin ejecutarlo): la carga lleva delante
# «aes:», «des:», «rc2:», «rfc:», «rc4:» o «xor:»; la clave es UTF-8 de otra cadena y la sal, una cadena fija del programa. Las vueltas de PBKDF2 están en su
# código, no en sus cadenas: por eso son recetas conocidas y no se adivinan. Cada derivación de aes cuesta ~116 ms (medido): hay un tope de tiempo por fichero
SAL = re.compile(r"[A-Za-z0-9]{8,64}")
RECETAS = ("aes", "des", "rc2", "rfc")
CLAVES_CERCANAS = 12  # para las recetas caras, solo las cadenas más cercanas a la carga (el binder pone la clave junto a ella)
TOPE_SEGUNDOS_RECETAS = 15  # ponytail: a ojo; un .NET legítimo con base64 largos en sus cadenas tarda como mucho esto de más


def _numero(datos, pos, bytes_):
    return int.from_bytes(datos[pos:pos + bytes_], "little")


def _fin(datos, inicio, limite):
    """Dónde acaba el PE que empieza en `inicio` (posición en `datos`), sin pasar de `limite`; None si ahí no empieza un PE entero.

    Acaba donde acaba su última sección o, si lleva firma incrustada, su tabla de certificados (que va al final y deja dentro lo que haya entre medias).
    """
    cabecera = inicio + _numero(datos, inicio + 0x3C, 4)
    if not inicio + 0x40 <= cabecera <= inicio + 0x1000 or datos[cabecera:cabecera + 4] != b"PE\0\0":
        return None
    secciones, opcional = _numero(datos, cabecera + 6, 2), cabecera + 24
    directorios = {0x10B: 96, 0x20B: 112}.get(_numero(datos, opcional, 2))  # PE32 y PE32+: dónde empieza la tabla de directorios de datos
    if _numero(datos, cabecera + 4, 2) not in MAQUINAS or not 1 <= secciones <= 96 or directorios is None:
        return None
    tabla = opcional + _numero(datos, cabecera + 20, 2)
    fin = tabla + 40 * secciones
    if fin > limite:
        return None
    for i in range(secciones):
        puntero, largo = _numero(datos, tabla + 40 * i + 20, 4), _numero(datos, tabla + 40 * i + 16, 4)
        if puntero and largo:
            fin = max(fin, inicio + puntero + largo)
    if _numero(datos, opcional + directorios - 4, 4) > 4:  # hay entrada de seguridad: su «dirección» es una posición en el fichero
        certificados, largo = _numero(datos, opcional + directorios + 32, 4), _numero(datos, opcional + directorios + 36, 4)
        if certificados and largo:
            # Donde dice que está su firma tiene que empezar un certificado (largo, revisión 1.0 o 2.0, tipo): si no, la cabecera es de un fichero cortado
            # y lo que sigue son bytes de otro
            tabla_firma = inicio + certificados
            if not 8 <= _numero(datos, tabla_firma, 4) <= largo or _numero(datos, tabla_firma + 4, 2) not in (0x100, 0x200) or not 1 <= _numero(datos, tabla_firma + 6, 2) <= 4:
                return None
            fin = max(fin, tabla_firma + largo)
    return fin if fin <= limite else None  # si pide más bytes de los que hay, está cortado o no era un PE


def _recursos(pe):
    """{posición en el fichero: tamaño} de cada recurso del PE; {} si no tiene o no se pueden leer."""
    hojas = {}

    def recorrer(directorio, nivel):
        for entrada in directorio.entries:
            if hasattr(entrada, "directory") and nivel < 3:
                recorrer(entrada.directory, nivel + 1)
            elif hasattr(entrada, "data"):
                try:
                    hojas[pe.get_offset_from_rva(entrada.data.struct.OffsetToData)] = entrada.data.struct.Size
                except pefile.PEFormatError:  # un recurso que apunta fuera del fichero: no es de nadie
                    pass

    try:
        pe.parse_data_directories(directories=[RECURSOS])
        recorrer(pe.DIRECTORY_ENTRY_RESOURCE, 1)
    except (AttributeError, pefile.PEFormatError):  # sin recursos, o con una tabla que pefile no sabe leer: lo ya anotado vale
        pass
    return hojas


def _extension(datos, pos):
    cabecera = pos + _numero(datos, pos + 0x3C, 4)
    subsistema = _numero(datos, cabecera + 24 + 68, 2)  # 1: controlador del núcleo; del 10 al 13: programa de arranque (UEFI)
    return "dll" if _numero(datos, cabecera + 22, 2) & 0x2000 else "sys" if subsistema == 1 else "efi" if 10 <= subsistema <= 13 else "exe"


def buscar(datos):
    """[(nombre, inicio, fin)] de los ejecutables que `datos` (un PE) lleva dentro a la vista, en el orden en que están; [] si no es un PE o no lleva ninguno.

    El nombre dice dónde está y en qué posición: «recurso-0x0001a400.exe», «seccion-0x00005000.dll» o «pegado-0x0007e000.exe» (detrás de la última sección).
    Los que van dentro de otro de los encontrados no salen: se ven al abrir ese.
    """
    try:
        pe = pefile.PE(data=datos, fast_load=True)
        recursos = _recursos(pe)
        detras = max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections if s.SizeOfRawData), default=0)
    except pefile.PEFormatError:
        # Lo de delante empieza por «MZ» pero no es un PE válido (2026-11-22: una muestra con e_lfanew roto delante de un programa legítimo en un binder):
        # se siguen buscando los que lleve pegados; sin recursos ni secciones, todo lo que aparezca va «pegado»
        if datos[:2] != b"MZ":
            return []
        recursos, detras = {}, 0
    encontrados, pos = [], 1  # desde 1: en 0 está el propio fichero
    while len(encontrados) < TOPE and (pos := datos.find(b"MZ", pos)) != -1:
        # Un recurso dice su tamaño exacto (el fichero tal como se guardó, con lo que lleve pegado); en otro sitio, hasta donde dicen sus cabeceras
        # ponytail: fuera de un recurso, un ejecutable sin firma que lleve datos pegados detrás sale sin ellos; mejorar: reconocer el formato de lo pegado
        limite = pos + recursos[pos] if pos in recursos else len(datos)
        fin = _fin(datos, pos, limite)
        if fin is None:
            pos += 2
            continue
        if pos in recursos:
            lugar, fin = "recurso", limite
        else:
            lugar = "pegado" if pos >= detras else "seccion"
        encontrados.append((f"{lugar}-0x{pos:08x}.{_extension(datos, pos)}", pos, fin))
        pos = fin
    return encontrados


def _cadenas_net(datos):
    """Las cadenas del monton #US de un programa .NET (las de «ldstr»), en orden; [] si no es .NET. Se lee la raíz de los metadatos («BSJB») a mano."""
    # De TODAS las raíces, no solo la primera: un binder que va detrás de otro programa .NET (o lleva uno dentro) tiene la suya más adelante
    # (2026-11-20: 3 casos del banco con un stub .NET daban «no se ve ningún ejecutable dentro» por leer solo los metadatos del stub)
    cadenas, raiz = [], datos.find(b"BSJB")
    while raiz != -1:
        try:
            pos = raiz + 16 + _numero(datos, raiz + 12, 4)  # tras la versión: 2 bytes de marcas y 2 con cuántos flujos hay
            cuantos, pos = _numero(datos, pos + 2, 2), pos + 4
            for _ in range(min(cuantos, 8)):  # unos metadatos de verdad llevan 5 o 6 flujos: un número mayor es basura que se parece a «BSJB»
                desde, tamano = _numero(datos, pos, 4), _numero(datos, pos + 4, 4)
                nombre = datos[pos + 8:datos.index(b"\x00", pos + 8)]
                pos += 8 + (len(nombre) // 4 + 1) * 4
                if nombre == b"#US":
                    cadenas += _blobs(datos[raiz + desde:raiz + desde + tamano])
                    break
        except ValueError:
            pass
        raiz = datos.find(b"BSJB", raiz + 4)
    return cadenas


def _blobs(monton):
    """Las cadenas de un monton #US: cada una es su largo (comprimido, ECMA-335 II.24.2.4), el texto en UTF-16 y un byte de marca al final."""
    cadenas, pos = [], 1
    while pos < len(monton):
        b = monton[pos]
        if b & 0x80 == 0:
            largo, pos = b, pos + 1
        elif b & 0xC0 == 0x80:
            largo, pos = ((b & 0x3F) << 8) | monton[pos + 1], pos + 2
        else:
            largo, pos = int.from_bytes(monton[pos:pos + 4], "big") & 0x1FFFFFFF, pos + 4
        if largo > 1:
            cadenas.append(monton[pos:pos + largo - 1].decode("utf-16-le", "replace"))
        pos += largo
    return cadenas


def _rc4(clave, datos):
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + clave[i % len(clave)]) & 255
        s[i], s[j] = s[j], s[i]
    salida, i, j = bytearray(len(datos)), 0, 0
    for n, byte in enumerate(datos):
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        salida[n] = byte ^ s[(s[i] + s[j]) & 255]
    return bytes(salida)


def _xor(clave, datos):
    return bytes(b ^ clave[n % len(clave)] for n, b in enumerate(datos))


def _recetas(cifrado, cadenas, n, limite, receta):
    """(receta, bytes en claro) si la receta (aes, rc2, rfc o des: la que nombra la etiqueta de la carga) descifra `cifrado` (la cadena n) a un PE entero;
    None si no, o si se acaba el tiempo."""
    import hashlib
    import time

    from Cryptodome.Cipher import AES, ARC2, DES3

    def primero_mz(descifrador, bloque):
        return descifrador().decrypt(cifrado[:bloque])[:2] == b"MZ"

    cercanas = sorted((abs(i - n), c) for i, c in enumerate(cadenas) if i != n and 0 < len(c) <= 256)
    claves = list(dict.fromkeys(c.encode("utf-8", "surrogatepass") for _, c in cercanas[:CLAVES_CERCANAS]))
    sales = list(dict.fromkeys(c.encode() for c in cadenas if SAL.fullmatch(c)))
    for clave in claves if receta == "des" else ():  # des: 3DES-ECB con la MD5 de la clave
        k = hashlib.md5(clave).digest()
        try:
            if len(cifrado) % 8 == 0 and primero_mz(lambda: DES3.new(k, DES3.MODE_ECB), 8):
                claro = DES3.new(k, DES3.MODE_ECB).decrypt(cifrado)
                fin = _fin(claro, 0, len(claro))
                if fin:
                    return "des", claro[:fin]
        except ValueError:  # una clave que 3DES no admite (las dos mitades iguales)
            pass
    for metodo, vueltas, largo, crear in (
            ("rc2", 1000, 24, lambda d: ARC2.new(d[:16], ARC2.MODE_CBC, iv=d[16:24], effective_keylen=128)),
            ("rfc", 1000, 48, lambda d: AES.new(d[:32], AES.MODE_CBC, iv=d[32:48])),
            ("aes", 32768, 48, lambda d: AES.new(d[:32], AES.MODE_CBC, iv=d[32:48]))):
        if metodo != receta:
            continue
        for clave in claves:
            for sal in sales:
                if time.monotonic() > limite:
                    return None
                # rfc: la contraseña es la cadena fija y la sal, la clave (Rfc2898DeriveBytes(cadena, clave)); aes y rc2, al revés
                contrasena, salt = (sal, clave) if metodo == "rfc" else (clave, sal)
                if len(salt) < 8:  # .NET no admite una sal de menos de 8 bytes
                    continue
                derivada = hashlib.pbkdf2_hmac("sha1", contrasena, salt, vueltas, largo)
                bloque = 8 if metodo == "rc2" else 16
                if len(cifrado) % bloque == 0 and primero_mz(lambda: crear(derivada), bloque):
                    claro = crear(derivada).decrypt(cifrado)
                    fin = _fin(claro, 0, len(claro))
                    if fin:
                        return metodo, claro[:fin]
    return None


def cifrados(datos):
    """[(nombre, bytes)] de los ejecutables que un programa .NET lleva en una de sus cadenas, en base64 y cifrados con RC4 o XOR, cuando la clave es otra de
    sus cadenas (en UTF-8 o UTF-16): así los guardan binders como el de un MarsStealer (2026-11-20: «rc4:» + base64, y la clave, una cadena en chino).

    No se lee el código del programa: se prueba cada cadena corta como clave contra cada carga, y solo cuenta lo que, descifrado, es un PE entero. Si ni RC4
    ni XOR la abren, se prueban las recetas con clave derivada de ese binder (_recetas: aes, rc2, rfc y des), con un tope de tiempo. El nombre dice el método
    y la posición de la carga entre las cadenas.
    """
    cadenas = _cadenas_net(datos)
    claves = list(dict.fromkeys(c.encode(cod, "surrogatepass") for c in cadenas if 0 < len(c) <= 256 for cod in ("utf-8", "utf-16-le")))[:TOPE_CLAVES]
    encontrados = []
    import time

    limite = time.monotonic() + TOPE_SEGUNDOS_RECETAS
    for n, cadena in enumerate(cadenas):
        carga = CARGA.fullmatch(cadena) if len(cadena) >= 200 else None
        if not carga or len(encontrados) >= TOPE:
            continue
        etiqueta, texto = (carga.group(1) or "").lower(), carga.group(2)
        try:
            cifrado = base64.b64decode(texto + "=" * (-len(texto) % 4))
        except binascii.Error:
            continue
        if cifrado[:2] == b"MZ":  # en claro: lo cuenta codificados()
            continue
        for clave in claves:
            for metodo, descifrar in (("rc4", _rc4), ("xor", _xor)):
                if descifrar(clave, cifrado[:2]) != b"MZ":
                    continue
                claro = descifrar(clave, cifrado)
                fin = _fin(claro, 0, len(claro))
                if fin:
                    encontrados.append((f"{metodo}-cadena{n}.{_extension(claro, 0)}", claro[:fin]))
                    break
            else:
                continue
            break
        else:  # ni RC4 ni XOR: la receta con clave derivada que nombre la etiqueta (sin etiqueta de esas, ninguna: probarlas todas cuesta ~15 s por fichero)
            hallado = _recetas(cifrado, cadenas, n, limite, etiqueta) if etiqueta in RECETAS else None
            if hallado:
                metodo, claro = hallado
                encontrados.append((f"{metodo}-cadena{n}.{_extension(claro, 0)}", claro))
    return encontrados


def codificados(datos):
    """[(nombre, bytes)] de los ejecutables que `datos` lleva en base64, como texto (ASCII) o como cadena UTF-16 (las cadenas de un programa .NET), en el orden
    en que están. El nombre dice la posición del texto: «base64-0x00012345.exe». Solo cuenta lo que, ya decodificado, es un PE entero (se corta donde él acaba).
    """
    encontrados = []
    for patron, paso in ((BASE64, 1), (BASE64_UTF16, 2)):
        for trozo in patron.finditer(datos):
            if len(encontrados) >= TOPE:
                return encontrados
            texto = trozo.group()
            if paso == 2:  # la clase deja pasar ceros en cualquier sitio: el texto acaba donde deja de ser «letra, cero»
                pares, impares = texto[0::2], texto[1::2]
                fin_texto = pares.find(b"\x00")
                texto = pares[:min(fin_texto if fin_texto != -1 else len(pares), len(impares) - len(impares.lstrip(b"\x00")))]
                texto = re.match(rb"[A-Za-z0-9+/]*={0,2}", texto).group()
            try:
                decodificado = base64.b64decode(texto + b"=" * (-len(texto) % 4))
            except binascii.Error:
                continue
            fin = _fin(decodificado, 0, len(decodificado)) if decodificado[:2] == b"MZ" else None
            if fin:
                encontrados.append((f"base64-0x{trozo.start():08x}.{_extension(decodificado, 0)}", decodificado[:fin]))
    return encontrados
