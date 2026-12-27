"""Recupera la clave de WannaCry desde la memoria y descifra sus archivos .WNCRY (solo para laboratorio / VM).

WannaCry crea un par RSA de 2048 bits por equipo. La clave publica queda en 00000000.pky y cada archivo usa
una clave AES protegida con ella. Si en el volcado del proceso sigue alguno de los dos primos que forman la
clave, se reconstruye la clave privada y se pueden descifrar todos los archivos. En versiones recientes de
Windows esos primos suelen borrarse, asi que puede no encontrarse nada.

Nunca sobrescribe archivos existentes ni borra los .WNCRY.
"""

import os
import json
import struct
import hashlib

import canary_scripts_restore_all_ecc as restaurador

MAGIC = b"WANACRY!"
HEADER = 8 + 4 + 256 + 4 + 8        # firma, largo, clave AES cifrada, tipo, tamano original
E = 65537


# ----------------------------------------------------------------------------
# Claves
# ----------------------------------------------------------------------------
def load_key_file(path: str):
    """00000000.pky (publica) -> (n, 0). 00000000.dky (privada) -> (n, p). None si no es una clave RSA-2048."""
    with open(path, "rb") as f:
        blob = f.read(4096)
    if len(blob) < 20 + 256 or blob[8:12] not in (b"RSA1", b"RSA2") or struct.unpack_from("<I", blob, 12)[0] != 2048:
        return None
    n = int.from_bytes(blob[20:276], "little")
    p = int.from_bytes(blob[276:404], "little") if blob[8:12] == b"RSA2" and len(blob) >= 404 else 0
    return (n, p) if not p or (1 < p < n and n % p == 0) else None


def memory_start(data: bytes) -> int:
    """Posicion donde empieza la memoria dentro de un minidump (0 si no se reconoce)."""
    if data[:4] == b"MDMP":
        count, table = struct.unpack_from("<II", data, 8)
        for i in range(min(count, 64)):
            if table + 12 * i + 12 > len(data):
                break
            kind, _, rva = struct.unpack_from("<III", data, table + 12 * i)
            if kind == 9 and rva + 16 <= len(data):         # Memory64ListStream
                return struct.unpack_from("<Q", data, rva + 8)[0]
    return 0


def find_prime(dump_path: str, moduli: list):
    """Busca en el volcado un numero de 1024 bits que divida a alguna clave publica. Devuelve (n, p) o None."""
    chunk, size = 16 << 20, os.path.getsize(dump_path)
    with open(dump_path, "rb") as f:
        start = memory_start(f.read(1 << 20))
        pos = start if start < size else 0
        while pos < size:
            f.seek(pos)
            data = f.read(chunk + 124)
            # Un primo es impar y su byte mas alto es >= 0x80: descarta casi todo sin dividir.
            for i, (low, high) in enumerate(zip(data[::4], data[127::4])):
                if low & 1 and high & 0x80:
                    block = data[i * 4:i * 4 + 128]
                    if len(set(block)) > 40:
                        value = int.from_bytes(block, "little")
                        for n in moduli:
                            if n % value == 0:
                                return n, value
            pos += chunk
            print(f"[*] {os.path.basename(dump_path)}: {min(100, 100 * (pos - start) // max(1, size - start))} %")
    return None


class PrivateKey:
    def __init__(self, n: int, p: int):
        self.n, self.p, self.q = n, p, n // p
        d = pow(E, -1, (self.p - 1) * (self.q - 1))
        self.dp, self.dq, self.inverse = d % (self.p - 1), d % (self.q - 1), pow(self.q, -1, self.p)

    @property
    def name(self) -> str:
        return hashlib.sha256(self.n.to_bytes(256, "little")).hexdigest()[:16]

    def decrypt(self, data: bytes) -> bytes:
        """RSA con relleno PKCS#1 v1.5, en el orden de bytes de CryptoAPI. b"" si la clave no corresponde."""
        c = int.from_bytes(data, "little")
        if c >= self.n:
            return b""
        a, b = pow(c % self.p, self.dp, self.p), pow(c % self.q, self.dq, self.q)
        m = (b + self.q * ((a - b) * self.inverse % self.p)).to_bytes(256, "big")
        end = m.find(b"\x00", 10)
        return m[end + 1:] if m[:2] == b"\x00\x02" and end > 0 else b""

    def save(self, folder: str) -> str:
        path = os.path.join(folder, f"Recovered_WannaCry_{self.name}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"n": hex(self.n), "p": hex(self.p)}, f)
        return path


def load_saved(folder: str) -> list:
    out = []
    for name in os.listdir(folder):
        if name.startswith("Recovered_WannaCry_") and name.endswith(".json"):
            try:
                with open(os.path.join(folder, name), "r", encoding="utf-8") as f:
                    data = json.load(f)
                n, p = int(data["n"], 16), int(data["p"], 16)
                if 1 < p < n and n % p == 0:
                    out.append(PrivateKey(n, p))
            except (OSError, ValueError, KeyError, TypeError):
                continue
    return out


# ----------------------------------------------------------------------------
# Archivos
# ----------------------------------------------------------------------------
def encrypted_files(folder: str) -> list:
    return [os.path.join(root, n) for root, _, names in os.walk(folder) for n in names if n.lower().endswith(".wncry")]


def file_key(key: PrivateKey, path: str) -> bytes:
    """Clave AES del archivo, o b"" si no se puede obtener con esta clave privada."""
    with open(path, "rb") as f:
        head = f.read(HEADER)
    if len(head) < HEADER or head[:8] != MAGIC or struct.unpack_from("<I", head, 8)[0] != 256:
        return b""
    aes = key.decrypt(head[12:268])
    return aes if len(aes) == 16 else b""


def matches(key: PrivateKey, files: list) -> bool:
    """Algunos archivos de demostracion usan otra clave: basta con que sirva para uno de la muestra."""
    for path in files[:50]:
        try:
            if file_key(key, path):
                return True
        except OSError:
            continue
    return False


def decrypt_file(key: PrivateKey, path: str) -> bool:
    try:
        aes = file_key(key, path)
        if not aes:
            print(f"[-] Omitido (usa otra clave o esta dañado): {path}")
            return False
        with open(path, "rb") as f:
            head, data = f.read(HEADER), f.read()
        size, usable = struct.unpack_from("<Q", head, 272)[0], len(data) // 16 * 16
        if size > usable:
            print(f"[-] Omitido (incompleto: {usable} de {size} bytes): {path}")
            return False
        plain = restaurador.aes256_cbc_decrypt(aes, bytes(16), data[:usable])[:size] if size else b""
        original = path[:-len(".wncry")]
        signature = restaurador.SIGNATURES.get(os.path.splitext(original)[1].lower())
        if size and signature and not plain.startswith(signature):
            print(f"[-] Omitido (la firma no coincide): {path}")
            return False
        print(f"[+] Restaurado: {restaurador.write_new(original, plain)} ({size} bytes)"
              + ("" if signature else " [formato no verificable, revisar]"))
        return True
    except (OSError, RuntimeError) as e:
        print(f"[-] Error en {path}: {e}")
        return False


def restore_directory(key: PrivateKey, folder: str, on_done=None) -> bool:
    files = encrypted_files(folder)
    if not matches(key, files):
        print("[-] La clave no corresponde a los archivos de esta carpeta. No se escribio nada.")
        return False
    count = sum(decrypt_file(key, p) for p in files)
    print(f"\n[*] Proceso finalizado. Restaurados: {count} de {len(files)}")
    if on_done:
        on_done(count, len(files))
    return count > 0
