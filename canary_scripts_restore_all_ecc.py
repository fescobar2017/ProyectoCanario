import os
import sys
import struct
import ctypes
import hashlib
from ctypes import wintypes

bcrypt = ctypes.WinDLL("bcrypt.dll")

def aes256_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    hAlg = wintypes.HANDLE()
    hKey = wintypes.HANDLE()
    bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(hAlg), "AES", None, 0)
    bcrypt.BCryptSetProperty(hAlg, "ChainingMode", "ChainingModeCBC".encode("utf-16-le") + b"\x00\x00", 32, 0)

    obj_len = wintypes.DWORD()
    res_len = wintypes.DWORD()
    bcrypt.BCryptGetProperty(hAlg, "ObjectLength", ctypes.byref(obj_len), 4, ctypes.byref(res_len), 0)
    key_obj = ctypes.create_string_buffer(obj_len.value)

    blob = struct.pack("<III", 0x4D42444B, 1, len(key)) + key
    bcrypt.BCryptImportKey(hAlg, None, "KeyDataBlob", ctypes.byref(hKey), key_obj, obj_len.value, blob, len(blob), 0)

    iv_buf = ctypes.create_string_buffer(iv, 16)
    pt_len = wintypes.DWORD()
    bcrypt.BCryptDecrypt(hKey, ciphertext, len(ciphertext), None, iv_buf, 16, None, 0, ctypes.byref(pt_len), 0)
    pt_buf = ctypes.create_string_buffer(pt_len.value)
    iv_buf = ctypes.create_string_buffer(iv, 16)
    status = bcrypt.BCryptDecrypt(hKey, ciphertext, len(ciphertext), None, iv_buf, 16, pt_buf, pt_len.value, ctypes.byref(pt_len), 0)

    bcrypt.BCryptDestroyKey(hKey)
    bcrypt.BCryptCloseAlgorithmProvider(hAlg, 0)
    if status != 0:
        raise RuntimeError(f"NTSTATUS 0x{status:08X}")
    return pt_buf.raw[:pt_len.value]

def decrypt_ecc_inplace(aes_key: bytes, ecc_path: str):
    try:
        with open(ecc_path, "rb") as f:
            raw = f.read()
        if len(raw) < 36:
            return False
        iv = raw[0:16]
        orig_size = struct.unpack("<I", raw[16:20])[0]
        ct = raw[20:]
        al = (len(ct) // 16) * 16
        plaintext = aes256_cbc_decrypt(aes_key, iv, ct[:al])[:orig_size]

        out_path = ecc_path[:-4]
        with open(out_path, "wb") as f:
            f.write(plaintext)
        print(f"[+] Restaurado: {out_path} ({orig_size} bytes)")
        return True
    except Exception as e:
        print(f"[-] Error en {ecc_path}: {e}")
        return False

def restore_directories(seed_hex: str, target_dirs: list):
    aes_key = hashlib.sha256(bytes.fromhex(seed_hex.strip())).digest()
    count = 0
    for base_dir in target_dirs:
        if not os.path.exists(base_dir):
            continue
        for root, _, files in os.walk(base_dir):
            for fn in files:
                if fn.lower().endswith(".ecc"):
                    full_path = os.path.join(root, fn)
                    if decrypt_ecc_inplace(aes_key, full_path):
                        count += 1
    print(f"\n[*] Proceso finalizado. Total de archivos restaurados: {count}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python restore_all_ecc.py <SEED_HEX_64_CHARS> [CARPETA_OPCIONAL]")
        sys.exit(1)
    seed = sys.argv[1]
    dirs = [sys.argv[2]] if len(sys.argv) >= 3 else [r"C:\CanaryDefender", r"C:\Users"]
    restore_directories(seed, dirs)
