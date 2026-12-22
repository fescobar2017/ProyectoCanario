import sys
import re
import hashlib

def scan_dump(dmp_path: str):
    print(f"[*] Escaneando volcado de memoria: {dmp_path}...")
    with open(dmp_path, "rb") as f:
        data = f.read()

    hex_matches = re.findall(b'(?<![0-9a-fA-F])[0-9A-Fa-f]{64}(?![0-9a-fA-F])', data)
    # UTF-16LE: cadenas de .NET, PowerShell y la API de Windows
    hex_matches += [m.replace(b'\x00', b'') for m in re.findall(
        b'(?<![0-9a-fA-F]\x00)(?:[0-9A-Fa-f]\x00){64}(?![0-9a-fA-F]\x00)', data)]
    candidates = [h.decode("ascii") for h in dict.fromkeys(hex_matches) if len(set(h.lower())) > 6]

    if not candidates:
        print("[-] No se encontraron cadenas hexadecimales de 64 caracteres en el dump.")
        return

    print(f"[+] Se encontraron {len(candidates)} candidata(s):\n")
    for idx, seed_hex in enumerate(candidates, 1):
        aes_key_hex = hashlib.sha256(bytes.fromhex(seed_hex)).hexdigest()
        print(f"--- Candidata #{idx} ---")
        print(f"Semilla RAM (SeedHex64) : {seed_hex}")
        print(f"Clave AES-256 (SHA-256) : {aes_key_hex}\n")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python buscar_key_dump.py <RUTA_AL_DUMP.dmp>")
        sys.exit(1)
    scan_dump(sys.argv[1])
