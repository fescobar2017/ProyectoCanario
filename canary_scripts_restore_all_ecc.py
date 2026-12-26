"""Restaura archivos .ecc con una semilla candidata (solo para laboratorio / VM).

Antes de escribir nada comprueba la clave: descifra el primer bloque de los .ecc de
formato conocido (como los canarios .docx) y verifica su firma. AES-CBC no avisa si la
clave es incorrecta: sin esta comprobacion se escribiria basura.
Nunca sobrescribe archivos existentes ni borra los .ecc.

Sin argumentos (doble clic) funciona de forma manual: pide las claves y la carpeta,
prueba cada clave y pregunta antes de descifrar.
"""
import os
import re
import sys
import struct
import ctypes
import hashlib
from ctypes import wintypes

bcrypt = ctypes.WinDLL("bcrypt.dll")

KEYS_DIR = r"C:\CanaryDefender"      # donde el agente guarda Recovered_Keys_PID_*.txt
HEADER_LEN = 20     # IV (16) + tamano original (4)
ZIP, OLE = b"PK\x03\x04", b"\xD0\xCF\x11\xE0"
SIGNATURES = {
    ".docx": ZIP, ".xlsx": ZIP, ".pptx": ZIP, ".zip": ZIP,
    ".doc": OLE, ".xls": OLE, ".ppt": OLE,
    ".pdf": b"%PDF", ".png": b"\x89PNG", ".jpg": b"\xFF\xD8\xFF",
    ".jpeg": b"\xFF\xD8\xFF", ".gif": b"GIF8", ".rtf": b"{\\rt",
}


def check(status: int, what: str):
    if status != 0:
        raise RuntimeError(f"{what}: NTSTATUS 0x{status & 0xFFFFFFFF:08X}")


def aes256_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    hAlg = wintypes.HANDLE()
    hKey = wintypes.HANDLE()
    check(bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(hAlg), "AES", None, 0), "OpenAlgorithmProvider")
    try:
        check(bcrypt.BCryptSetProperty(
            hAlg, "ChainingMode", "ChainingModeCBC".encode("utf-16-le") + b"\x00\x00", 32, 0), "SetProperty")
        obj_len = wintypes.DWORD()
        res_len = wintypes.DWORD()
        check(bcrypt.BCryptGetProperty(
            hAlg, "ObjectLength", ctypes.byref(obj_len), 4, ctypes.byref(res_len), 0), "GetProperty")
        key_obj = ctypes.create_string_buffer(obj_len.value)

        blob = struct.pack("<III", 0x4D42444B, 1, len(key)) + key
        check(bcrypt.BCryptImportKey(
            hAlg, None, "KeyDataBlob", ctypes.byref(hKey), key_obj, obj_len.value, blob, len(blob), 0), "ImportKey")

        # Sin padding, la salida mide lo mismo que la entrada.
        pt_len = wintypes.DWORD()
        pt_buf = ctypes.create_string_buffer(len(ciphertext))
        iv_buf = ctypes.create_string_buffer(iv, 16)
        check(bcrypt.BCryptDecrypt(
            hKey, ciphertext, len(ciphertext), None, iv_buf, 16,
            pt_buf, len(ciphertext), ctypes.byref(pt_len), 0), "Decrypt")
        return pt_buf.raw[:pt_len.value]
    finally:
        if hKey:
            bcrypt.BCryptDestroyKey(hKey)
        bcrypt.BCryptCloseAlgorithmProvider(hAlg, 0)


def expected_signature(ecc_path: str):
    """Firma esperada del archivo original, o None si el formato no se puede verificar."""
    return SIGNATURES.get(os.path.splitext(ecc_path[:-4])[1].lower())


def key_matches(aes_key: bytes, ecc_path: str, signature: bytes) -> bool:
    """Descifra solo el primer bloque y compara la firma. No escribe nada."""
    with open(ecc_path, "rb") as f:
        raw = f.read(HEADER_LEN + 16)
    if len(raw) < HEADER_LEN + 16:
        return False
    return aes256_cbc_decrypt(aes_key, raw[:16], raw[HEADER_LEN:]).startswith(signature)


def write_new(path: str, content: bytes) -> str:
    """Escribe sin sobrescribir: si el nombre existe, agrega .restaurado, .restaurado2..."""
    base, ext = os.path.splitext(path)
    n = 0
    while True:
        out = path if n == 0 else f"{base}.restaurado{n if n > 1 else ''}{ext}"
        try:
            f = open(out, "xb")
        except FileExistsError:
            n += 1
            continue
        try:
            with f:
                f.write(content)
        except OSError:
            os.remove(out)      # no dejar un archivo a medias
            raise
        return out


def decrypt_ecc(aes_key: bytes, ecc_path: str) -> bool:
    try:
        with open(ecc_path, "rb") as f:
            raw = f.read()
        if len(raw) < HEADER_LEN + 16:
            print(f"[-] Omitido (demasiado corto): {ecc_path}")
            return False
        orig_size = struct.unpack("<I", raw[16:HEADER_LEN])[0]
        ct = raw[HEADER_LEN:]
        al = (len(ct) // 16) * 16
        if orig_size > al:
            print(f"[-] Omitido (incompleto: {al} de {orig_size} bytes): {ecc_path}")
            return False
        plaintext = aes256_cbc_decrypt(aes_key, raw[:16], ct[:al])[:orig_size]

        signature = expected_signature(ecc_path)
        if signature and not plaintext.startswith(signature):
            print(f"[-] Omitido (la firma no coincide): {ecc_path}")
            return False
        out_path = write_new(ecc_path[:-4], plaintext)
        nota = "" if signature else " [formato no verificable, revisar]"
        print(f"[+] Restaurado: {out_path} ({orig_size} bytes){nota}")
        return True
    except Exception as e:
        print(f"[-] Error en {ecc_path}: {e}")
        return False


def load_seeds(txt_path: str) -> list:
    """Lee las semillas de un Recovered_Keys_PID_<pid>.txt (ignora las lineas SHA256)."""
    with open(txt_path, "r", encoding="utf-8") as f:
        found = re.findall(r"^SeedHex64:\s*([0-9A-Fa-f]{64})\s*$", f.read(), re.M)
    return list(dict.fromkeys(x.lower() for x in found))


def find_seed(seeds: list, base_dir: str):
    """Prueba cada semilla contra una muestra de .ecc verificables. No escribe nada."""
    sample = [os.path.join(root, fn) for root, _, names in os.walk(base_dir) for fn in names
              if fn.lower().endswith(".ecc") and expected_signature(fn)]
    # Primero los canarios (!00_...): su contenido es conocido.
    sample = sorted(sample, key=lambda x: (not os.path.basename(x).startswith("!00_"), x))[:10]
    if not sample:
        print("[-] No hay .ecc de formato conocido para probar las claves (agrega un canario .docx.ecc).")
        return None
    for n, seed_hex in enumerate(seeds, 1):
        aes_key = hashlib.sha256(bytes.fromhex(seed_hex)).digest()
        for path in sample:
            try:
                if key_matches(aes_key, path, expected_signature(path)):
                    print(f"[+] Clave encontrada: candidata {n} de {len(seeds)}: {seed_hex}")
                    return seed_hex
            except (OSError, RuntimeError) as e:
                print(f"[-] No se pudo comprobar {path}: {e}")
        print(f"[-] Candidata {n} de {len(seeds)} no sirve: {seed_hex}")
    print(f"[-] Ninguna de las {len(seeds)} candidatas es correcta. No se escribio nada.")
    return None


def restore_directory(seed_hex: str, base_dir: str, force: bool = False) -> bool:
    aes_key = hashlib.sha256(bytes.fromhex(seed_hex)).digest()
    files = [os.path.join(root, fn) for root, _, names in os.walk(base_dir)
             for fn in names if fn.lower().endswith(".ecc")]
    if not files:
        print("[-] No hay archivos .ecc en la carpeta.")
        return False

    known = [(p, expected_signature(p)) for p in files if expected_signature(p)]
    valid = False
    for path, signature in known:
        try:
            if key_matches(aes_key, path, signature):
                print(f"[+] Clave verificada con: {path}")
                valid = True
                break
        except (OSError, RuntimeError) as e:
            print(f"[-] No se pudo comprobar {path}: {e}")
    if not valid:
        if known:
            print("[-] Clave INCORRECTA: no descifra ningun archivo de formato conocido. No se escribio nada.")
            return False
        if not force:
            print("[-] No hay archivos de formato conocido para verificar la clave. No se escribio nada.\n"
                  "    Agrega un canario .docx.ecc a la carpeta, o usa --forzar bajo tu responsabilidad.")
            return False
        print("[!] Continuando SIN verificar la clave (--forzar).")

    count = sum(decrypt_ecc(aes_key, p) for p in files)
    print(f"\n[*] Proceso finalizado. Restaurados: {count} de {len(files)}")
    return count > 0


def pick_path(title: str, folder: bool = False, pattern: str = "*.*", initial: str = "") -> str:
    """Abre una ventana para elegir archivo o carpeta. Si no hay interfaz grafica, pide la ruta."""
    try:
        import tkinter
        from tkinter import filedialog
        root = tkinter.Tk()
    except Exception as e:
        print(f"[!] No se pudo abrir la ventana ({e}).")
        return input(f"{title}. Escribe la ruta: ").strip().strip('"')
    try:
        root.withdraw()
        root.attributes("-topmost", True)
        if folder:
            path = filedialog.askdirectory(parent=root, title=title, mustexist=True)
        else:
            path = filedialog.askopenfilename(parent=root, title=title, initialdir=KEYS_DIR, initialfile=initial,
                                              filetypes=[(title, pattern)])
    finally:
        root.destroy()
    return os.path.normpath(path) if path else ""


def newest_key_file() -> str:
    try:
        names = [n for n in os.listdir(KEYS_DIR) if re.fullmatch(r"Recovered_Keys_PID_\d+\.txt", n)]
    except OSError:
        return ""
    return max(names, key=lambda n: os.path.getmtime(os.path.join(KEYS_DIR, n)), default="")


def interactive():
    """Prueba manual: elige las claves y la carpeta, muestra el resultado y pregunta antes de descifrar."""
    print("\n=== Probar claves y descifrar archivos .ecc ===")
    text = input("Pega una clave de 64 caracteres, o presiona Enter para elegir un archivo de claves: ").strip()
    if text:
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", text):
            print("[-] La clave debe tener 64 caracteres hexadecimales.")
            return
        seeds = [text.lower()]
    else:
        newest = newest_key_file()
        if not newest:
            print(f"[!] No hay claves recuperadas en {KEYS_DIR}. Puedes elegir un archivo de otra carpeta.")
        key_file = pick_path("Archivo de claves", pattern="*.txt", initial=newest)
        if not key_file:
            print("Cancelado.")
            return
        seeds = load_seeds(key_file)
        if not seeds:
            print("[-] El archivo no contiene lineas 'SeedHex64: ...'.")
            return
    print(f"[*] Claves para probar: {len(seeds)}. Elige la carpeta con los archivos .ecc.")
    folder = pick_path("Carpeta con los archivos .ecc", folder=True)
    if not folder:
        print("Cancelado.")
        return
    seed = find_seed(seeds, folder)
    if not seed:
        return
    if input("Descifrar ahora todos los .ecc de la carpeta? (s/n): ").strip().lower() in ("s", "si"):
        restore_directory(seed, folder)
    else:
        print("No se escribio nada.")


def run_manual() -> int:
    """Doble clic: pide permisos de administrador (las claves estan protegidas) y repite hasta salir."""
    shell32 = ctypes.windll.shell32
    if not shell32.IsUserAnAdmin():
        os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"   # la ventana nueva usa su propia carpeta temporal
        params = "" if getattr(sys, "frozen", False) else f'"{os.path.abspath(__file__)}"'
        if shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1) > 32:
            return 0                    # sigue en la ventana con permisos
        print("[!] Sin permisos de administrador no se pueden leer las claves de " + KEYS_DIR)
    try:
        while True:
            try:
                interactive()
            except (OSError, UnicodeError, RuntimeError) as e:
                print(f"[-] Error: {e}")
            if input("\nEnter para probar otra vez, 0 para salir: ").strip() == "0":
                return 0
    except (EOFError, KeyboardInterrupt):
        return 0


def main(argv: list) -> int:
    """Codigo de salida: 0 restaurado, 1 uso incorrecto, 2 sin clave valida o nada restaurado."""
    args = [a for a in argv if a != "--forzar"]
    if len(args) != 2:
        print("Uso: <SEED_HEX_64_CHARS | Recovered_Keys.txt> <CARPETA> [--forzar]")
        return 1
    seed, folder = args[0].strip(), args[1]
    if not os.path.isdir(folder):
        print(f"[-] No existe la carpeta: {folder}")
        return 1
    if os.path.isfile(seed):
        seeds = load_seeds(seed)
        if not seeds:
            print("[-] El archivo no contiene lineas 'SeedHex64: ...'.")
            return 1
        seed = find_seed(seeds, folder)
        if not seed:
            return 2
    elif not re.fullmatch(r"[0-9A-Fa-f]{64}", seed):
        print("[-] Indica un archivo de claves existente o una semilla de 64 caracteres hexadecimales.")
        return 1
    return 0 if restore_directory(seed, folder, "--forzar" in argv) else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]) if len(sys.argv) > 1 else run_manual())
