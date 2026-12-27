"""Pruebas que ejecuta GitHub Actions en Windows. No inicia el agente ni suspende procesos.

Uso: python test_windows.py <comando del restaurador...>
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SEED = hashlib.sha256(b"semilla de prueba").hexdigest()
WRONG = hashlib.sha256(b"otra semilla").hexdigest()
DOCX = b"PK\x03\x04" + b"contenido de prueba " * 500


def make_ecc(path: str, content: bytes):
    key, iv = hashlib.sha256(bytes.fromhex(SEED)).digest(), os.urandom(16)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    padded = content + b"\0" * (-len(content) % 16)
    with open(path + ".ecc", "wb") as f:
        f.write(iv + struct.pack("<I", len(content)) + enc.update(padded) + enc.finalize())


def read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def run(cmd, *args) -> int:
    r = subprocess.run([*cmd, *args], capture_output=True, text=True, errors="replace", timeout=120)
    print(r.stdout, r.stderr)
    return r.returncode


def test_restore(cmd):
    with tempfile.TemporaryDirectory() as t, tempfile.TemporaryDirectory() as k:
        doc = os.path.join(t, "!00_trampa_control.docx")
        make_ecc(doc, DOCX)
        with open(doc, "wb") as f:
            f.write(b"COPIA PREVIA")

        assert run(cmd, WRONG, t) == 2, "la clave incorrecta debio rechazarse"
        assert len(os.listdir(t)) == 2 and read(doc) == b"COPIA PREVIA", "se modifico la carpeta"

        keys = os.path.join(k, "Recovered_Keys_PID_1.txt")
        with open(keys, "w", encoding="utf-8") as f:
            f.write(f"SeedHex64: {WRONG}\n---\nSeedHex64: {SEED}\n---\n")
        assert run(cmd, keys, t) == 0, "no encontro la clave correcta"
        assert read(os.path.join(t, "!00_trampa_control.restaurado.docx")) == DOCX, "contenido distinto"
        assert read(doc) == b"COPIA PREVIA", "sobrescribio un archivo existente"
    print("[+] Restaurador: OK", cmd)


def test_window(agent):
    """Construye la ventana real y la cierra, sin iniciar la proteccion."""
    import tkinter
    original = tkinter.Tk.mainloop, sys.stdout, sys.stderr
    tkinter.Tk.mainloop = lambda self, n=0: (self.update(), self.destroy())
    try:
        agent.run_window()
    finally:
        tkinter.Tk.mainloop, sys.stdout, sys.stderr = original
    print("[+] Ventana: OK")


def test_background(agent):
    """Icono junto al reloj, instancia unica y tarea de inicio (la crea y la borra)."""
    tray = agent.TrayIcon()
    assert tray.ready.wait(10) and tray.hwnd, "no se pudo crear el icono"
    assert tray.icon, "no se pudo cargar la imagen del icono"
    print("[+] Icono junto al reloj: OK, visible =", tray.visible)
    tray.close()
    assert agent.single_instance() and agent.single_instance() is None, "se abriria dos veces"
    name = "CanaryDefenderPrueba"
    assert agent.create_logon_task(sys.executable, name) and agent.task_exists(name), "no se creo la tarea"
    assert agent.delete_logon_task(name) and not agent.task_exists(name), "no se borro la tarea"
    print("[+] Inicio con Windows: OK")


def test_formats():
    """Reconoce extensiones agregadas y no cuenta dos veces un archivo renombrado."""
    import incidentes
    with tempfile.TemporaryDirectory() as t:
        for name in ("a.docx.WNCRY", "b.pdf.wncry", "c.xlsx.ecc", "d.docx", "e.docx.lnk", "@Please_Read_Me@.txt"):
            open(os.path.join(t, name), "wb").close()
        found = incidentes.encrypted_formats(t)
    assert dict(found) == {"wncry": 2, "ecc": 1}, found
    assert incidentes.FAMILIES["wncry"] == "WannaCry"
    files, notes = incidentes.classify([(1, 9, 100, 0x100, "a.docx.WNCRYT"), (1, 9, 101, 0x2000, "a.docx.WNCRY"),
                                        (2, 9, 101, 0x100, "@Please_Read_Me@.txt")], 99, 200)
    assert files == [(9, 100, "a.docx.WNCRY")] and len(notes) == 1, (files, notes)
    print("[+] Formatos: OK")


def fake_wannacry(folder: str, dump: str, with_prime: bool = True):
    """Archivos con el formato de WannaCry, cifrados con una clave propia, y un volcado que contiene un primo."""
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    private = rsa.generate_private_key(65537, 2048)
    numbers = private.private_numbers()
    n = numbers.public_numbers.n
    with open(os.path.join(folder, "00000000.pky"), "wb") as f:
        f.write(bytes.fromhex("0602000000a40000") + b"RSA1" + struct.pack("<II", 2048, 65537) + n.to_bytes(256, "little"))
    for name, content in (("a.docx", DOCX), ("b.txt", b"hola"), ("vacio.txt", b"")):
        key = os.urandom(16)
        enc = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
        body = enc.update(content.ljust(-(-len(content) // 16) * 16, b"\0")) + enc.finalize()
        wrapped = private.public_key().encrypt(key, padding.PKCS1v15())[::-1]       # CryptoAPI invierte los bytes
        with open(os.path.join(folder, name + ".WNCRY"), "wb") as f:
            f.write(b"WANACRY!" + struct.pack("<I", 256) + wrapped + struct.pack("<IQ", 4, len(content)) + body)
    base = 32 + 12 + 16 + 3                 # memoria desalineada a proposito
    head = b"MDMP" + struct.pack("<III", 0, 1, 32) + bytes(16) + struct.pack("<III", 9, 16, 44) + struct.pack("<QQ", 1, base)
    prime = numbers.p.to_bytes(128, "little") if with_prime else b""
    with open(dump, "wb") as f:
        f.write(head.ljust(base, b"\0") + os.urandom(200000) + prime + os.urandom(100000))


def test_wannacry():
    """Reconstruye la clave desde la memoria y descifra. Sin la clave en memoria, no escribe nada."""
    import wannacry
    with tempfile.TemporaryDirectory() as t, tempfile.TemporaryDirectory() as other:
        dump = os.path.join(other, "d.dmp")
        fake_wannacry(t, dump)
        n, _ = wannacry.load_key_file(os.path.join(t, "00000000.pky"))
        hit = wannacry.find_prime(dump, [n])
        assert hit, "no se encontro el primo en el volcado"
        key = wannacry.PrivateKey(*hit)
        key.save(other)
        assert wannacry.load_saved(other)[0].n == n
        with open(os.path.join(t, "b.txt"), "wb") as f:
            f.write(b"COPIA PREVIA")
        assert wannacry.restore_directory(key, t)
        assert read(os.path.join(t, "a.docx")) == DOCX and read(os.path.join(t, "b.txt")) == b"COPIA PREVIA"
        assert read(os.path.join(t, "b.restaurado.txt")) == b"hola" and read(os.path.join(t, "vacio.txt")) == b""
    with tempfile.TemporaryDirectory() as t, tempfile.TemporaryDirectory() as other:
        dump = os.path.join(other, "d.dmp")
        fake_wannacry(t, dump, with_prime=False)
        n, _ = wannacry.load_key_file(os.path.join(t, "00000000.pky"))
        assert wannacry.find_prime(dump, [n]) is None
        assert not wannacry.restore_directory(key, t), "acepto la clave de otro equipo"
        assert not os.path.exists(os.path.join(t, "a.docx"))
    print("[+] WannaCry: OK")


def test_report(agent):
    """Evidencia real de Windows y generacion del informe en PDF."""
    import time
    import incidentes
    import informe
    with tempfile.TemporaryDirectory(dir=os.environ["SystemRoot"][:3]) as t:
        start = time.time() - 1
        for n in range(3):
            path = os.path.join(t, f"documento{n}.docx")
            with open(path, "wb") as f:
                f.write(DOCX)
            os.rename(path, path + ".ecc")
        end = time.time() + 1
        program = os.path.join(t, "simulador.exe")
        with open(program, "wb") as f:
            f.write(b"MZ prueba")
        with open(program + ":Zone.Identifier", "w") as f:
            f.write("[ZoneTransfer]\nZoneId=3\nHostUrl=https://ejemplo.com/simulador.exe\n")
        ev = incidentes.collect(program, start, end)
        print("[+] USN Journal:", ev["fuentes"], "| archivos:", ev["total_archivos"])
        own = [p for p, _ in ev["archivos"] if os.path.basename(t).lower() in p.lower()]
        if dict(ev["fuentes"]).get(program[:2].upper(), "") in ("completo", "incompleto"):
            assert len(own) == 3, f"se esperaban 3 archivos cifrados: {ev['archivos'][:10]}"
        else:
            print("[!] El USN Journal no esta disponible en este equipo: no se comprobo la lista de archivos")
        assert ev["descarga"]["url"] == "https://ejemplo.com/simulador.exe", ev["descarga"]
        assert len(ev["sha256"]) == 64 and ev["firma"], ev["firma"]
        assert "\\" in agent.process_user(os.getpid()), "no se pudo leer el usuario"
        child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
        try:
            assert f"(PID {os.getpid()})" in agent.describe_parent(child.pid), agent.describe_parent(child.pid)
            assert child.pid in agent.get_descendant_pids(os.getpid())
        finally:
            child.communicate(b"\n")
        i = incidentes.create(t, pid=1, programa=program, canario="c:\\!00_trampa_control.docx", inicio=start,
                              evento=end - .1, suspension=end, arbol=[[1, start]], usuario=agent.process_user(os.getpid()))
        incidentes.update(t, i, evidencia=ev)
        pdf = os.path.join(t, "informe.pdf")
        informe.build(incidentes.load(t, i), pdf, agent.PROJECT, agent.AUTHOR)
        with open(pdf, "rb") as f:
            data = f.read()
        assert data.startswith(b"%PDF-1.4") and data.endswith(b"%%EOF\n")
        print("[+] Informe: OK,", ev["firma"], "|", agent.process_user(os.getpid()))


def test_webhook(agent):
    """Solo acepta webhooks de los servicios admitidos. No envia nada."""
    ok = agent.webhook_service
    assert ok("https://chat.googleapis.com/v1/spaces/AAA/messages?key=x&token=y") == "Google Chat"
    assert ok("https://discord.com/api/webhooks/1/abc") == "Discord"
    for bad in ("", "http://chat.googleapis.com/v1/spaces/A/messages?token=y", "https://chat.googleapis.com.evil.com/v1",
                "https://example.com/api/webhooks/1/abc", "https://chat.google.com/room/AAA"):
        assert not ok(bad), bad
    print("[+] Webhooks: OK")


def main(cmd):
    test_restore(cmd)
    test_formats()

    if sys.platform == "win32":
        import proyecto_canario as agent    # carga las DLL y sus firmas; main() no se ejecuta
        agent.build_device_map()
        assert agent.DEVICE_MAP, "no se pudo mapear ninguna unidad"
        assert agent.pid_create_time(os.getpid()) > 0, "no se pudo leer la hora de creacion"
        print("[+] Carpetas de usuario:", agent.user_folders())
        print("[+] Agente: carga OK")
        test_window(agent)
        test_background(agent)
        test_webhook(agent)
        test_report(agent)
        test_wannacry()
        exe = os.path.join("dist", "CanaryDefender.exe")
        if os.path.exists(exe):             # el ejecutable unico tambien debe descifrar
            test_restore([exe, "--descifrar"])


if __name__ == "__main__":
    main(sys.argv[1:])
