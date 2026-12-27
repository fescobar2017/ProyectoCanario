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
        exe = os.path.join("dist", "CanaryDefender.exe")
        if os.path.exists(exe):             # el ejecutable unico tambien debe descifrar
            test_restore([exe, "--descifrar"])


if __name__ == "__main__":
    main(sys.argv[1:])
