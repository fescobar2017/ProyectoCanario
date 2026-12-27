"""Registro de incidentes y recoleccion de evidencia para el informe.

Cada incidente se guarda en C:\\CanaryDefender\\incidentes\\<id>.json. Los archivos cifrados se
obtienen del USN Journal de NTFS, sin recorrer el disco.
"""

import os
import re
import json
import time
import struct
import ctypes
import hashlib
import platform
import threading
import subprocess
from ctypes import wintypes as w

LOCK = threading.RLock()
MAX_FILES = 5000                # archivos que se guardan por incidente; el total se cuenta igual

# Documentos habituales: "informe.docx.ecc" delata que se agrego una extension a un archivo conocido.
DOC_EXTS = set("doc docx xls xlsx ppt pptx pdf txt csv rtf odt ods odp jpg jpeg png gif bmp zip rar 7z "
               "mp3 mp4 avi db sql json xml html psd dwg".split())
HARMLESS_EXTS = set("lnk tmp temp bak old part partial crdownload download url".split()) | DOC_EXTS
NOTE_RE = re.compile(r"(readme|read_me|decrypt|recover|restore|rescate|recuperar|ransom|how_to|howto|help_)", re.I)

REASON_CREATE, REASON_RENAMED = 0x100, 0x2000
NO_WINDOW = 0x08000000


# ----------------------------------------------------------------------------
# Almacenamiento
# ----------------------------------------------------------------------------
def _path(base: str, incident_id: str) -> str:
    return os.path.join(base, "incidentes", incident_id + ".json")


def save(base: str, incident: dict):
    with LOCK:
        path = _path(base, incident["id"])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(incident, f, ensure_ascii=False, indent=1)
        os.replace(path + ".tmp", path)


def load(base: str, incident_id: str) -> dict:
    with LOCK, open(_path(base, incident_id), "r", encoding="utf-8") as f:
        return json.load(f)


def create(base: str, **data) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(data["suspension"]))
    incident = {"id": f"INC-{stamp}-{data['pid']}", "equipo": platform.node(), "restauraciones": [], **data}
    save(base, incident)
    return incident["id"]


def update(base: str, incident_id: str, **data):
    with LOCK:
        incident = load(base, incident_id)
        incident.update(data)
        save(base, incident)


def add_restore(base: str, incident_id: str, folder: str, done: int, total: int):
    with LOCK:
        incident = load(base, incident_id)
        incident["restauraciones"].append({"hora": time.time(), "carpeta": folder, "ok": done, "total": total})
        save(base, incident)


def recent(base: str, limit: int = 50) -> list:
    """Incidentes guardados, del mas nuevo al mas antiguo. Omite los que no se puedan leer."""
    try:
        names = [n[:-5] for n in os.listdir(os.path.join(base, "incidentes")) if re.fullmatch(r"INC-[\d-]+\.json", n)]
    except OSError:
        return []
    out = []
    for name in sorted(names, reverse=True)[:limit]:
        try:
            out.append(load(base, name))
        except (OSError, ValueError):
            continue
    return out


# ----------------------------------------------------------------------------
# Programa responsable
# ----------------------------------------------------------------------------
def file_hash(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def download_origin(path: str) -> dict:
    """Marca que Windows agrega a los archivos bajados de internet. {} si no existe."""
    try:
        with open(path + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as f:
            pairs = dict(line.strip().split("=", 1) for line in f if "=" in line)
    except OSError:
        return {}
    return {"zona": pairs.get("ZoneId", ""), "url": pairs.get("HostUrl", ""), "pagina": pairs.get("ReferrerUrl", "")}


def signature(path: str) -> str:
    # La ruta va en una variable de entorno: asi un nombre de archivo no puede inyectar comandos.
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              "$s=Get-AuthenticodeSignature -LiteralPath $env:CANARY_FILE;"
              "\"$($s.Status)|$($s.SignerCertificate.Subject)\"")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                           encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, creationflags=NO_WINDOW,
                           timeout=60, env={**os.environ, "CANARY_FILE": path})
    except (OSError, ValueError, subprocess.SubprocessError):
        return "No se pudo comprobar"
    status, _, subject = r.stdout.strip().partition("|")
    m = re.search(r'CN=("[^"]+"|[^,]+)', subject)
    signer = m.group(1).strip('"') if m else subject
    return {"NotSigned": "Sin firma", "Valid": f"Válida: {signer}", "UnknownError": "No se pudo comprobar",
            "": "No se pudo comprobar"}.get(status, f"No válida ({status}): {signer}")


# ----------------------------------------------------------------------------
# USN Journal
# ----------------------------------------------------------------------------
def parse_usn(data: bytes) -> list:
    """Registros USN v2 -> [(id_archivo, id_carpeta, hora_unix, motivo, nombre)]"""
    out, pos = [], 0
    while pos + 60 <= len(data):
        length, major, _, frn, parent, _, stamp, reason, _, _, _, size, offset = struct.unpack_from(
            "<IHHQQqqIIIIHH", data, pos)
        if length < 60:
            break
        if major == 2:
            name = data[pos + offset:pos + offset + size].decode("utf-16-le", "replace")
            out.append((frn, parent, (stamp - 116444736000000000) / 1e7, reason, name))
        pos += length
    return out


def classify(records: list, start: float, end: float):
    """Separa, dentro del periodo del ataque, los archivos cifrados y las posibles notas de rescate."""
    encrypted, notes = {}, {}
    for frn, parent, stamp, _, name in records:
        if not start <= stamp <= end:
            continue
        stem, _, ext = name.rpartition(".")
        ext = ext.lower()
        base, _, kind = stem.rpartition(".")
        if base and kind.lower() in DOC_EXTS and ext not in HARMLESS_EXTS:
            encrypted.setdefault((frn, name), (parent, stamp, name))
        elif ext in ("txt", "html", "hta") and NOTE_RE.search(name):
            notes.setdefault((parent, name), (parent, stamp, name))
    return list(encrypted.values()), list(notes.values())


class FILE_ID_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("dwSize", w.DWORD), ("Type", ctypes.c_int), ("FileId", ctypes.c_ulonglong * 2)]


def _kernel32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = k.OpenFileById.restype = w.HANDLE
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    k.OpenFileById.argtypes = [w.HANDLE, ctypes.POINTER(FILE_ID_DESCRIPTOR), w.DWORD, w.DWORD, w.LPVOID, w.DWORD]
    k.CloseHandle.argtypes = [w.HANDLE]
    k.DeviceIoControl.argtypes = [w.HANDLE, w.DWORD, w.LPVOID, w.DWORD, w.LPVOID, w.DWORD,
                                  ctypes.POINTER(w.DWORD), w.LPVOID]
    k.GetFinalPathNameByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
    k.GetDriveTypeW.argtypes = [w.LPCWSTR]
    k.GetVolumeInformationW.argtypes = [w.LPCWSTR, w.LPWSTR, w.DWORD, w.LPVOID, w.LPVOID, w.LPVOID, w.LPWSTR, w.DWORD]
    return k


def _control(k, handle, code: int, data: bytes, size: int) -> bytes:
    buf, got = ctypes.create_string_buffer(size), w.DWORD()
    if not k.DeviceIoControl(handle, code, data or None, len(data), buf, size, ctypes.byref(got), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return buf.raw[:got.value]


def _folder(k, volume, file_id: int) -> str:
    desc = FILE_ID_DESCRIPTOR(ctypes.sizeof(FILE_ID_DESCRIPTOR), 0)
    desc.FileId[0] = file_id
    h = k.OpenFileById(volume, ctypes.byref(desc), 0, 7, None, 0x02000000)
    if h in (None, ctypes.c_void_p(-1).value):
        return "(carpeta no disponible)"
    try:
        buf = ctypes.create_unicode_buffer(32768)
        k.GetFinalPathNameByHandleW(h, buf, len(buf), 0)
        return buf.value.removeprefix("\\\\?\\") or "(carpeta no disponible)"
    finally:
        k.CloseHandle(h)


def scan_volume(k, drive: str, start: float, end: float):
    """Lee el USN Journal de una unidad. Devuelve (cifrados, notas, completo)."""
    volume = k.CreateFileW(f"\\\\.\\{drive}", 0x80000000, 7, None, 3, 0x02000000, None)
    if volume in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        journal, first, last = struct.unpack_from("<Qqq", _control(k, volume, 0x900F4, b"", 80))

        def read(usn: int, reasons: int) -> bytes:
            return _control(k, volume, 0x900BB, struct.pack("<qIIQQQ", usn, reasons, 0, 0, 0, journal), 1 << 20)

        oldest = parse_usn(read(first, 0xFFFFFFFF)[8:])
        complete = bool(oldest) and oldest[0][2] <= start
        records, usn = [], first
        while usn < last:
            data = read(usn, REASON_CREATE | REASON_RENAMED)
            if len(data) <= 8:
                break
            usn = struct.unpack_from("<q", data)[0]
            records += [r for r in parse_usn(data[8:]) if start <= r[2] <= end]
        folders = {}

        def full(item):
            parent, stamp, name = item
            if parent not in folders:
                folders[parent] = _folder(k, volume, parent)
            return [os.path.join(folders[parent], name), stamp]

        encrypted, notes = classify(records, start, end)
        return [full(x) for x in encrypted], [full(x) for x in notes], complete
    finally:
        k.CloseHandle(volume)


def scan_changes(start: float, end: float) -> dict:
    """Archivos cifrados y notas en todas las unidades NTFS locales, con el estado de cada fuente."""
    k, result = _kernel32(), {"archivos": [], "notas": [], "fuentes": []}
    for i in range(26):
        if not k.GetLogicalDrives() >> i & 1:
            continue
        drive = chr(65 + i) + ":"
        if k.GetDriveTypeW(drive + "\\") not in (2, 3):         # extraible o fijo
            continue
        fs = ctypes.create_unicode_buffer(64)
        if not k.GetVolumeInformationW(drive + "\\", None, 0, None, None, None, fs, 64):
            continue                                            # lector sin disco
        if fs.value != "NTFS":
            result["fuentes"].append([drive, f"no compatible ({fs.value})"])
            continue
        try:
            files, notes, complete = scan_volume(k, drive, start, end)
            result["archivos"] += files
            result["notas"] += notes
            result["fuentes"].append([drive, "completo" if complete else "incompleto"])
        except OSError as e:
            reason = {1179: "desactivado", 1178: "eliminandose", 1181: "sobrescrito durante la lectura"}
            result["fuentes"].append([drive, "no disponible: " + reason.get(getattr(e, "winerror", 0), str(e))])
    result["archivos"].sort(key=lambda x: x[1])
    return result


def collect(path: str, start: float, end: float) -> dict:
    """Reune la evidencia. Cada dato es independiente: si uno falla, los demas se conservan."""
    changes = {"archivos": [], "notas": [], "fuentes": []}
    try:
        changes = scan_changes(start, end)                      # primero: el registro se sobrescribe
    except Exception as e:
        changes["fuentes"].append(["Todas", f"no disponible: {e}"])
    data = {"total_archivos": len(changes["archivos"]), "archivos": changes["archivos"][:MAX_FILES],
            "notas": changes["notas"][:20], "fuentes": changes["fuentes"],
            "descarga": download_origin(path), "sha256": "", "tamano": 0, "llegada": 0}
    try:
        info = os.stat(path)
        data["tamano"], data["llegada"] = info.st_size, getattr(info, "st_birthtime", info.st_ctime)
        data["sha256"] = file_hash(path)
        data["firma"] = signature(path)
    except OSError:
        data["firma"] = "No se pudo leer el archivo"
    return data
