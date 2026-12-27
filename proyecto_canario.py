# -*- coding: utf-8 -*-
"""
CanaryDefender v4.0  (solo para laboratorio / VM con snapshot)

Cambios respecto a v3.5:
  - Deadlock corregido (LOG_LOCK separado de STATE_LOCK, que es RLock).
  - argtypes/restype en todas las llamadas ctypes (handles de 64 bits correctos).
  - Normalizacion \\Device\\HarddiskVolumeN -> C:\\ ; match solo por ruta completa.
  - Auditoria: GUID de subcategoria (independiente del idioma) + SACL por Set-Acl
    solo sobre los canarios, con verificacion y log de errores.
  - Eventos por EvtSubscribe (push) en vez de re-consultar el log en bucle.
  - Un solo OpenProcess; arbol suspendido en paralelo; verificacion de PID reutilizado.
  - Volcado/analisis en hilo aparte (cola). AUTO_KILL desactivado por defecto.
  - Exclusiones por nombre + ruta confiable; python.exe ya no esta protegido.
  - Modo critico / DACL extremo detrás de flag (HARDEN) y se revierte al salir.
  - Extractor de claves por bloques (sin f.read() completo).
  - Sin "except: pass" ciegos: todo error se registra.
"""
import os
import re
import html
import json
import base64
import filecmp
import shutil
import platform
import sys
import time
import queue
import ctypes
import hashlib
import zipfile
import threading
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import winreg
from ctypes import wintypes as w
from datetime import datetime, timezone

import canary_scripts_restore_all_ecc as restaurador
import incidentes
import informe
import recursos
import wannacry

# ----------------------------------------------------------------------------
# CONFIGURACION
# ----------------------------------------------------------------------------
BASE_DIR = r"C:\CanaryDefender"
LOG_FILE = os.path.join(BASE_DIR, "edr_audit.log")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")     # contiene el enlace secreto: no subir al repositorio

PROJECT = "Proyecto de Título"     # textos del encabezado de la ventana
AUTHOR = "Francisco Escobar"

# Inicio con Windows: la tarea corre como administrador, asi que usa una copia en una carpeta protegida.
TASK_NAME = "CanaryDefender"
INSTALLED_EXE = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "CanaryDefender", "CanaryDefender.exe")

HARDEN = False          # BreakOnTermination + DACL extremo (si el agente cae => BSOD)
AUTO_KILL = False       # False: deja el arbol suspendido y solo alerta
DUMP_ON_DETECT = True   # volcado de memoria del proceso raiz
INCLUDE_READ = False    # True audita lectura (muchos falsos positivos: AV, indexador...)
MIN_CANARIES = 1        # canarios distintos tocados por un PID antes de actuar
CANARY_MB = 5
USER_CANARIES = True    # senuelos tambien en Escritorio/Documentos/Descargas de cada usuario
POPUP = True            # ventana de aviso al suspender un proceso

CANARY_DIRS = [
    "C:\\",
    r"C:\Users\Public\Documents\Finanzas",
    r"C:\Users\Public\Desktop",
    r"C:\Users\Public\Documents",
    r"C:\Users\Public\Downloads",
]
# "!00_" queda primero en orden alfabetico y "zzz_" al final (por si se recorre al reves).
CANARY_BASENAMES = ["!00_reporte_anual_v0.docx", "!00_trampa_control.docx", "zzz_respaldo_finanzas.docx"]

CANARY_FILES = [
    os.path.normpath(os.path.join(d, n)) for d in CANARY_DIRS for n in CANARY_BASENAMES
]
CANARY_FULL_PATHS = {os.path.abspath(p).lower() for p in CANARY_FILES}

# WriteData, AppendData, DELETE, WRITE_DAC (+ ReadData opcional)
TRIGGER_MASKS = [0x2, 0x4, 0x10000, 0x40000]
if INCLUDE_READ:
    TRIGGER_MASKS.append(0x1)

# Un proceso solo se considera "protegido" si el nombre coincide Y vive en ruta confiable.
PROTECTED_EXES = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
    "lsass.exe", "svchost.exe", "winlogon.exe", "explorer.exe",
    "audiodg.exe", "dwm.exe", "taskhostw.exe", "sihost.exe",
    "searchindexer.exe", "msmpeng.exe", "fontdrvhost.exe", "ctfmon.exe",
}
TRUSTED_DIRS = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\explorer.exe",
    "c:\\programdata\\microsoft\\windows defender\\",
    "c:\\program files\\windows defender\\",
)

# ----------------------------------------------------------------------------
# DLLs, constantes y tipos
# ----------------------------------------------------------------------------
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
wevtapi = ctypes.WinDLL("wevtapi", use_last_error=True)
wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)

INVALID_HANDLE = ctypes.c_void_p(-1).value

PROCESS_TERMINATE = 0x0001
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_ALL_ACCESS = 0x001F0FFF
TH32CS_SNAPPROCESS = 0x00000002
HIGH_PRIORITY_CLASS = 0x00000080
SE_KERNEL_OBJECT = 6
DACL_SECURITY_INFORMATION = 0x00000004
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
SE_PRIVILEGE_ENABLED = 0x00000002
MiniDumpWithFullMemory = 0x00000002
EvtSubscribeToFutureEvents = 1
EvtSubscribeActionDeliver = 1
EvtRenderEventXml = 1
ERROR_INSUFFICIENT_BUFFER = 122
ProcessBreakOnTermination = 29
NO_WINDOW = 0x08000000          # CREATE_NO_WINDOW: los comandos auxiliares no abren consola

AUDIT_GUID_FILE_SYSTEM = "{0CCE921D-69AE-11D9-BED3-505054503030}"


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", w.DWORD), ("HighPart", w.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", w.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", w.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", w.DWORD),
        ("cntUsage", w.DWORD),
        ("th32ProcessID", w.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", w.DWORD),
        ("cntThreads", w.DWORD),
        ("th32ParentProcessID", w.DWORD),
        ("pcPriClassBase", w.LONG),
        ("dwFlags", w.DWORD),
        ("szExeFile", w.WCHAR * 260),
    ]


class WTS_SESSION_INFOW(ctypes.Structure):
    _fields_ = [("SessionId", w.DWORD), ("pWinStationName", w.LPWSTR), ("State", ctypes.c_int)]


EVT_SUBSCRIBE_CALLBACK = ctypes.WINFUNCTYPE(w.DWORD, ctypes.c_int, ctypes.c_void_p, w.HANDLE)

# --- kernel32
kernel32.GetCurrentProcess.restype = w.HANDLE
kernel32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
kernel32.OpenProcess.restype = w.HANDLE
kernel32.CloseHandle.argtypes = [w.HANDLE]
kernel32.CloseHandle.restype = w.BOOL
kernel32.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
kernel32.TerminateProcess.restype = w.BOOL
kernel32.SetPriorityClass.argtypes = [w.HANDLE, w.DWORD]
kernel32.SetPriorityClass.restype = w.BOOL
kernel32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
kernel32.CreateFileW.restype = w.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [w.DWORD, w.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = w.HANDLE
kernel32.Process32FirstW.argtypes = [w.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = w.BOOL
kernel32.Process32NextW.argtypes = [w.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = w.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = w.BOOL
kernel32.QueryDosDeviceW.argtypes = [w.LPCWSTR, w.LPWSTR, w.DWORD]
kernel32.QueryDosDeviceW.restype = w.DWORD
kernel32.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
kernel32.GetProcessTimes.restype = w.BOOL
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.LocalFree.restype = ctypes.c_void_p

# --- ntdll
ntdll.NtSuspendProcess.argtypes = [w.HANDLE]
ntdll.NtSuspendProcess.restype = ctypes.c_long
ntdll.NtResumeProcess.argtypes = [w.HANDLE]
ntdll.NtResumeProcess.restype = ctypes.c_long
ntdll.NtSetInformationProcess.argtypes = [w.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong]
ntdll.NtSetInformationProcess.restype = ctypes.c_long

# --- advapi32
advapi32.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
advapi32.OpenProcessToken.restype = w.BOOL
advapi32.LookupPrivilegeValueW.argtypes = [w.LPCWSTR, w.LPCWSTR, ctypes.POINTER(LUID)]
advapi32.LookupPrivilegeValueW.restype = w.BOOL
advapi32.AdjustTokenPrivileges.argtypes = [
    w.HANDLE, w.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES), w.DWORD, ctypes.c_void_p, ctypes.c_void_p
]
advapi32.AdjustTokenPrivileges.restype = w.BOOL
advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    w.LPCWSTR, w.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p
]
advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
advapi32.GetSecurityDescriptorDacl.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(w.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(w.BOOL)
]
advapi32.GetSecurityDescriptorDacl.restype = w.BOOL
advapi32.SetSecurityInfo.argtypes = [
    w.HANDLE, w.DWORD, w.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
]
advapi32.SetSecurityInfo.restype = w.DWORD

# --- dbghelp
dbghelp.MiniDumpWriteDump.argtypes = [
    w.HANDLE, w.DWORD, w.HANDLE, w.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
]
dbghelp.MiniDumpWriteDump.restype = w.BOOL

# --- wevtapi
wevtapi.EvtSubscribe.argtypes = [
    w.HANDLE, w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.HANDLE, ctypes.c_void_p,
    EVT_SUBSCRIBE_CALLBACK, w.DWORD
]
wevtapi.EvtSubscribe.restype = w.HANDLE
wevtapi.EvtRender.argtypes = [
    w.HANDLE, w.HANDLE, w.DWORD, w.DWORD, ctypes.c_void_p,
    ctypes.POINTER(w.DWORD), ctypes.POINTER(w.DWORD)
]
wevtapi.EvtRender.restype = w.BOOL
wevtapi.EvtClose.argtypes = [w.HANDLE]
wevtapi.EvtClose.restype = w.BOOL

# --- wtsapi32
wtsapi32.WTSEnumerateSessionsW.argtypes = [
    w.HANDLE, w.DWORD, w.DWORD, ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFOW)), ctypes.POINTER(w.DWORD)
]
wtsapi32.WTSEnumerateSessionsW.restype = w.BOOL
wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
wtsapi32.WTSFreeMemory.restype = None
wtsapi32.WTSSendMessageW.argtypes = [
    w.HANDLE, w.DWORD, w.LPWSTR, w.DWORD, w.LPWSTR, w.DWORD, w.DWORD, w.DWORD, ctypes.POINTER(w.DWORD), w.BOOL
]
wtsapi32.WTSSendMessageW.restype = w.BOOL

# ----------------------------------------------------------------------------
# Estado y log
# ----------------------------------------------------------------------------
LOG_LOCK = threading.Lock()      # solo para log()
STATE_LOCK = threading.RLock()   # para estructuras de estado
# Un proceso se identifica por (pid, hora de creacion): Windows reutiliza los PID.
HANDLED = set()                  # {(pid, creacion)} ya suspendidos o protegidos
TOUCHED = {}                     # (pid, creacion) -> set(canarios)
FAIL_COUNT = {}                  # pid -> intentos fallidos (para no inundar el log)
DUMP_QUEUE = queue.Queue()
UI_EVENTS = queue.Queue()        # avisos para la ventana: (tipo, datos...)
NOTIFY_QUEUE = queue.Queue()     # mensajes por enviar, en orden
DEVICE_MAP = {}

RE_DATA = re.compile(r"<Data Name=(?:'([^']+)'|\"([^\"]+)\")>([^<]*)</Data>")
RE_TIME = re.compile(r"<TimeCreated SystemTime=['\"]([^'\"]+)['\"]")
RE_SYSTIME = re.compile(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z")


def log(msg: str):
    line = f"[{datetime.now().strftime('%H:%M:%S.%f')[:-3]}] {msg}"
    with LOG_LOCK:
        print(line, flush=True)
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


def run_cmd(args, what: str) -> bool:
    try:
        r = subprocess.run(args, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL,
                           creationflags=NO_WINDOW, timeout=60)
    except Exception as e:
        log(f"[!] {what}: excepcion {e!r}")
        return False
    if r.returncode != 0:
        log(f"[!] {what} fallo (rc={r.returncode}): {(r.stdout or '').strip()} {(r.stderr or '').strip()}")
        return False
    return True


# ----------------------------------------------------------------------------
# Aviso en pantalla
# ----------------------------------------------------------------------------
def show_popup(title: str, text: str) -> int:
    """Muestra una ventana en cada sesion activa y no espera respuesta. Devuelve cuantas mostro.

    WTSSendMessage tambien funciona desde un servicio (sesion 0), a diferencia de MessageBox.
    """
    sessions, count, shown = ctypes.POINTER(WTS_SESSION_INFOW)(), w.DWORD(), 0
    if not wtsapi32.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(sessions), ctypes.byref(count)):
        log(f"[!] Popup: WTSEnumerateSessions err {ctypes.get_last_error()}")
        return 0
    try:
        for i in range(count.value):
            if sessions[i].State != 0:          # 0 = WTSActive
                continue
            resp = w.DWORD()
            # MB_ICONWARNING | MB_SYSTEMMODAL | MB_SETFOREGROUND; longitudes en bytes
            if wtsapi32.WTSSendMessageW(None, sessions[i].SessionId, title, len(title) * 2, text, len(text) * 2,
                                        0x30 | 0x1000 | 0x10000, 0, ctypes.byref(resp), False):
                shown += 1
            else:
                log(f"[!] Popup: sesion {sessions[i].SessionId} err {ctypes.get_last_error()}")
    finally:
        wtsapi32.WTSFreeMemory(sessions)
    return shown


def alert_user(pid: int, path: str, canary: str):
    try:
        show_popup(
            "CanaryDefender - Ransomware detenido",
            "Se detuvo un posible ransomware.\n\n"
            f"Programa: {os.path.basename(path) or 'desconocido'} (PID {pid})\n"
            f"Ruta: {path}\n"
            f"Archivo senuelo afectado: {canary}\n\n"
            "El programa quedo suspendido. No lo reanudes y avisa al administrador."
        )
    except Exception as e:
        log(f"[!] Popup: {e!r}")


# ----------------------------------------------------------------------------
# Notificaciones por Google Chat o Discord
# ----------------------------------------------------------------------------
def protect_base_dir():
    """Volcados, claves y configuracion son sensibles: solo SYSTEM y Administradores."""
    os.makedirs(BASE_DIR, exist_ok=True)
    run_cmd(["icacls", BASE_DIR, "/inheritance:r", "/grant:r",
             "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"], "icacls BASE_DIR")


def load_config() -> dict:
    config = {"notificar": False, "enlace": ""}
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        config["notificar"] = data.get("notificar") is True
        config["enlace"] = str(data.get("enlace") or "")
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError) as e:
        log(f"[!] No se pudo leer la configuracion: {e!r}")
    return config


def save_config(config: dict):
    protect_base_dir()
    tmp = CONFIG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)
    os.replace(tmp, CONFIG_FILE)


def webhook_service(url: str) -> str:
    """Nombre del servicio, o "" si el enlace no es un webhook de Google Chat o Discord."""
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname or ""
    except ValueError:
        return ""
    if u.scheme != "https":
        return ""
    if host == "chat.googleapis.com" and re.fullmatch(r"/v1/spaces/[^/]+/messages", u.path) and "token=" in u.query:
        return "Google Chat"
    if host in ("discord.com", "discordapp.com") and u.path.startswith("/api/webhooks/"):
        return "Discord"
    return ""


def send_message(url: str, text: str):
    """Envia un mensaje o lanza RuntimeError con el motivo. Nunca incluye el enlace en el error."""
    service = webhook_service(url)
    if not service:
        raise RuntimeError("el enlace no es un webhook de Google Chat o Discord")
    body = {"content": text, "allowed_mentions": {"parse": []}} if service == "Discord" else {"text": text}
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST", headers={
        "Content-Type": "application/json; charset=UTF-8", "User-Agent": "CanaryDefender/4"})
    try:
        with urllib.request.urlopen(req, timeout=10):
            pass
    except urllib.error.HTTPError as e:
        hint = ", revisa el enlace" if e.code in (400, 401, 403, 404) else ""
        raise RuntimeError(f"error {e.code} de {service}{hint}") from None
    except (OSError, ValueError):
        raise RuntimeError(f"sin conexión con {service}") from None


def notify(text: str):
    """Encola el mensaje: lo envia otro hilo, en orden, para no demorar la deteccion."""
    NOTIFY_QUEUE.put(text)
    with STATE_LOCK:
        if not any(t.name == "notificacion" for t in threading.enumerate()):
            threading.Thread(target=notify_worker, name="notificacion", daemon=True).start()


def notify_worker():
    while True:
        text = NOTIFY_QUEUE.get()
        try:
            config = load_config()
            if not config["notificar"]:
                continue
            error = ""
            for wait in (0, 3, 10):
                time.sleep(wait)
                try:
                    send_message(config["enlace"], text)
                    log("[+] Notificacion enviada.")
                    break
                except RuntimeError as e:
                    error = e
            else:
                log(f"[!] Notificacion no enviada: {error}")
        except Exception as e:
            log(f"[!] Notificacion: {type(e).__name__}")


def threat_message(pid: int, path: str, canary: str) -> str:
    return (f"🚨 *Posible ransomware detenido*\n"
            f"Equipo: {platform.node()}\n"
            f"Fecha: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}\n"
            f"Programa: `{path}` (PID {pid})\n"
            f"Señuelo afectado: `{canary}`\n"
            "Estado: suspendido, analizando su memoria")


def analysis_message(pid: int, keys: str) -> str:
    result = ("🔑 Se encontraron posibles claves. Pruébalas en la pestaña Descifrar archivos." if keys
              else "No se encontraron claves en su memoria.")
    return f"🔎 *Análisis terminado* en {platform.node()} (PID {pid})\n{result}"


# ----------------------------------------------------------------------------
# Privilegios / endurecimiento
# ----------------------------------------------------------------------------
def enable_privilege(priv_name: str) -> bool:
    hToken = w.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(hToken)
    ):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, priv_name, ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
        ok = advapi32.AdjustTokenPrivileges(hToken, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None)
        return bool(ok) and ctypes.get_last_error() == 0
    finally:
        kernel32.CloseHandle(hToken)


def set_critical_process(enable: bool) -> bool:
    enable_privilege("SeDebugPrivilege")
    flag = ctypes.c_ulong(1 if enable else 0)
    status = ntdll.NtSetInformationProcess(
        kernel32.GetCurrentProcess(), ProcessBreakOnTermination, ctypes.byref(flag), ctypes.sizeof(flag)
    )
    return status == 0


def harden_process_dacl_extreme():
    sddl = "D:P(D;;0x0829;;;WD)(A;;GA;;;SY)"
    pSecDesc = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(pSecDesc), None):
        log(f"[!] DACL: no se pudo convertir SDDL (err {ctypes.get_last_error()})")
        return
    try:
        pDacl = ctypes.c_void_p()
        present, defaulted = w.BOOL(), w.BOOL()
        if advapi32.GetSecurityDescriptorDacl(
            pSecDesc, ctypes.byref(present), ctypes.byref(pDacl), ctypes.byref(defaulted)
        ):
            rc = advapi32.SetSecurityInfo(
                kernel32.GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                None, None, pDacl, None
            )
            if rc != 0:
                log(f"[!] DACL: SetSecurityInfo rc={rc}")
    finally:
        kernel32.LocalFree(pSecDesc)


# ----------------------------------------------------------------------------
# Canarios y auditoria
# ----------------------------------------------------------------------------
def create_legible_docx(filepath: str, target_mb: int = 5):
    if os.path.exists(filepath) and os.path.getsize(filepath) >= (target_mb * 1024 * 1024 // 2):
        return
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>'
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '</Relationships>'
    )
    parrafo = (
        "<w:p><w:r><w:t>"
        "CONFIDENCIAL - REPORTE ANUAL FINANZAS CANARYDEFENDER 2026. "
        "Documento real legible para validacion forense post-descifrado. "
        "Balance auditado: $1,450,000 USD - Estado: VERIFICADO."
        "</w:t></w:r></w:p>\n"
    )
    repeats = max(1, (target_mb * 1024 * 1024) // len(parrafo))
    cuerpo_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:body>' + (parrafo * repeats) + '</w:body></w:document>'
    )
    with zipfile.ZipFile(filepath, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", cuerpo_xml)


def apply_sacl(paths) -> None:
    """Aplica SACL a cada canario con Set-Acl (SID S-1-1-0 = Everyone, sin depender del idioma)."""
    rights = "WriteData,AppendData,Delete,ChangePermissions"
    if INCLUDE_READ:
        rights += ",ReadData"
    ps_paths = ",".join("'" + p.replace("'", "''") + "'" for p in paths)
    script = f"""
$ErrorActionPreference = 'Stop'
$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
foreach ($p in @({ps_paths})) {{
  try {{
    $acl = Get-Acl -LiteralPath $p -Audit
    $rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, '{rights}', 'None', 'None', 'Success')
    $acl.AddAuditRule($rule)
    Set-Acl -LiteralPath $p -AclObject $acl
    $n = (Get-Acl -LiteralPath $p -Audit).Audit.Count
    "OK|$p|reglas_auditoria=$n"
  }} catch {{ "FAIL|$p|$($_.Exception.Message)" }}
}}
"""
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL,
            creationflags=NO_WINDOW, timeout=120
        )
    except Exception as e:
        log(f"[!] SACL: excepcion {e!r}")
        return
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("OK|"):
            log(f"[+] SACL {line[3:]}")
        elif line.startswith("FAIL|"):
            log(f"[!] SACL {line[5:]}")
    if r.returncode != 0:
        log(f"[!] SACL: powershell rc={r.returncode} {(r.stderr or '').strip()}")


def user_folders() -> list:
    """Escritorio, Documentos y Descargas de cada usuario local (perfiles S-1-5-21-*).

    Se omiten las carpetas dentro de OneDrive: los senuelos se subirian a la nube y el
    sincronizador podria ser suspendido por error.
    """
    base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    shell = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    values = {
        "Desktop": "Desktop",
        "Personal": "Documents",
        "{374DE290-123F-4565-9164-39C4925E467B}": "Downloads",
    }
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as k:
            sids = [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
    except OSError as e:
        log(f"[!] No se pudieron listar los perfiles: {e!r}")
        return out
    for sid in sids:
        if not sid.startswith("S-1-5-21-") or sid.endswith(".bak"):
            continue
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "\\" + sid) as k:
                profile = os.path.expandvars(winreg.QueryValueEx(k, "ProfileImagePath")[0])
        except OSError as e:
            log(f"[!] Perfil {sid}: {e!r}")
            continue
        for value, default in values.items():
            folder = os.path.join(profile, default)
            try:    # carpeta movida por el usuario (solo visible si tiene la sesion iniciada)
                with winreg.OpenKey(winreg.HKEY_USERS, sid + "\\" + shell) as k:
                    raw = winreg.QueryValueEx(k, value)[0]
                folder = re.sub("%USERPROFILE%", lambda _: profile, raw, flags=re.I)
            except OSError:
                pass
            if "onedrive" in folder.lower():
                log(f"[*] Sin senuelos en {folder} (OneDrive)")
            elif os.path.isdir(folder):
                out.append(os.path.normpath(folder))
    return out


def add_user_canaries():
    for d in user_folders():
        for n in CANARY_BASENAMES:
            p = os.path.join(d, n)
            if os.path.abspath(p).lower() not in CANARY_FULL_PATHS:
                CANARY_FILES.append(p)
                CANARY_FULL_PATHS.add(os.path.abspath(p).lower())


def setup_environment(canary_mb: int):
    protect_base_dir()

    for d in CANARY_DIRS:
        os.makedirs(d, exist_ok=True)
    if USER_CANARIES:
        add_user_canaries()
    for cf in CANARY_FILES:
        if not os.path.exists(cf):
            log(f"[*] Generando canario: {cf} ({canary_mb}MB)")
        try:
            create_legible_docx(cf, target_mb=canary_mb)
        except OSError as e:
            log(f"[!] No se pudo crear {cf}: {e!r}")

    # GUID => funciona en cualquier idioma de Windows
    run_cmd(["auditpol", "/set", f"/subcategory:{AUDIT_GUID_FILE_SYSTEM}",
             "/success:enable", "/failure:enable"], "auditpol File System")

    existing = [p for p in CANARY_FILES if os.path.exists(p)]
    apply_sacl(existing)


# ----------------------------------------------------------------------------
# Rutas
# ----------------------------------------------------------------------------
def build_device_map():
    buf = ctypes.create_unicode_buffer(512)
    for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
        if kernel32.QueryDosDeviceW(f"{letter}:", buf, 512):
            DEVICE_MAP[buf.value.lower()] = f"{letter}:"


def normalize_object_name(raw: str) -> str:
    p = raw.strip().lower()
    for dev, drv in DEVICE_MAP.items():
        if p.startswith(dev + "\\"):
            return os.path.normpath(drv.lower() + p[len(dev):])
    for prefix in ("\\??\\", "\\\\?\\"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return os.path.normpath(p)


# ----------------------------------------------------------------------------
# Procesos
# ----------------------------------------------------------------------------
def filetime_to_unix(ft: w.FILETIME) -> float:
    v = (ft.dwHighDateTime << 32) | ft.dwLowDateTime
    return (v - 116444736000000000) / 1e7


def proc_path(h) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    size = w.DWORD(1024)
    if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
        return buf.value
    return ""


def proc_create_time(h) -> float:
    c, e, k, u = w.FILETIME(), w.FILETIME(), w.FILETIME(), w.FILETIME()
    if kernel32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
        return filetime_to_unix(c)
    return 0.0


def is_protected(pid: int, path: str) -> bool:
    if pid <= 4 or pid == os.getpid():
        return True
    name = os.path.basename(path).lower()
    if name in PROTECTED_EXES:
        p = path.lower()
        return any(p.startswith(t) for t in TRUSTED_DIRS)
    return False


def pid_create_time(pid: int) -> float:
    """Hora de creacion del proceso, o 0.0 si no existe o no se puede consultar."""
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return 0.0
    try:
        return proc_create_time(h)
    finally:
        kernel32.CloseHandle(h)


def log_failure(pid: int, msg: str):
    """Registra el primer fallo de un PID y luego uno de cada 50."""
    with STATE_LOCK:
        n = FAIL_COUNT[pid] = FAIL_COUNT.get(pid, 0) + 1
    if n == 1 or n % 50 == 0:
        log(f"[-] PID {pid} no suspendido (intento {n}): {msg}")


def suspend_pid(pid: int, evt_ts: float = 0.0):
    """Un unico OpenProcess. Devuelve (estado, ruta): 'ok' | 'protected' | 'reused' | 'fail'."""
    if is_protected(pid, ""):                 # System o el propio agente
        return "protected", "PID reservado"
    h = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return "fail", f"OpenProcess err {ctypes.get_last_error()}"
    try:
        path = proc_path(h)
        if is_protected(pid, path):
            return "protected", path
        if evt_ts:
            ct = proc_create_time(h)
            if ct and ct > evt_ts + 1.0:      # el proceso nacio despues del evento => PID reutilizado
                return "reused", path
        status = ntdll.NtSuspendProcess(h)
        return ("ok" if status == 0 else "fail"), path or f"NtSuspendProcess status {status:#x}"
    finally:
        kernel32.CloseHandle(h)


def process_parents() -> dict:
    """{pid: pid del padre} de todos los procesos."""
    parents = {}
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (None, INVALID_HANDLE):
        return {}
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                parents[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return parents


def get_descendant_pids(root_pid: int):
    children = {}
    for child, parent in process_parents().items():
        children.setdefault(parent, []).append(child)
    out, stack, seen = [], list(children.get(root_pid, [])), {root_pid}
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        out.append(cur)
        stack.extend(children.get(cur, []))
    return out


def describe_parent(pid: int) -> str:
    """Programa que inicio el proceso. Descarta un PID reutilizado: el padre debe ser mas antiguo."""
    parent = process_parents().get(pid, 0)
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, parent) if parent else None
    if not h:
        return "El programa que lo inició ya no está abierto"
    try:
        if proc_create_time(h) > pid_create_time(pid):
            return "El programa que lo inició ya no está abierto"
        return f"{proc_path(h) or 'desconocido'} (PID {parent})"
    finally:
        kernel32.CloseHandle(h)


def process_user(pid: int) -> str:
    """Cuenta que ejecuta el proceso, como EQUIPO\\usuario."""
    advapi32.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    advapi32.LookupAccountSidW.argtypes = [w.LPCWSTR, ctypes.c_void_p, w.LPWSTR, ctypes.POINTER(w.DWORD), w.LPWSTR,
                                           ctypes.POINTER(w.DWORD), ctypes.POINTER(ctypes.c_int)]
    h, token = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid), w.HANDLE()
    if not h:
        return ""
    try:
        if not advapi32.OpenProcessToken(h, 0x0008, ctypes.byref(token)):       # TOKEN_QUERY
            return ""
        buf, got = ctypes.create_string_buffer(256), w.DWORD()
        name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        n1, n2, kind = w.DWORD(256), w.DWORD(256), ctypes.c_int()
        ok = advapi32.GetTokenInformation(token, 1, buf, 256, ctypes.byref(got))
        sid = ctypes.c_void_p.from_buffer(buf)          # TOKEN_USER empieza con el puntero al SID
        if ok and advapi32.LookupAccountSidW(None, sid, name, ctypes.byref(n1), domain, ctypes.byref(n2),
                                             ctypes.byref(kind)):
            return f"{domain.value}\\{name.value}"
        return ""
    finally:
        if token:
            kernel32.CloseHandle(token)
        kernel32.CloseHandle(h)


def update_incident(incident_id: str, **data):
    """Un fallo al guardar no debe interrumpir la respuesta al ataque."""
    if not incident_id:
        return
    try:
        incidentes.update(BASE_DIR, incident_id, **data)
    except (OSError, ValueError) as e:
        log(f"[!] No se pudo actualizar {incident_id}: {e!r}")


def collect_evidence(incident_id: str, pid: int, path: str, start: float, end: float):
    try:
        evidence = incidentes.collect(path, start, end)
        try:
            evidence["llaves"] = incidentes.keep_key_files(BASE_DIR, incident_id, evidence["llaves"])
        except OSError as e:
            evidence["llaves"] = []
            log(f"[!] No se pudieron copiar las claves del ransomware: {e!r}")
        update_incident(incident_id, evidencia=evidence, usuario=process_user(pid), padre=describe_parent(pid))
        log(f"[+] Evidencia guardada en {incident_id}: {evidence['total_archivos']} archivo(s) cifrado(s) detectado(s)")
    except Exception as e:
        log(f"[!] Evidencia: {e!r}")
    finally:
        UI_EVENTS.put(("evidencia", incident_id))


def handle_threat(pid: int, canary: str, mask_str: str, evt_ts: float):
    created = pid_create_time(pid)
    if not created and pid > 4:
        log_failure(pid, f"el proceso ya termino o no es accesible, canario={canary}")
        return
    if created and evt_ts and created > evt_ts + 1.0:
        log_failure(pid, f"PID reutilizado por otro proceso, canario={canary}")
        return

    key = (pid, created)
    with STATE_LOCK:
        if key in HANDLED:
            return
        touched = TOUCHED.setdefault(key, set())
        touched.add(canary)
        if len(touched) < MIN_CANARIES:
            return
        HANDLED.add(key)          # reserva: evita suspender dos veces el mismo proceso

    state, info = suspend_pid(pid, evt_ts)
    suspended = time.time()
    latency_ms = (suspended - evt_ts) * 1000 if evt_ts else -1
    if state == "protected":
        log(f"[-] PID {pid} no suspendido: protected ({info}) canario={canary}")
        return
    if state != "ok":
        with STATE_LOCK:
            HANDLED.discard(key)  # el proximo evento vuelve a intentarlo
        log_failure(pid, f"{state} ({info}) canario={canary}")
        return
    log(f"[!!!] SUSPENDIDO PID {pid} ({info}) mask={mask_str} canario={canary} "
        f"latencia_evento->suspension={latency_ms:.0f} ms")

    # Descendientes en paralelo
    tree = [pid]
    descendants = get_descendant_pids(pid)
    results = {}

    def _suspend_child(cpid):
        results[cpid] = suspend_pid(cpid)

    threads = [threading.Thread(target=_suspend_child, args=(c,), daemon=True) for c in descendants]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    for cpid, (st, cinfo) in results.items():
        if st == "ok":
            tree.append(cpid)
            log(f"[!!!] Hijo suspendido PID {cpid} ({cinfo})")
    with STATE_LOCK:
        HANDLED.update((p, pid_create_time(p)) for p in tree[1:])

    identities, contained = [(p, pid_create_time(p)) for p in tree], time.time()
    incident_id = ""
    try:
        incident_id = incidentes.create(BASE_DIR, pid=pid, programa=info, canario=canary, inicio=created or suspended,
                                        evento=evt_ts, suspension=suspended, arbol=identities)
    except (OSError, ValueError) as e:
        log(f"[!] No se pudo guardar el incidente: {e!r}")
    UI_EVENTS.put(("amenaza", pid, info, identities, incident_id))
    DUMP_QUEUE.put((pid, tree, info, incident_id))
    threading.Thread(target=collect_evidence, args=(incident_id, pid, info, created or suspended, contained),
                     name="evidencia", daemon=True).start()
    notify(threat_message(pid, info, canary))
    if POPUP:       # en otro hilo: el aviso no debe demorar la siguiente deteccion
        threading.Thread(target=alert_user, args=(pid, info, canary), daemon=True).start()


# ----------------------------------------------------------------------------
# Volcado / analisis (hilo aparte)
# ----------------------------------------------------------------------------
KEY_RE = re.compile(rb'(?<![0-9a-fA-F])[0-9A-Fa-f]{64}(?![0-9a-fA-F])')
# UTF-16LE (cadenas de .NET, PowerShell y la API de Windows): cada caracter va seguido de 0x00.
KEY_RE_UTF16 = re.compile(rb'(?<![0-9a-fA-F]\x00)(?:[0-9A-Fa-f]\x00){64}(?![0-9a-fA-F]\x00)')


def extract_keys_from_dump(dmp_path: str, pid: int) -> str:
    """Busca cadenas hex de 64 chars (ASCII y UTF-16LE) por bloques. Para claves binarias usa aeskeyfind/YARA.

    Devuelve la ruta del archivo de claves, o "" si no encontro ninguna.
    """
    CHUNK, OVERLAP = 64 * 1024 * 1024, 256   # OVERLAP > 128 bytes (64 chars UTF-16)
    found, tail = {}, b""
    try:
        with open(dmp_path, "rb") as f:
            while True:
                blk = f.read(CHUNK)
                if not blk:
                    break
                data = tail + blk
                for rx in (KEY_RE, KEY_RE_UTF16):
                    for m in rx.finditer(data):
                        s = m.group(0).replace(b"\x00", b"").decode("ascii")
                        if len(set(s.lower())) > 6:
                            found.setdefault(s, None)
                tail = data[-OVERLAP:]
                if len(found) > 5000:
                    break
    except OSError as e:
        log(f"[!] Error analizando dump: {e!r}")
        return ""
    if not found:
        log("[-] EXTRACTOR: sin cadenas hex de 64 chars (normal si la clave esta en bytes crudos).")
        return ""
    out_txt = os.path.join(BASE_DIR, f"Recovered_Keys_PID_{pid}.txt")
    with open(out_txt, "w", encoding="utf-8") as out:
        for c in found:
            out.write(f"SeedHex64: {c}\nSHA256: {hashlib.sha256(bytes.fromhex(c)).hexdigest()}\n---\n")
    log(f"[+] EXTRACTOR: {len(found)} candidata(s) en {out_txt}")
    return out_txt


def dump_process(pid: int) -> str:
    dmp_path = os.path.join(BASE_DIR, f"Dump_PID_{pid}_{int(time.time())}.dmp")
    h = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not h:
        log(f"[!] Dump: OpenProcess PID {pid} err {ctypes.get_last_error()}")
        return ""
    try:
        hf = kernel32.CreateFileW(dmp_path, 0x40000000, 0, None, 2, 0x80, None)
        if hf in (None, INVALID_HANDLE):
            log(f"[!] Dump: CreateFileW err {ctypes.get_last_error()}")
            return ""
        try:
            ok = dbghelp.MiniDumpWriteDump(h, pid, hf, MiniDumpWithFullMemory, None, None, None)
        finally:
            kernel32.CloseHandle(hf)
        if not ok:
            log(f"[!] MiniDumpWriteDump fallo PID {pid}: {ctypes.get_last_error()}")
            return ""
        log(f"[+] Volcado OK PID {pid}: {os.path.getsize(dmp_path)} bytes -> {dmp_path}")
        return dmp_path
    finally:
        kernel32.CloseHandle(h)


def dump_worker():
    while True:
        root_pid, tree, path, incident_id = DUMP_QUEUE.get()
        keys = dmp = ""
        try:
            if DUMP_ON_DETECT:
                dmp = dump_process(root_pid)
                if dmp:
                    keys = extract_keys_from_dump(dmp, root_pid)
            if AUTO_KILL:
                for p in tree:
                    h = kernel32.OpenProcess(PROCESS_TERMINATE, False, p)
                    if h:
                        kernel32.TerminateProcess(h, 1)
                        kernel32.CloseHandle(h)
                        log(f"[+] PID {p} terminado.")
            else:
                log(f"[*] Arbol {tree} queda SUSPENDIDO ({path}). "
                    f"Terminar: Stop-Process -Id {root_pid} -Force | Reanudar: usa Process Explorer/NtResumeProcess.")
        except Exception as e:
            log(f"[!] dump_worker: {e!r}")
        finally:
            result = {"analisis": time.time(), "volcado": dmp or "", "claves": keys}
            try:
                result["n_claves"] = len(restaurador.load_seeds(keys)) if keys else 0
            except (OSError, ValueError):
                pass
            if AUTO_KILL:
                result.update(terminado=time.time(), terminado_por="CanaryDefender")
            update_incident(incident_id, **result)
            UI_EVENTS.put(("analizado", root_pid, keys))
            if DUMP_ON_DETECT:
                notify(analysis_message(root_pid, keys))
            DUMP_QUEUE.task_done()


# ----------------------------------------------------------------------------
# Eventos (push)
# ----------------------------------------------------------------------------
def render_event_xml(hEvent) -> str:
    used, cnt = w.DWORD(), w.DWORD()
    size = 8192
    for _ in range(2):
        buf = ctypes.create_unicode_buffer(size // 2)
        if wevtapi.EvtRender(None, hEvent, EvtRenderEventXml, size, buf, ctypes.byref(used), ctypes.byref(cnt)):
            return buf.value
        if ctypes.get_last_error() == ERROR_INSUFFICIENT_BUFFER:
            size = used.value + 2
            continue
        break
    return ""


def parse_systime(s: str) -> float:
    m = RE_SYSTIME.match(s)
    if not m:
        return 0.0
    frac = (m.group(7) or "0")[:6].ljust(6, "0")
    dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                  int(m.group(4)), int(m.group(5)), int(m.group(6)), int(frac), tzinfo=timezone.utc)
    return dt.timestamp()


def on_event(action, ctx, hEvent):
    if action != EvtSubscribeActionDeliver:
        log(f"[!] EvtSubscribe action={action} (error en la suscripcion)")
        return 0
    try:
        xml = render_event_xml(hEvent)
        if not xml:
            return 0
        data = {}
        for m in RE_DATA.finditer(xml):
            data[m.group(1) or m.group(2)] = m.group(3)
        raw_obj = data.get("ObjectName", "")
        if not raw_obj:
            return 0
        norm = normalize_object_name(html.unescape(raw_obj))
        if norm not in CANARY_FULL_PATHS:
            return 0
        mask_str = data.get("AccessMask", "0x0")
        if not any(int(mask_str, 16) & m for m in TRIGGER_MASKS):
            return 0
        pid = int(data.get("ProcessId", "0x0"), 16)
        tm = RE_TIME.search(xml)
        evt_ts = parse_systime(tm.group(1)) if tm else 0.0
        handle_threat(pid, norm, mask_str, evt_ts)
    except Exception as e:
        log(f"[!] on_event: {e!r}")
    return 0


_CALLBACK = EVT_SUBSCRIBE_CALLBACK(on_event)   # referencia global: evita que el GC lo libere


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def start_dump_worker():
    if not any(t.name == "volcado" for t in threading.enumerate()):
        threading.Thread(target=dump_worker, name="volcado", daemon=True).start()


def run_agent(stop: threading.Event):
    """Vigila los senuelos hasta que se active stop. La ventana lo ejecuta en un hilo."""
    os.makedirs(BASE_DIR, exist_ok=True)
    enable_privilege("SeDebugPrivilege")
    enable_privilege("SeSecurityPrivilege")
    kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), HIGH_PRIORITY_CLASS)
    build_device_map()
    setup_environment(CANARY_MB)

    start_dump_worker()

    hSub = wevtapi.EvtSubscribe(
        None, None, "Security", "*[System[(EventID=4663)]]",
        None, None, _CALLBACK, EvtSubscribeToFutureEvents
    )
    if not hSub:
        log(f"[!] EvtSubscribe fallo (err {ctypes.get_last_error()}). "
            f"Necesita SeSecurityPrivilege / ejecutar como admin.")
        return

    log("=== CanaryDefender v4.0 ACTIVO ===")
    log(f"[*] PID {os.getpid()} | canarios: {len(CANARY_FILES)} | AUTO_KILL={AUTO_KILL} "
        f"| HARDEN={HARDEN} | READ={INCLUDE_READ} | MIN_CANARIES={MIN_CANARIES}")

    if HARDEN:
        if set_critical_process(True):
            log("[!] Proceso critico ACTIVADO (si el agente muere => BSOD).")
        harden_process_dacl_extreme()

    UI_EVENTS.put(("activo",))
    try:
        stop.wait()
    finally:
        if HARDEN:
            set_critical_process(False)   # evita BSOD al salir limpiamente
        wevtapi.EvtClose(hSub)
        log("[*] Agente detenido.")


def terminate_tree(tree) -> int:
    """Termina procesos suspendidos. Comprueba la hora de creacion para no cerrar un PID reutilizado."""
    done = 0
    for pid, created in tree:
        if not created or pid_create_time(pid) != created:
            continue
        h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
        if not h:
            log(f"[!] No se pudo abrir PID {pid}: err {ctypes.get_last_error()}")
            continue
        try:
            if kernel32.TerminateProcess(h, 1):
                done += 1
                log(f"[+] PID {pid} terminado.")
            else:
                log(f"[!] No se pudo terminar PID {pid}: err {ctypes.get_last_error()}")
        finally:
            kernel32.CloseHandle(h)
    return done


# ----------------------------------------------------------------------------
# Ventana: proteccion y descifrado en un solo programa
# ----------------------------------------------------------------------------
class UiStream:
    """Reemplaza stdout: envia el texto a la ventana, separado por el hilo que lo escribe."""

    def write(self, text: str) -> int:
        target = "descifrado" if threading.current_thread().name == "descifrado" else "registro"
        UI_EVENTS.put(("texto", target, text))
        return len(text)

    def flush(self):
        pass


def newest_key_file() -> str:
    try:
        files = [os.path.join(BASE_DIR, n) for n in os.listdir(BASE_DIR)
                 if re.fullmatch(r"Recovered_Keys_PID_\d+\.txt", n)]
    except OSError:
        return ""
    return max(files, key=os.path.getmtime, default="")


# ----------------------------------------------------------------------------
# Inicio con Windows (tarea programada: no pide permisos en cada inicio)
# ----------------------------------------------------------------------------
def task_exists(name: str = TASK_NAME) -> bool:
    try:
        return subprocess.run(["schtasks", "/Query", "/TN", name], capture_output=True, stdin=subprocess.DEVNULL,
                              creationflags=NO_WINDOW, timeout=30).returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def create_logon_task(exe: str, name: str = TASK_NAME) -> bool:
    """Crea la tarea con XML: schtasks por si solo la detendria a las 72 horas o al usar bateria."""
    user = html.escape(f"{os.environ.get('USERDOMAIN', '.')}\\{os.environ.get('USERNAME', '')}")
    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType>
    <RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>4</Priority></Settings>
  <Actions Context="Author"><Exec><Command>{html.escape(exe)}</Command>
    <Arguments>--segundo-plano</Arguments></Exec></Actions>
</Task>"""
    protect_base_dir()
    path = os.path.join(BASE_DIR, "tarea.xml")
    with open(path, "w", encoding="utf-16") as f:
        f.write(xml)
    try:
        return run_cmd(["schtasks", "/Create", "/F", "/TN", name, "/XML", path], "crear tarea de inicio")
    finally:
        os.remove(path)


def delete_logon_task(name: str = TASK_NAME) -> bool:
    return run_cmd(["schtasks", "/Delete", "/F", "/TN", name], "quitar tarea de inicio")


def running_installed() -> bool:
    return os.path.normcase(os.path.abspath(sys.executable)) == os.path.normcase(INSTALLED_EXE)


def install_copy():
    """Copia este .exe a Archivos de programa, si no es ya el mismo."""
    if running_installed() or (os.path.exists(INSTALLED_EXE)
                               and filecmp.cmp(sys.executable, INSTALLED_EXE, shallow=False)):
        return
    os.makedirs(os.path.dirname(INSTALLED_EXE), exist_ok=True)
    shutil.copyfile(sys.executable, INSTALLED_EXE + ".nuevo")
    os.replace(INSTALLED_EXE + ".nuevo", INSTALLED_EXE)
    log(f"[+] Copia para el inicio con Windows actualizada: {INSTALLED_EXE}")


def set_autostart(enable: bool):
    """Activa o quita el inicio con Windows. Lanza RuntimeError con el motivo si no puede."""
    if enable:
        if not getattr(sys, "frozen", False):
            raise RuntimeError("solo disponible en CanaryDefender.exe")
        try:
            install_copy()
        except OSError as e:
            raise RuntimeError(f"no se pudo copiar el programa: {e.strerror}") from None
        if not create_logon_task(INSTALLED_EXE):
            raise RuntimeError("no se pudo crear la tarea, revisa el registro")
    else:
        if task_exists() and not delete_logon_task():
            raise RuntimeError("no se pudo quitar la tarea, revisa el registro")
        if not running_installed():
            shutil.rmtree(os.path.dirname(INSTALLED_EXE), ignore_errors=True)


# ----------------------------------------------------------------------------
# Icono junto al reloj
# ----------------------------------------------------------------------------
WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", w.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", w.HINSTANCE), ("hIcon", w.HANDLE),
                ("hCursor", w.HANDLE), ("hbrBackground", w.HANDLE), ("lpszMenuName", w.LPCWSTR),
                ("lpszClassName", w.LPCWSTR)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT),
                ("uCallbackMessage", w.UINT), ("hIcon", w.HANDLE), ("szTip", w.WCHAR * 128),
                ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", w.WCHAR * 256),
                ("uVersion", w.UINT), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                ("guidItem", w.DWORD * 4), ("hBalloonIcon", w.HANDLE)]


class TrayIcon:
    """Icono con menu. Corre en su propio hilo y avisa a la ventana por UI_EVENTS."""
    WM_DESTROY, WM_CLOSE, WM_TIMER, WM_CALLBACK = 0x0002, 0x0010, 0x0113, 0x8001
    ADD, MODIFY, DELETE = 0, 1, 2

    def __init__(self):
        self.hwnd, self.visible, self.active, self.icon = None, False, False, None
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, name="bandeja", daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self._create()
        except Exception as e:
            log(f"[!] No se pudo crear el icono junto al reloj: {e!r}")
            return
        finally:
            self.ready.set()
        msg = w.MSG()
        while self.user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.user32.TranslateMessage(ctypes.byref(msg))
            self.user32.DispatchMessageW(ctypes.byref(msg))

    def _create(self):
        u = self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        for name, res, args in (
                ("RegisterClassW", w.ATOM, [ctypes.POINTER(WNDCLASSW)]),
                ("CreateWindowExW", w.HWND, [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD] + [ctypes.c_int] * 4
                 + [w.HWND, w.HANDLE, w.HINSTANCE, w.LPVOID]),
                ("DefWindowProcW", ctypes.c_ssize_t, [w.HWND, w.UINT, w.WPARAM, w.LPARAM]),
                ("GetMessageW", ctypes.c_int, [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]),
                ("TranslateMessage", w.BOOL, [ctypes.POINTER(w.MSG)]),
                ("DispatchMessageW", ctypes.c_ssize_t, [ctypes.POINTER(w.MSG)]),
                ("PostMessageW", w.BOOL, [w.HWND, w.UINT, w.WPARAM, w.LPARAM]),
                ("DestroyWindow", w.BOOL, [w.HWND]),
                ("PostQuitMessage", None, [ctypes.c_int]),
                ("RegisterWindowMessageW", w.UINT, [w.LPCWSTR]),
                ("ChangeWindowMessageFilterEx", w.BOOL, [w.HWND, w.UINT, w.DWORD, w.LPVOID]),
                ("SetTimer", ctypes.c_size_t, [w.HWND, ctypes.c_size_t, w.UINT, w.LPVOID]),
                ("KillTimer", w.BOOL, [w.HWND, ctypes.c_size_t]),
                ("CreateIconFromResourceEx", w.HANDLE, [ctypes.c_char_p, w.DWORD, w.BOOL, w.DWORD,
                                                        ctypes.c_int, ctypes.c_int, w.UINT]),
                ("LoadIconW", w.HANDLE, [w.HINSTANCE, w.LPVOID]),
                ("CreatePopupMenu", w.HANDLE, []),
                ("AppendMenuW", w.BOOL, [w.HANDLE, w.UINT, ctypes.c_size_t, w.LPCWSTR]),
                ("SetMenuDefaultItem", w.BOOL, [w.HANDLE, w.UINT, w.UINT]),
                ("TrackPopupMenu", ctypes.c_int, [w.HANDLE, w.UINT] + [ctypes.c_int] * 3 + [w.HWND, w.LPVOID]),
                ("DestroyMenu", w.BOOL, [w.HANDLE]),
                ("GetCursorPos", w.BOOL, [ctypes.POINTER(w.POINT)]),
                ("SetForegroundWindow", w.BOOL, [w.HWND])):
            fn = getattr(u, name)
            fn.restype, fn.argtypes = res, args
        self.shell32.Shell_NotifyIconW.restype = w.BOOL
        self.shell32.Shell_NotifyIconW.argtypes = [w.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]

        png = base64.b64decode(recursos.ICON)
        self.icon = (u.CreateIconFromResourceEx(png, len(png), True, 0x00030000, 0, 0, 0)
                     or u.LoadIconW(None, 32518))       # IDI_SHIELD
        self.proc = WNDPROC(self._on_message)           # la referencia evita que se libere
        cls = WNDCLASSW(lpfnWndProc=self.proc, lpszClassName=f"CanaryDefenderBandeja{id(self)}")
        self.taskbar_created = u.RegisterWindowMessageW("TaskbarCreated")
        if not u.RegisterClassW(ctypes.byref(cls)):
            raise ctypes.WinError(ctypes.get_last_error())
        self.hwnd = u.CreateWindowExW(0, cls.lpszClassName, "CanaryDefender", 0, 0, 0, 0, 0, None, None, None, None)
        if not self.hwnd:
            raise ctypes.WinError(ctypes.get_last_error())
        for message in (self.taskbar_created, self.WM_CALLBACK):    # el Explorador corre sin privilegios
            u.ChangeWindowMessageFilterEx(self.hwnd, message, 1, None)
        self._add()

    def _add(self):
        """Al iniciar sesion la barra de tareas puede no estar lista: reintenta cada 2 segundos."""
        self.visible = self._send(self.ADD)
        if self.visible:
            self.user32.KillTimer(self.hwnd, 1)
        else:
            self.user32.SetTimer(self.hwnd, 1, 2000, None)

    def _send(self, action: int, title: str = "", text: str = "") -> bool:
        data = NOTIFYICONDATAW(cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=self.hwnd, uID=1, uFlags=0x7,
                               uCallbackMessage=self.WM_CALLBACK, hIcon=self.icon)
        data.szTip = "CanaryDefender: protección " + ("activa" if self.active else "detenida")
        if text:
            data.uFlags |= 0x10
            data.szInfoTitle, data.szInfo, data.dwInfoFlags = title[:63], text[:255], 1
        return bool(self.shell32.Shell_NotifyIconW(action, ctypes.byref(data)))

    def _on_message(self, hwnd, message, wparam, lparam):
        if message == self.WM_CALLBACK:
            if lparam in (0x0202, 0x0405):              # clic izquierdo o clic en el aviso
                UI_EVENTS.put(("bandeja", "abrir"))
            elif lparam == 0x0205:                      # clic derecho
                self._menu(hwnd)
            return 0
        if message == self.taskbar_created or message == self.WM_TIMER:
            self._add()
            return 0
        if message == self.WM_DESTROY:
            self.visible = False
            self._send(self.DELETE)
            self.user32.PostQuitMessage(0)
            return 0
        return self.user32.DefWindowProcW(hwnd, message, wparam, lparam)

    def _menu(self, hwnd):
        u, menu, pos = self.user32, self.user32.CreatePopupMenu(), w.POINT()
        u.AppendMenuW(menu, 0, 1, "Abrir CanaryDefender")
        u.AppendMenuW(menu, 0, 2, "Detener protección" if self.active else "Iniciar protección")
        u.AppendMenuW(menu, 0x800, 0, None)
        u.AppendMenuW(menu, 0, 3, "Salir")
        u.SetMenuDefaultItem(menu, 1, 0)
        u.GetCursorPos(ctypes.byref(pos))
        u.SetForegroundWindow(hwnd)                     # sin esto el menu no se cierra al hacer clic fuera
        choice = u.TrackPopupMenu(menu, 0x182, pos.x, pos.y, 0, hwnd, None)
        u.PostMessageW(hwnd, 0, 0, 0)
        u.DestroyMenu(menu)
        if choice:
            UI_EVENTS.put(("bandeja", {1: "abrir", 2: "alternar", 3: "salir"}[choice]))

    def set_active(self, active: bool):
        self.active = active
        if self.visible:
            self._send(self.MODIFY)

    def message(self, title: str, text: str):
        if self.visible:
            self._send(self.MODIFY, title, text)

    def close(self):
        self.ready.wait(5)
        if self.hwnd:
            self.user32.PostMessageW(self.hwnd, self.WM_CLOSE, 0, 0)
            self.thread.join(3)         # que alcance a quitar el icono


def single_instance(show: bool = True):
    """Devuelve un evento si es la primera ventana, o None si ya hay una (y le pide mostrarse)."""
    kernel32.CreateEventW.restype = w.HANDLE
    kernel32.CreateEventW.argtypes = [w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR]
    kernel32.SetEvent.argtypes = [w.HANDLE]
    kernel32.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
    ctypes.set_last_error(0)
    event = kernel32.CreateEventW(None, False, False, "Local\\CanaryDefenderMostrar")
    if ctypes.get_last_error() != 183:                  # ERROR_ALREADY_EXISTS
        return event
    if show:
        ctypes.windll.user32.AllowSetForegroundWindow(-1)
        kernel32.SetEvent(event)
    return None


def run_window(autostart: bool = False, hidden: bool = False, show_event=None):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    BG, CARD, INK, MUTED, LINE = "#F4F4F2", "#FFFFFF", "#17202B", "#5B6775", "#D8DEE5"
    GREEN, RED, AMBER, BLUE = "#1B7F4F", "#B3372B", "#9A6200", "#1F5FAE"
    BRAND_RED, BRAND_YELLOW = "#D5121E", "#F6A623"      # colores del logo institucional

    ctypes.windll.shcore.SetProcessDpiAwareness(1)      # texto nitido en pantallas con escala
    root = tk.Tk()
    if hidden:
        root.withdraw()
    root.title("CanaryDefender")
    scale = max(1.0, root.winfo_fpixels("1i") / 96)

    def px(n: int) -> int:
        return int(n * scale)

    # En pantallas pequenas (maquinas virtuales) se ajusta al espacio disponible.
    width = min(px(900), root.winfo_screenwidth() - px(20))
    height = min(px(760), root.winfo_screenheight() - px(90))
    root.geometry(f"{width}x{height}+{(root.winfo_screenwidth() - width) // 2}+{px(10)}")
    root.minsize(min(px(780), width), min(px(600), height))
    root.configure(bg=BG)
    font, bold = ("Segoe UI", 10), ("Segoe UI", 10, "bold")

    st = ttk.Style(root)
    st.theme_use("clam")
    st.configure(".", background=BG, foreground=INK, font=font, bordercolor=LINE,
                 lightcolor=LINE, darkcolor=LINE, focuscolor=BLUE)
    st.configure("Card.TFrame", background=CARD)
    st.configure("Card.TLabel", background=CARD)
    st.configure("Muted.TLabel", background=CARD, foreground=MUTED)
    st.configure("Head.TLabel", background=CARD, font=bold)
    st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
    st.configure("TNotebook.Tab", padding=(px(20), px(9)), background="#E4E9EE", foreground=MUTED, font=bold)
    st.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", BRAND_RED)],
           padding=[("selected", (px(20), px(9)))], expand=[("selected", (0, 0, 0, 0))])
    st.configure("TButton", padding=(px(14), px(7)), background=CARD, relief="solid", borderwidth=1)
    st.map("TButton", background=[("disabled", "#EEF1F4"), ("active", "#EAF0F6")],
           foreground=[("disabled", "#97A1AC")])
    for name, color, hover in (("Green", GREEN, "#156840"), ("Red", RED, "#932C22"), ("Blue", BLUE, "#184C8C")):
        st.configure(f"{name}.TButton", background=color, foreground="white", font=bold, bordercolor=color,
                     lightcolor=color, darkcolor=color)
        st.map(f"{name}.TButton", background=[("disabled", "#C3CBD4"), ("active", hover)],
               foreground=[("disabled", "white")], bordercolor=[("disabled", "#C3CBD4")])
    st.configure("Card.TCheckbutton", background=CARD, font=bold, indicatorsize=px(14), padding=(0, px(4)))
    st.map("Card.TCheckbutton", background=[("active", CARD)])
    st.configure("TEntry", padding=px(6), fieldbackground="white")
    st.configure("Treeview", rowheight=px(26), fieldbackground="white", background="white", borderwidth=0)
    st.configure("Treeview.Heading", font=bold, background="#EDF1F5", relief="flat", padding=px(5))
    st.map("Treeview", background=[("selected", "#D6E4F5")], foreground=[("selected", INK)])

    def text_box(parent, height: int):
        frame = tk.Frame(parent, bg=LINE, padx=1, pady=1)
        box = tk.Text(frame, height=height, width=20, wrap="word", state="disabled", relief="flat", bg="#FAFBFC", fg=INK,
                      font=("Consolas", 9), padx=px(8), pady=px(6))
        bar = ttk.Scrollbar(frame, command=box.yview)
        box.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)
        return frame, box

    def table(parent, height: int, columns):
        frame = tk.Frame(parent, bg=LINE, padx=1, pady=1)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", height=height, selectmode="browse")
        for key, title, width, stretch in columns:
            tree.heading(key, text=title, anchor="w")
            tree.column(key, width=px(width), stretch=stretch, anchor="w")
        bar = ttk.Scrollbar(frame, command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        return frame, tree

    root.iconphoto(True, tk.PhotoImage(master=root, data=recursos.ICON))
    size = min(recursos.LOGO, key=lambda h: abs(h - px(46)))
    root.logo = tk.PhotoImage(master=root, data=recursos.LOGO[size])    # la referencia evita que se borre

    header = tk.Frame(root, bg=CARD, padx=px(22), pady=px(14))
    header.pack(fill="x")
    tk.Label(header, image=root.logo, bg=CARD).pack(side="left")
    who = tk.Frame(header, bg=CARD)
    who.pack(side="right")
    tk.Label(who, text=PROJECT, bg=CARD, fg=INK, font=("Segoe UI", 13, "bold")).pack(anchor="e")
    tk.Label(who, text=AUTHOR, bg=CARD, fg=MUTED, font=("Segoe UI", 11)).pack(anchor="e")
    stripe = tk.Frame(root, bg=BRAND_RED, height=px(4))
    stripe.pack(fill="x")
    tk.Frame(stripe, bg=BRAND_YELLOW).place(relx=0.5, relwidth=0.5, relheight=1)

    title = tk.Frame(root, bg=BG)
    title.pack(fill="x", padx=px(20), pady=(px(14), 0))
    tk.Label(title, text="CanaryDefender", bg=BG, fg=INK, font=("Segoe UI", 17, "bold")).pack(side="left")
    tk.Label(title, text="Detección de ransomware con archivos señuelo", bg=BG, fg=MUTED,
             font=font).pack(side="left", padx=px(12), pady=(px(6), 0))
    tk.Label(title, text="Solo para laboratorio", bg=BG, fg=MUTED, font=font).pack(side="right", pady=(px(6), 0))

    tabs = ttk.Notebook(root)
    tabs.pack(fill="both", expand=True, padx=px(18), pady=(px(12), px(16)))
    guard = ttk.Frame(tabs, style="Card.TFrame", padding=px(18))
    decrypt = ttk.Frame(tabs, style="Card.TFrame", padding=px(18))
    tabs.add(guard, text="Protección")
    tabs.add(decrypt, text="Descifrar archivos")
    alerts = ttk.Frame(tabs, style="Card.TFrame", padding=px(18))
    tabs.add(alerts, text="Notificaciones")

    # --- Proteccion ---------------------------------------------------------
    agent = {"thread": None, "stop": threading.Event(), "active": False}
    threats = {}            # fila -> {"pid", "tree", "keys"}

    top = ttk.Frame(guard, style="Card.TFrame")
    top.pack(fill="x")
    toggle = ttk.Button(top, width=20)
    toggle.pack(side="right", anchor="n")
    alert_btn = ttk.Button(top, text="Probar alerta")
    alert_btn.pack(side="right", anchor="n", padx=px(10))
    status = tk.Label(top, bg=CARD, font=("Segoe UI", 15, "bold"), anchor="w")
    status.pack(fill="x")
    detail = ttk.Label(top, style="Muted.TLabel")
    detail.pack(fill="x", pady=(px(2), 0))
    row = ttk.Frame(guard, style="Card.TFrame")
    row.pack(fill="x", pady=(px(10), 0))
    startup_var = tk.BooleanVar(value=False)
    startup_box = ttk.Checkbutton(row, text="Iniciar con Windows", variable=startup_var, state="disabled",
                                  style="Card.TCheckbutton")
    startup_box.pack(side="left")
    startup_note = ttk.Label(row, style="Muted.TLabel")
    startup_note.pack(side="left", fill="x", expand=True, padx=px(10))

    row = ttk.Frame(guard, style="Card.TFrame")
    row.pack(fill="x", pady=(px(12), px(6)))
    ttk.Label(row, text="Programas detenidos", style="Head.TLabel").pack(side="left")
    kill_btn = ttk.Button(row, text="Terminar programa", style="Red.TButton", state="disabled")
    kill_btn.pack(side="right")
    use_btn = ttk.Button(row, text="Usar sus claves", state="disabled")
    use_btn.pack(side="right", padx=px(10))
    report_btn = ttk.Button(row, text="Generar informe", state="disabled")
    report_btn.pack(side="right")
    frame, threat_table = table(guard, 5 if height >= px(740) else 3, (("hora", "Hora", 110, False), ("pid", "PID", 70, False),
                                           ("programa", "Programa", 310, True), ("estado", "Estado", 220, False)))
    frame.pack(fill="x")
    ttk.Label(guard, text="Registro", style="Head.TLabel").pack(anchor="w", pady=(px(16), px(6)))
    frame, log_box = text_box(guard, 6)
    frame.pack(fill="both", expand=True)

    def show_state(state: str):
        text, color, info, button, style = {
            "off": ("Protección detenida", MUTED, "Los archivos señuelo no se están vigilando.",
                    "Iniciar protección", "Green.TButton"),
            "wait": ("Preparando…", AMBER, "Creando los señuelos y activando la auditoría.",
                     "Espera…", "Green.TButton"),
            "on": ("Protección activa", GREEN, "Si un programa modifica un señuelo, se suspende.",
                   "Detener protección", "Red.TButton"),
        }[state]
        status.configure(text=text, fg=color)
        detail.configure(text=info)
        toggle.configure(text=button, style=style, state="disabled" if state == "wait" else "normal")
        tray.set_active(state == "on")

    def agent_thread():
        try:
            run_agent(agent["stop"])
        except Exception as e:
            log(f"[!] El agente se detuvo por un error: {e!r}")
        finally:
            UI_EVENTS.put(("detenido",))

    def on_toggle():
        if agent["active"]:
            agent["stop"].set()
            return
        agent["stop"] = threading.Event()
        agent["thread"] = threading.Thread(target=agent_thread, name="agente", daemon=True)
        show_state("wait")
        agent["thread"].start()

    STARTUP_NOTES = {True: "Se abrirá junto al reloj, con la protección activa.",
                     False: "Hay que abrir el programa para estar protegido."}

    def startup_job(change=None):
        """change: True o False para cambiarlo, None para solo consultar el estado."""
        error = ""
        try:
            if change is not None:
                set_autostart(change)
            elif getattr(sys, "frozen", False) and task_exists():
                install_copy()          # si se abrio una version nueva, el inicio tambien la usa
        except (RuntimeError, OSError) as e:
            error = str(e)
        UI_EVENTS.put(("inicio", task_exists(), error))

    def on_startup():
        startup_box.configure(state="disabled")
        startup_note.configure(text="Guardando…")
        threading.Thread(target=startup_job, args=(startup_var.get(),), daemon=True).start()

    startup_box.configure(command=on_startup)

    def selected_threat():
        sel = threat_table.selection()
        return (sel[0], threats[sel[0]]) if sel else (None, None)

    def refresh_buttons(_event=None):
        item, t = selected_threat()
        kill_btn.configure(state="normal" if t and t["ready"] and t["tree"] else "disabled")
        use_btn.configure(state="normal" if t and t["keys"] else "disabled")
        report_btn.configure(state="normal" if t and t["id"] and t["ready"] and t["evidence"] else "disabled")

    def on_kill():
        item, t = selected_threat()
        if not t or not messagebox.askyesno(
                "Terminar programa", f"¿Terminar el programa con PID {t['pid']} y sus procesos hijos?\n\n"
                "Su memoria ya se analizó. Después no se podrá volver a revisar."):
            return
        done, total = terminate_tree(t["tree"]), len(t["tree"])
        if done == total:
            t["tree"] = []
            update_incident(t["id"], terminado=time.time(), terminado_por="el operador")
        threat_table.set(item, "estado", "Terminado" if done == total else f"Terminados {done} de {total}")
        refresh_buttons()

    def on_report():
        incident_id = selected_threat()[1]["id"]
        path = filedialog.asksaveasfilename(parent=root, title="Guardar informe", defaultextension=".pdf",
                                            initialfile=f"Informe_{incident_id}.pdf", filetypes=[("PDF", "*.pdf")])
        if not path:
            return
        path = os.path.normpath(path)
        report_btn.configure(state="disabled", text="Generando…")

        def job():
            try:
                informe.build(incidentes.load(BASE_DIR, incident_id), path, PROJECT, AUTHOR)
                UI_EVENTS.put(("informe", path, ""))
            except Exception as e:
                log(f"[!] Informe: {e!r}")
                UI_EVENTS.put(("informe", path, getattr(e, "strerror", None) or str(e)))
        threading.Thread(target=job, daemon=True).start()

    def report_ready(path: str, error: str):
        if error:
            messagebox.showerror("Generar informe", f"No se pudo guardar el informe.\n\n{error}")
        elif messagebox.askyesno("Generar informe", f"Informe guardado en:\n{path}\n\n¿Abrir la carpeta?"):
            subprocess.Popen(f'explorer /select,"{path}"')

    def load_history():
        """Muestra los incidentes guardados. Un programa puede seguir suspendido de una sesion anterior."""
        rows = []
        for inc in incidentes.recent(BASE_DIR):
            tree = [(p, c) for p, c in inc["arbol"] if c and pid_create_time(p) == c]
            keys = inc.get("claves", "")
            keys = keys if keys and os.path.isfile(keys) else ""
            state = ("Terminado" if inc.get("terminado") else
                     f"Suspendido, {'con' if keys else 'sin'} claves" if tree else "Ya no está abierto")
            rows.append((inc["id"], inc["suspension"], inc["pid"], inc["programa"], state, tree, keys))
        UI_EVENTS.put(("historial", rows))

    def on_use():
        key_var.set(selected_threat()[1]["keys"])
        tabs.select(decrypt)

    toggle.configure(command=on_toggle)
    kill_btn.configure(command=on_kill)
    use_btn.configure(command=on_use)
    report_btn.configure(command=on_report)
    alert_btn.configure(command=lambda: threading.Thread(target=test_alert, daemon=True).start())
    threat_table.bind("<<TreeviewSelect>>", refresh_buttons)

    # --- Descifrado ---------------------------------------------------------
    key_var, folder_var = tk.StringVar(), tk.StringVar()
    found = {"seed": "", "folder": ""}

    def field(title: str, hint: str, var, buttons):
        ttk.Label(decrypt, text=title, style="Head.TLabel").pack(anchor="w")
        ttk.Label(decrypt, text=hint, style="Muted.TLabel").pack(anchor="w", pady=(0, px(4)))
        line = ttk.Frame(decrypt, style="Card.TFrame")
        line.pack(fill="x", pady=(0, px(12)))
        made = []
        for text, command in reversed(buttons):
            b = ttk.Button(line, text=text, command=command)
            b.pack(side="right", padx=(px(8), 0))
            made.append(b)
        ttk.Entry(line, textvariable=var).pack(side="left", fill="x", expand=True)
        return made

    def pick_keys():
        p = filedialog.askopenfilename(parent=root, title="Archivo de claves", initialdir=BASE_DIR,
                                       filetypes=[("Archivos de claves", "*.txt *.pky *.dky")])
        if p:
            key_var.set(os.path.normpath(p))

    def pick_folder():
        p = filedialog.askdirectory(parent=root, title="Carpeta con los archivos .ecc", mustexist=True)
        if p:
            folder_var.set(os.path.normpath(p))

    def pick_dump():
        p = filedialog.askopenfilename(parent=root, title="Volcado de memoria", initialdir=BASE_DIR,
                                       filetypes=[("Volcados de memoria", "*.dmp")])
        if not p:
            return
        m = re.search(r"PID_(\d+)", os.path.basename(p))

        def job():
            print("[*] Buscando claves en el volcado. Puede tardar varios minutos.")
            path = extract_keys_from_dump(os.path.normpath(p), int(m.group(1)) if m else 0)
            UI_EVENTS.put(("claves", path))
        work(job, "Buscando claves…")

    inputs = field("1. Claves", "Elige un archivo de claves o pega una clave de 64 caracteres.", key_var,
                   (("Elegir archivo…", pick_keys), ("Buscar en un volcado…", pick_dump)))
    inputs += field("2. Carpeta", "La carpeta con los archivos cifrados. Formatos compatibles: .ecc y .WNCRY.", folder_var,
                    (("Elegir carpeta…", pick_folder),))
    line = ttk.Frame(decrypt, style="Card.TFrame")
    line.pack(fill="x", pady=(0, px(12)))
    test_btn = ttk.Button(line, text="Probar claves", style="Blue.TButton")
    test_btn.pack(side="left")
    restore_btn = ttk.Button(line, text="Descifrar archivos", style="Green.TButton", state="disabled")
    restore_btn.pack(side="left", padx=px(10))
    result = tk.Label(line, bg=CARD, font=bold, anchor="w")
    result.pack(side="left", fill="x", expand=True, padx=px(6))
    frame, key_table = table(decrypt, 4 if height >= px(740) else 2, (("n", "N.º", 60, False), ("clave", "Clave", 480, True),
                                          ("resultado", "Resultado", 120, False)))
    key_table.tag_configure("ok", foreground=GREEN, font=bold)
    key_table.tag_configure("no", foreground=MUTED)
    frame.pack(fill="x")
    ttk.Label(decrypt, text="Detalle", style="Head.TLabel").pack(anchor="w", pady=(px(14), px(6)))
    frame, detail_box = text_box(decrypt, 4)
    frame.pack(fill="both", expand=True)

    def forget_key(*_):
        """Si cambian las claves o la carpeta, hay que volver a probar antes de descifrar."""
        found["seed"] = ""
        restore_btn.configure(state="disabled")
        result.configure(text="")

    key_var.trace_add("write", forget_key)
    folder_var.trace_add("write", forget_key)

    def work(job, message: str):
        for b in (test_btn, restore_btn, *inputs):
            b.configure(state="disabled")
        result.configure(text=message, fg=AMBER)

        def runner():
            try:
                job()
            except Exception as e:
                print(f"[-] Error: {e}")
                UI_EVENTS.put(("resultado", "No se pudo completar. Revisa el detalle.", False))
            finally:
                UI_EVENTS.put(("libre",))
        threading.Thread(target=runner, name="descifrado", daemon=True).start()

    def explain_format(formats):
        """No hay archivos compatibles: las claves no se pueden probar, que es distinto a que no sirvan."""
        if not formats:
            print("[-] No hay archivos .ecc ni .WNCRY en la carpeta. No se probo ninguna clave.")
            UI_EVENTS.put(("resultado", "No hay archivos cifrados compatibles aquí.", False))
            return
        for ext, count in formats.most_common(5):
            print(f"[*] {count} archivo(s) .{ext}: extensión "
                  + (f"compatible con {incidentes.FAMILIES[ext]}" if ext in incidentes.FAMILIES else "no reconocida"))
        print("[-] No se probó ninguna clave: esta versión solo descifra .ecc y .WNCRY.\n"
              "    Restaura desde un respaldo o revisa si existe un descifrador público en nomoreransom.org.")
        ext = formats.most_common(1)[0][0]
        family = f" ({incidentes.FAMILIES[ext]})" if ext in incidentes.FAMILIES else ""
        UI_EVENTS.put(("resultado", f"Formato .{ext}{family} no compatible.", False))

    def test_wannacry(chosen: str, folder: str, files: list):
        """Usa una clave ya recuperada o la busca en los volcados guardados."""
        def accept(key, incident_id=""):
            UI_EVENTS.put(("prueba", 1, f"Clave RSA de WannaCry {key.name}", True))
            key.save(BASE_DIR)
            if incident_id:
                update_incident(incident_id, clave_hora=time.time(), clave_n=0)
            UI_EVENTS.put(("correcta", {"clave": key, "incidente": incident_id}, folder))

        print(f"[*] {len(files)} archivo(s) .WNCRY. Se buscará la clave privada de WannaCry.")
        history = incidentes.recent(BASE_DIR)
        for key in wannacry.load_saved(BASE_DIR):
            if wannacry.matches(key, files):
                print("[+] Clave recuperada anteriormente.")
                accept(key, next((i["id"] for i in history if i.get("clave_hora") and i.get("clave_n") == 0), ""))
                return
        paths = [chosen] if chosen.lower().endswith((".pky", ".dky")) else []
        paths += [os.path.join(r, n) for r, _, names in os.walk(folder) for n in names if n.lower() in incidentes.KEY_FILES]
        for inc in history:
            paths += (inc.get("evidencia") or {}).get("llaves", [])
            paths += [os.path.join(os.path.dirname(inc["programa"]), n) for n in incidentes.KEY_FILES]
        moduli = []
        for path in dict.fromkeys(paths):
            try:
                loaded = wannacry.load_key_file(path)
            except OSError:
                continue
            if loaded and loaded[1] and wannacry.matches(wannacry.PrivateKey(*loaded), files):
                print(f"[+] Clave privada encontrada en {path}")
                accept(wannacry.PrivateKey(*loaded))
                return
            if loaded and loaded[0] not in moduli:
                print(f"[*] Clave pública: {path}")
                moduli.append(loaded[0])
        if not moduli:
            print("[-] Falta 00000000.pky, la clave pública que WannaCry deja en su carpeta.\n"
                  "    Búscala en la máquina atacada y elígela en el paso 1.")
            UI_EVENTS.put(("resultado", "Falta el archivo 00000000.pky.", False))
            return
        dumps = {i["volcado"]: i["id"] for i in history if i.get("volcado") and os.path.isfile(i["volcado"])}
        for name in sorted(os.listdir(BASE_DIR), reverse=True):
            if name.startswith("Dump_PID_") and name.endswith(".dmp"):
                dumps.setdefault(os.path.join(BASE_DIR, name), "")
        for dump, incident_id in list(dumps.items())[:10]:
            print(f"[*] Buscando la clave en {dump}. Puede tardar varios minutos.")
            hit = wannacry.find_prime(dump, moduli)
            if hit and wannacry.matches(wannacry.PrivateKey(*hit), files):
                print("[+] Clave privada reconstruida desde la memoria.")
                accept(wannacry.PrivateKey(*hit), incident_id)
                return
        print("[-] La clave no está en los volcados guardados.\n"
              "    Windows suele borrarla de la memoria en versiones recientes. Restaura desde un respaldo.")
        UI_EVENTS.put(("resultado", "La clave de WannaCry no está en la memoria." if dumps
                       else "No hay volcados de memoria para analizar.", False))

    def on_test():
        key, folder = key_var.get().strip().strip('"'), folder_var.get().strip().strip('"')
        is_key = bool(re.fullmatch(r"[0-9A-Fa-f]{64}", key))
        if not os.path.isdir(folder):
            result.configure(text="Elige la carpeta con los archivos cifrados.", fg=RED)
            return
        key_table.delete(*key_table.get_children())
        forget_key()

        def job():
            formats = incidentes.encrypted_formats(folder)
            if not formats["ecc"]:
                files = wannacry.encrypted_files(folder)
                if files:
                    test_wannacry(key, folder, files)
                else:
                    explain_format(formats)
                return
            if not is_key and not os.path.isfile(key):
                UI_EVENTS.put(("resultado", "Elige un archivo de claves o pega una clave válida.", False))
                return
            seeds = [key.lower()] if is_key else restaurador.load_seeds(key) if key.lower().endswith(".txt") else []
            if not seeds:
                UI_EVENTS.put(("resultado", "El archivo no contiene claves.", False))
                return
            seed = restaurador.find_seed(seeds, folder, lambda *a: UI_EVENTS.put(("prueba", *a)))
            if seed:
                for inc in incidents_with(seed):
                    if not inc.get("clave_hora"):
                        n = restaurador.load_seeds(inc["claves"]).index(seed) + 1
                        update_incident(inc["id"], clave_hora=time.time(), clave_n=n)
                UI_EVENTS.put(("correcta", seed, folder))
            else:
                UI_EVENTS.put(("resultado", "Ninguna clave sirve para esta carpeta.", False))
        work(job, "Probando claves…")

    def incidents_with(seed: str) -> list:
        """El incidente mas reciente cuya memoria contenia esta clave (lista vacia si no hay)."""
        for inc in incidentes.recent(BASE_DIR):
            try:
                if inc.get("claves") and seed in restaurador.load_seeds(inc["claves"]):
                    return [inc]
            except (OSError, ValueError):
                continue
        return []

    def on_restore():
        seed, folder = found["seed"], found["folder"]
        if not seed or not messagebox.askyesno(
                "Descifrar archivos", f"¿Descifrar los archivos de esta carpeta?\n\n{folder}\n\n"
                "Los archivos cifrados no se borran y no se sobrescribe ningún archivo."):
            return

        def job():
            if isinstance(seed, dict):          # WannaCry
                def record_wannacry(done, total):
                    if done and seed["incidente"]:
                        incidentes.add_restore(BASE_DIR, seed["incidente"], folder, done, total)
                ok = wannacry.restore_directory(seed["clave"], folder, on_done=record_wannacry)
                UI_EVENTS.put(("resultado", "Archivos descifrados. Revisa el detalle." if ok
                               else "No se descifró ningún archivo.", ok))
                return

            def record(done, total):
                for inc in incidents_with(seed) if done else []:
                    incidentes.add_restore(BASE_DIR, inc["id"], folder, done, total)
            ok = restaurador.restore_directory(seed, folder, on_done=record)
            UI_EVENTS.put(("resultado", "Archivos descifrados. Revisa el detalle." if ok
                           else "No se descifró ningún archivo.", ok))
        work(job, "Descifrando…")

    test_btn.configure(command=on_test)
    restore_btn.configure(command=on_restore)

    def on_tab(_event=None):
        if tabs.index("current") == 1 and not key_var.get():
            key_var.set(newest_key_file())

    tabs.bind("<<NotebookTabChanged>>", on_tab)

    # --- Notificaciones -----------------------------------------------------
    config = load_config()
    enabled_var = tk.BooleanVar(value=config["notificar"])
    url_var = tk.StringVar(value=config["enlace"])

    ttk.Label(alerts, text="Avisos por Google Chat o Discord", style="Head.TLabel").pack(anchor="w")
    ttk.Label(alerts, style="Muted.TLabel", text="Recibe un mensaje cuando se detenga un programa y otro cuando "
              "termine su análisis.").pack(anchor="w", pady=(0, px(10)))
    ttk.Checkbutton(alerts, text="Enviar notificaciones", variable=enabled_var,
                    style="Card.TCheckbutton").pack(anchor="w", pady=(0, px(10)))
    ttk.Label(alerts, text="Enlace del webhook", style="Head.TLabel").pack(anchor="w", pady=(0, px(4)))
    line = ttk.Frame(alerts, style="Card.TFrame")
    line.pack(fill="x", pady=(0, px(12)))
    show_btn = ttk.Button(line, text="Mostrar", width=9)
    show_btn.pack(side="right", padx=(px(8), 0))
    url_entry = ttk.Entry(line, textvariable=url_var, show="•")
    url_entry.pack(side="left", fill="x", expand=True)
    line = ttk.Frame(alerts, style="Card.TFrame")
    line.pack(fill="x")
    save_btn = ttk.Button(line, text="Guardar", style="Green.TButton")
    save_btn.pack(side="left")
    send_btn = ttk.Button(line, text="Enviar prueba")
    send_btn.pack(side="left", padx=px(10))
    alert_result = tk.Label(line, bg=CARD, font=bold, anchor="w")
    alert_result.pack(side="left", fill="x", expand=True, padx=px(6))
    ttk.Label(alerts, text="Cómo obtener el enlace en Google Chat", style="Head.TLabel").pack(
        anchor="w", pady=(px(24), px(4)))
    ttk.Label(alerts, style="Muted.TLabel", justify="left", text=(
        "1. Abre Google Chat en el navegador y entra al espacio donde quieres los avisos.\n"
        "2. Haz clic en el nombre del espacio y elige Apps e integraciones.\n"
        "3. Elige Webhooks, escribe un nombre, por ejemplo CanaryDefender, y guarda.\n"
        "4. Copia el enlace y pégalo aquí.\n\n"
        "Se necesita una cuenta de Google Workspace. En Discord: Ajustes del canal, Integraciones, Webhooks.\n"
        "El enlace es secreto: quien lo tenga puede publicar en tu espacio.")).pack(anchor="w")

    def on_show():
        hidden = bool(url_entry.cget("show"))
        url_entry.configure(show="" if hidden else "•")
        show_btn.configure(text="Ocultar" if hidden else "Mostrar")

    def on_save():
        url = url_var.get().strip()
        if (url or enabled_var.get()) and not webhook_service(url):
            alert_result.configure(text="Pega un enlace de webhook válido.", fg=RED)
            return
        try:
            save_config({"notificar": enabled_var.get(), "enlace": url})
        except OSError as e:
            alert_result.configure(text=f"No se pudo guardar: {e.strerror}", fg=RED)
            return
        alert_result.configure(text="Guardado. Notificaciones activadas." if enabled_var.get()
                               else "Guardado. Notificaciones desactivadas.", fg=GREEN)

    def on_send():
        url = url_var.get().strip()
        if not webhook_service(url):
            alert_result.configure(text="Pega un enlace de webhook válido.", fg=RED)
            return
        send_btn.configure(state="disabled")
        alert_result.configure(text="Enviando…", fg=AMBER)

        def job():
            try:
                send_message(url, f"✅ Prueba de CanaryDefender desde {platform.node()}. No se detectó ninguna amenaza.")
                UI_EVENTS.put(("aviso", f"Prueba enviada a {webhook_service(url)}.", True))
            except Exception as e:
                UI_EVENTS.put(("aviso", f"No se envió: {e}.", False))
        threading.Thread(target=job, daemon=True).start()

    show_btn.configure(command=on_show)
    save_btn.configure(command=on_save)
    send_btn.configure(command=on_send)

    # --- Avisos de los hilos ------------------------------------------------
    def handle(kind, *data):
        if kind == "texto":
            box = detail_box if data[0] == "descifrado" else log_box
            box.configure(state="normal")
            box.insert("end", data[1])
            if int(box.index("end-1c").split(".")[0]) > 2000:
                box.delete("1.0", "500.0")
            box.configure(state="disabled")
            box.see("end-1c linestart -1 lines")
        elif kind == "activo":
            agent["active"] = True
            show_state("on")
        elif kind == "detenido":
            failed = not agent["active"] and not agent["stop"].is_set()
            agent["active"] = False
            show_state("off")
            if failed:
                status.configure(text="No se pudo iniciar", fg=RED)
                detail.configure(text="Revisa el motivo en el registro.")
        elif kind == "amenaza":
            pid, path, tree, incident_id = data
            item = threat_table.insert("", 0, values=(datetime.now().strftime("%d-%m %H:%M:%S"), pid, path,
                                                      "Suspendido, analizando…"))
            threats[item] = {"id": incident_id, "pid": pid, "tree": tree, "keys": "", "ready": False,
                             "evidence": False}
            threat_table.selection_set(item)
            tabs.select(guard)
            show_window()
        elif kind == "evidencia":
            for t in threats.values():
                if t["id"] == data[0]:
                    t["evidence"] = True
            refresh_buttons()
        elif kind == "historial":
            shown = {t["id"] for t in threats.values()}
            for incident_id, ts, pid, path, state, tree, keys in data[0]:
                if incident_id not in shown:
                    item = threat_table.insert("", "end", values=(
                        datetime.fromtimestamp(ts).strftime("%d-%m %H:%M:%S"), pid, path, state))
                    threats[item] = {"id": incident_id, "pid": pid, "tree": tree, "keys": keys, "ready": True,
                                     "evidence": True}
        elif kind == "informe":
            report_btn.configure(text="Generar informe")
            refresh_buttons()
            root.after_idle(report_ready, *data)
        elif kind == "analizado":
            for item, t in threats.items():
                if t["pid"] == data[0] and not t["ready"]:
                    t["ready"], t["keys"] = True, data[1]
                    state = "Terminado" if AUTO_KILL else "Suspendido"
                    if AUTO_KILL:
                        t["tree"] = []
                    threat_table.set(item, "estado", f"{state}, {'con' if data[1] else 'sin'} claves")
            refresh_buttons()
        elif kind == "prueba":
            n, seed, ok = data
            item = key_table.insert("", "end", values=(n, seed, "Correcta" if ok else "No sirve"),
                                    tags=("ok" if ok else "no",))
            key_table.see(item)
        elif kind == "correcta":
            found["seed"], found["folder"] = data
            result.configure(text="Clave correcta. Ya puedes descifrar.", fg=GREEN)
        elif kind == "claves":
            if data[0]:
                key_var.set(data[0])
            result.configure(text="Claves encontradas. Elige la carpeta y pruébalas." if data[0]
                             else "No se encontraron claves en el volcado.", fg=GREEN if data[0] else RED)
        elif kind == "resultado":
            result.configure(text=data[0], fg=GREEN if data[1] else RED)
        elif kind == "bandeja":
            if data[0] == "abrir":
                show_window()
            elif data[0] == "alternar":
                toggle.invoke()
            else:
                root.after_idle(quit_app)
        elif kind == "inicio":
            startup_var.set(data[0])
            startup_box.configure(state="normal")
            startup_note.configure(text=f"No se pudo: {data[1]}." if data[1] else STARTUP_NOTES[data[0]])
        elif kind == "aviso":
            send_btn.configure(state="normal")
            alert_result.configure(text=data[0], fg=GREEN if data[1] else RED)
        elif kind == "libre":
            for b in (test_btn, *inputs):
                b.configure(state="normal")
            restore_btn.configure(state="normal" if found["seed"] else "disabled")

    def poll():
        try:
            for _ in range(300):        # por tandas, para que la ventana siga respondiendo
                event = UI_EVENTS.get_nowait()
                try:
                    handle(*event)
                except Exception as e:  # un aviso con error no debe detener los siguientes
                    log(f"[!] Ventana, {event[0]}: {e!r}")
        except queue.Empty:
            pass
        if show_event and kernel32.WaitForSingleObject(show_event, 0) == 0:
            show_window()               # abrieron el programa otra vez
        root.after(100, poll)

    window = {"told": False, "asking": False}

    def show_window():
        root.deiconify()
        root.lift()
        root.focus_force()

    def on_close():
        """La X esconde la ventana junto al reloj. Si no hay icono, cierra: no debe quedar inaccesible."""
        if not tray.visible:
            quit_app()
            return
        root.withdraw()
        if not window["told"]:
            window["told"] = True
            tray.message("CanaryDefender sigue abierto",
                         ("La protección continúa activa. " if agent["active"] else "La protección está detenida. ")
                         + "Para cerrarlo, haz clic derecho en este icono y elige Salir.")

    def quit_app():
        if window["asking"]:
            return
        t = agent["thread"]
        if t and t.is_alive():
            window["asking"] = True
            show_window()
            sure = messagebox.askyesno("Salir de CanaryDefender", "La protección está activa.\n\n"
                                       "¿Detenerla y cerrar el programa?")
            window["asking"] = False
            if not sure:
                return
            agent["stop"].set()
            t.join(timeout=10)          # con HARDEN, salir sin revertir provoca una pantalla azul
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    sys.stdout = sys.stderr = UiStream()
    tray = TrayIcon()
    show_state("off")
    threading.Thread(target=startup_job, daemon=True).start()
    threading.Thread(target=load_history, daemon=True).start()
    if autostart:
        on_toggle()
    poll()
    try:
        root.mainloop()
    finally:
        tray.close()


def test_alert():
    n = show_popup("CanaryDefender - Prueba", "Esta es una prueba del aviso. No se detecto ninguna amenaza.")
    log(f"[*] Prueba de alerta: {n} aviso(s) mostrado(s)")


def attach_console():
    """El .exe no tiene consola: usa la de quien lo llamo para mostrar el resultado de un comando."""
    if sys.stdout is None:
        try:
            if kernel32.AttachConsole(0xFFFFFFFF):
                sys.stdout = sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")
        except OSError:
            pass
    if sys.stdout is None:
        sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")


def main():
    args = sys.argv[1:]
    if args[:1] == ["--descifrar"]:     # no necesita ser administrador
        attach_console()
        sys.exit(restaurador.main(args[1:]))
    if args not in ([], ["--proteger"], ["--segundo-plano"], ["--probar-alerta"]):
        attach_console()
        print("Uso: CanaryDefender.exe [--proteger | --segundo-plano | --probar-alerta | --descifrar <CLAVES> <CARPETA>]")
        sys.exit(1)
    if not ctypes.windll.shell32.IsUserAnAdmin():
        ctypes.windll.user32.MessageBoxW(None, "Ejecuta el programa como administrador.", "CanaryDefender", 0x30)
        sys.exit(1)
    os.makedirs(BASE_DIR, exist_ok=True)
    if args == ["--probar-alerta"]:
        attach_console()
        test_alert()
    else:
        hidden = args == ["--segundo-plano"]
        event = single_instance(show=not hidden)
        if event:
            run_window(autostart=bool(args), hidden=hidden, show_event=event)


if __name__ == "__main__":
    main()
