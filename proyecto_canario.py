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
import sys
import time
import queue
import ctypes
import hashlib
import zipfile
import threading
import subprocess
import winreg
from ctypes import wintypes as w
from datetime import datetime, timezone

import canary_scripts_restore_all_ecc as restaurador

# ----------------------------------------------------------------------------
# CONFIGURACION
# ----------------------------------------------------------------------------
BASE_DIR = r"C:\CanaryDefender"
LOG_FILE = os.path.join(BASE_DIR, "edr_audit.log")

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
        r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=60)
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
            capture_output=True, text=True, errors="replace", timeout=120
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
    os.makedirs(BASE_DIR, exist_ok=True)
    # Los volcados contienen memoria sensible: solo SYSTEM y Administradores.
    run_cmd(["icacls", BASE_DIR, "/inheritance:r", "/grant:r",
             "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"], "icacls BASE_DIR")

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


def get_descendant_pids(root_pid: int):
    children = {}
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (None, INVALID_HANDLE):
        return []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                children.setdefault(int(entry.th32ParentProcessID), []).append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    out, stack, seen = [], list(children.get(root_pid, [])), {root_pid}
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        out.append(cur)
        stack.extend(children.get(cur, []))
    return out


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
    latency_ms = (time.time() - evt_ts) * 1000 if evt_ts else -1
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

    DUMP_QUEUE.put((pid, tree, info))
    if POPUP:       # en otro hilo: el aviso no debe demorar la siguiente deteccion
        threading.Thread(target=alert_user, args=(pid, info, canary), daemon=True).start()


# ----------------------------------------------------------------------------
# Volcado / analisis (hilo aparte)
# ----------------------------------------------------------------------------
KEY_RE = re.compile(rb'(?<![0-9a-fA-F])[0-9A-Fa-f]{64}(?![0-9a-fA-F])')
# UTF-16LE (cadenas de .NET, PowerShell y la API de Windows): cada caracter va seguido de 0x00.
KEY_RE_UTF16 = re.compile(rb'(?<![0-9a-fA-F]\x00)(?:[0-9A-Fa-f]\x00){64}(?![0-9a-fA-F]\x00)')


def extract_keys_from_dump(dmp_path: str, pid: int):
    """Busca cadenas hex de 64 chars (ASCII y UTF-16LE) por bloques. Para claves binarias usa aeskeyfind/YARA."""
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
        return
    if not found:
        log("[-] EXTRACTOR: sin cadenas hex de 64 chars (normal si la clave esta en bytes crudos).")
        return
    out_txt = os.path.join(BASE_DIR, f"Recovered_Keys_PID_{pid}.txt")
    with open(out_txt, "w", encoding="utf-8") as out:
        for c in found:
            out.write(f"SeedHex64: {c}\nSHA256: {hashlib.sha256(bytes.fromhex(c)).hexdigest()}\n---\n")
    log(f"[+] EXTRACTOR: {len(found)} candidata(s) en {out_txt}")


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
        root_pid, tree, path = DUMP_QUEUE.get()
        try:
            if DUMP_ON_DETECT:
                dmp = dump_process(root_pid)
                if dmp:
                    extract_keys_from_dump(dmp, root_pid)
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
def run_agent():
    os.makedirs(BASE_DIR, exist_ok=True)
    enable_privilege("SeDebugPrivilege")
    enable_privilege("SeSecurityPrivilege")
    kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), HIGH_PRIORITY_CLASS)
    build_device_map()
    setup_environment(CANARY_MB)

    threading.Thread(target=dump_worker, daemon=True).start()

    hSub = wevtapi.EvtSubscribe(
        None, None, "Security", "*[System[(EventID=4663)]]",
        None, None, _CALLBACK, EvtSubscribeToFutureEvents
    )
    if not hSub:
        log(f"[!] EvtSubscribe fallo (err {ctypes.get_last_error()}). "
            f"Necesita SeSecurityPrivilege / ejecutar como admin.")
        sys.exit(2)

    log("=== CanaryDefender v4.0 ACTIVO ===")
    log(f"[*] PID {os.getpid()} | canarios: {len(CANARY_FILES)} | AUTO_KILL={AUTO_KILL} "
        f"| HARDEN={HARDEN} | READ={INCLUDE_READ} | MIN_CANARIES={MIN_CANARIES}")

    if HARDEN:
        if set_critical_process(True):
            log("[!] Proceso critico ACTIVADO (si el agente muere => BSOD).")
        harden_process_dacl_extreme()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        if HARDEN:
            set_critical_process(False)   # evita BSOD al salir limpiamente
        wevtapi.EvtClose(hSub)
        log("[*] Agente detenido.")


# ----------------------------------------------------------------------------
# Menu: todas las funciones en un solo ejecutable
# ----------------------------------------------------------------------------
def test_alert():
    n = show_popup("CanaryDefender - Prueba", "Esta es una prueba del aviso. No se detecto ninguna amenaza.")
    print(f"Avisos mostrados: {n}")


def menu_scan():
    dmp = restaurador.pick_path("Volcado de memoria", pattern="*.dmp")
    if not dmp:
        print("Cancelado.")
        return
    m = re.search(r"PID_(\d+)", os.path.basename(dmp))
    print("Analizando, puede tardar varios minutos...")
    extract_keys_from_dump(dmp, int(m.group(1)) if m else 0)


def menu():
    options = {"1": run_agent, "2": restaurador.interactive, "3": menu_scan, "4": test_alert}
    while True:
        print("\n=== CanaryDefender (solo para laboratorio) ===\n"
              "  1. Iniciar proteccion (detener con Ctrl + C)\n"
              "  2. Probar claves y descifrar archivos .ecc\n"
              "  3. Buscar claves en un volcado .dmp\n"
              "  4. Probar la alerta\n"
              "  0. Salir")
        try:
            choice = input("Opcion: ").strip()
            if choice == "0":
                return
            if choice not in options:
                print("Opcion no valida.")
                continue
            options[choice]()
        except EOFError:
            return
        except KeyboardInterrupt:
            print("\nCancelado.")
        except SystemExit:
            pass                        # el agente no pudo iniciar; el motivo ya se mostro
        except Exception as e:
            log(f"[!] Error: {e!r}")
        if choice == "1":               # el agente se inicia una sola vez por proceso
            input("Presiona Enter para cerrar.")
            return


def main():
    args = sys.argv[1:]
    if args[:1] == ["--descifrar"]:     # no necesita ser administrador
        sys.exit(restaurador.main(args[1:]))
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("Ejecuta como Administrador.")
        sys.exit(1)
    os.makedirs(BASE_DIR, exist_ok=True)
    if not args:
        menu()
    elif args == ["--proteger"]:
        run_agent()
    elif args == ["--probar-alerta"]:
        test_alert()
    else:
        print("Uso: CanaryDefender.exe [--proteger | --probar-alerta | --descifrar <CLAVES> <CARPETA>]")
        sys.exit(1)


if __name__ == "__main__":
    main()
