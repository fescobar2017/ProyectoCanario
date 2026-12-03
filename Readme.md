# ProyectoCanario — Detección, Contención y Recuperación Forense ante Ransomware en Windows

Proyecto de Título orientado a la detección temprana de actividad de cifrado/manipulación maliciosa de archivos en entornos **Windows** mediante archivos señuelo (*canary files*), auditoría **SACL** y suscripción de eventos (`Event ID 4663`), contención mediante suspensión de procesos (`NtSuspendProcess`), volcado completo de memoria (`MiniDumpWriteDump`), extracción de claves candidatas y descifrado mediante `DecryptorSuite`.

> **Aviso de uso académico y laboratorio:** Este proyecto está diseñado exclusivamente para fines académicos, investigación y pruebas controladas en máquinas virtuales aisladas con *snapshot* previo.

---

## Arquitectura y Componentes

El sistema se compone de los siguientes módulos y archivos clave:

1. **Agente / Servicio de Monitoreo (`CanaryDefenderService` / `CanaryDefender v4.0`):**
   * Prepara el directorio base (`C:\CanaryDefender`) restringiendo permisos con `icacls` (`SYSTEM` y `Administradores`).
   * Despliega archivos canario legibles (`.docx` de 5 MB) en rutas críticas (`C:\`, `C:\Users\Public\Documents\Finanzas`, `Desktop`, `Documents`, `Downloads`).
   * Habilita la auditoría de sistema de archivos por GUID (`{0CCE921D-69AE-11D9-BED3-505054503030}`) y configura reglas **SACL** (`Success`) mediante `Set-Acl` sobre los archivos canario.
   * Se suscribe a eventos futuros de seguridad (`Event ID 4663`) vía `EvtSubscribe` y normaliza rutas de dispositivo (`\Device\HarddiskVolumeN\...`) a letras de unidad.
   * Valida máscaras de acceso (`WriteData`, `AppendData`, `Delete`, `ChangePermissions` y opcionalmente `ReadData`), excluye procesos protegidos en rutas confiables y previene falsos positivos por reutilización de PID verificando `GetProcessTimes`.
   * Suspende el proceso raíz y sus descendientes en paralelo (`NtSuspendProcess`), encola el análisis en un hilo trabajador (`dump_worker`), genera volcados completos de memoria (`Dump_PID_<pid>_<timestamp>.dmp`) con `MiniDumpWriteDump` y busca cadenas hexadecimales candidatas de 64 caracteres por bloques (`Recovered_Keys_PID_<pid>.txt`).
   * Mantiene `AUTO_KILL = False` y `HARDEN = False` por defecto para operar de forma segura en entornos de prueba.

2. **Utilidad de Recuperación y Descifrado (`DecryptorSuite`):**
   * Permite escanear volcados de memoria (`.dmp`) o archivos de claves (`.txt`) para listar semillas/claves candidatas de 64 caracteres hexadecimales junto con su hash `SHA-256`.
   * Facilita la selección de candidatas y la restauración de archivos cifrados `.ecc` en directorios de prueba mediante `BCrypt` (`AES-256-CBC`).

3. **Empaquetado e Instalador (`Proyecto_de_Titulo.iss` + Inno Setup 7.1.1):**
   * Compila los ejecutables generados con PyInstaller (incluyendo `--hidden-import win32timezone` cuando aplique) en un instalador (`Proyecto_de_Titulo_Setup.exe`).
   * Copia los binarios al directorio de instalación, crea accesos directos, registra e inicia el servicio en la instalación (`[Run]`) y lo detiene/elimina en la desinstalación (`[UninstallRun]`).

---

## Requisitos del Entorno de Pruebas

* **Sistema operativo:** Windows 10 / Windows 11 o Windows Server en máquina virtual (con *snapshot* previo).
* **Privilegios:** Ejecución como **Administrador** (requerido para `SeDebugPrivilege`, `SeSecurityPrivilege`, `EvtSubscribe` sobre `Security`, `MiniDumpWriteDump` y gestión de servicios).
* **Herramientas de compilación/empaquetado (si se compila desde fuente):**
  * Python 3.x con dependencias (`pywin32`, `pyinstaller`, etc., según corresponda).
  * **PyInstaller** para generar los ejecutables en `dist\`.
  * **Inno Setup 7.1.1** para compilar `Proyecto_de_Titulo.iss` hacia `installer_output\Proyecto_de_Titulo_Setup.exe`.

---

## Flujo de Compilación, Instalación y Validación

### 1. Compilar binarios (PyInstaller)
Genera los ejecutables en la carpeta `dist\` asegurándote de incluir los imports ocultos necesarios (como `win32timezone` en el servicio).

### 2. Compilar instalador (Inno Setup 7.1.1)
Abre `Proyecto_de_Titulo.iss` en Inno Setup Compiler o ejecuta `ISCC.exe` desde PowerShell para obtener `installer_output\Proyecto_de_Titulo_Setup.exe`.

### 3. Instalar y verificar el servicio en la VM
Ejecuta `Proyecto_de_Titulo_Setup.exe` como Administrador sobre un *snapshot* limpio de la VM y verifica:

```powershell
Get-Service CanaryDefenderService
Get-Content -Path "C:\CanaryDefender\edr_audit.log" -Wait -Tail 30
```

### 4. Probar detección, volcado y recuperación
1. Ejecuta un simulador controlado en la VM que acceda/modifique uno de los archivos señuelo.
2. Observa en `edr_audit.log` la suspensión del proceso raíz y su árbol, la generación de `Dump_PID_<pid>_<timestamp>.dmp` y las candidatas guardadas en `Recovered_Keys_PID_<pid>.txt`.
3. Abre `DecryptorSuite.exe`, carga el `.dmp` o el `.txt` de claves candidatas, selecciona la carpeta de prueba con archivos `.ecc` y ejecuta el descifrado.

---

## Estructura Sugerida del Repositorio

```text
ProyectoCanario/
├── README.md
├── .gitignore
├── Proyecto_de_Titulo.iss
├── canary_defender_service.py   # / script principal del agente/servicio
└── decryptor_suite.py           # utilidad de escaneo y descifrado
```

*(Los directorios `build/`, `dist/`, `installer_output/`, entornos virtuales y artefactos de ejecución como `*.dmp`, `*.log`, `*.ecc` y `Recovered_Keys_*.txt` deben mantenerse excluidos mediante `.gitignore`.)*

---

## Consideraciones de Seguridad

* **Snapshots obligatorios:** No ejecutes pruebas de suspensión de procesos, volcados de memoria ni flags de endurecimiento (`HARDEN = True`) en equipos de producción o sin respaldo previo.
* **Cuidado con `HARDEN`:** Activar `ProcessBreakOnTermination` puede provocar un error crítico del sistema (*BSOD*) si el proceso termina abruptamente.
* **Resguardo de evidencias:** Los volcados de memoria y archivos de claves candidatas contienen información sensible; `C:\CanaryDefender` se restringe a `SYSTEM` y `Administradores`, pero no deben subirse artefactos reales al repositorio.
