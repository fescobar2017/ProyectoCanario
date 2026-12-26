# CanaryDefender

[![Compilar ejecutables](https://github.com/fescobar2017/ProyectoCanario/actions/workflows/build.yml/badge.svg)](https://github.com/fescobar2017/ProyectoCanario/actions/workflows/build.yml)

**Prototipo de agente de seguridad para la detección y contención de ransomware mediante archivos señuelo en Windows.**

Proyecto de título de Francisco Escobar Roa.

> **Solo para laboratorio.** Úsalo con fines académicos, en una máquina virtual aislada y con un *snapshot* previo. No lo ejecutes en equipos de producción.

## Qué hace

1. **Detecta:** coloca archivos señuelo y vigila quién los modifica o borra.
2. **Contiene:** suspende el proceso sospechoso y sus procesos hijos, y muestra una alerta en pantalla.
3. **Recopila evidencias:** guarda un volcado de la memoria del proceso.
4. **Analiza:** busca en el volcado posibles claves de cifrado.
5. **Recupera, de forma experimental:** comprueba cada clave y, si una es correcta, restaura los archivos.

El proceso se suspende en vez de terminarse porque, al terminarlo, se pierde su memoria y, con ella, la posible clave.

> **Detener no siempre significa recuperar.** La restauración solo es posible si el ransomware usa **una misma clave para todos los archivos** y esa clave aparece en el volcado. Si usa una clave distinta por archivo, como hacen muchas familias actuales, CanaryDefender **solo lo detiene**: evita que siga cifrando, pero no restaura lo que ya cifró. En ese caso se necesita un respaldo.

## Planificación

![Carta Gantt de CanaryDefender](Carta_Gantt_CanaryDefender.png)

Ver el [detalle de fechas y la evolución del proyecto](CARTA_GANTT.md).

## Contenido del repositorio

| Archivo | Función | Ejecutable |
|---|---|---|
| `proyecto_canario.py` | Programa principal: menú, agente, búsqueda de claves y descifrado | **`CanaryDefender.exe`** (incluye todo) |
| `canary_scripts_buscar_key_dump.py` | Busca claves candidatas en un volcado `.dmp` | `BuscarClaves.exe` |
| `canary_scripts_restore_all_ecc.py` | Programa manual: prueba las claves encontradas y restaura archivos `.ecc` | `RestaurarECC.exe` |
| `test_windows.py` | Pruebas automáticas | |
| `.github/workflows/build.yml` | Compilación, pruebas y publicación en GitHub Actions | |
| `CARTA_GANTT.md` | Planificación y evolución del proyecto | |

## Requisitos

- Windows 10, Windows 11 o Windows Server en una máquina virtual con *snapshot*.
- Permisos de administrador para ejecutar el agente.
- Python 3.12 solo si se ejecuta desde el código fuente. No necesita paquetes adicionales.

## Descarga

En la máquina virtual, descarga [CanaryDefender.exe](https://github.com/fescobar2017/ProyectoCanario/releases/latest/download/CanaryDefender.exe). Es un solo archivo, no se instala y no requiere iniciar sesión en GitHub.

En cada [Release](https://github.com/fescobar2017/ProyectoCanario/releases) están también:

- `RestaurarECC.exe`: programa manual para probar las claves encontradas y descifrar;
- `BuscarClaves.exe`: búsqueda de claves en un volcado, por comandos;
- `SHA256SUMS.txt`: para comprobar la integridad.

Los ejecutables no están firmados, por lo que Windows Defender o SmartScreen pueden advertir sobre ellos.

## Uso

Abre `CanaryDefender.exe`, acepta los permisos de administrador y elige una opción:

| Opción | Función |
|---|---|
| 1 | Iniciar la protección |
| 2 | Probar las claves encontradas y descifrar archivos `.ecc` |
| 3 | Buscar claves en un volcado `.dmp` |
| 4 | Probar la alerta |

También se puede usar por comandos, desde PowerShell como administrador en la carpeta del ejecutable.

### 1. Probar la alerta

```powershell
.\CanaryDefender.exe --probar-alerta
```

### 2. Iniciar el agente

```powershell
.\CanaryDefender.exe --proteger
```

Estará listo cuando muestre `CanaryDefender v4.0 ACTIVO`. Se detiene con **Ctrl + C**.

### 3. Probar la detección

En **otra** ventana de PowerShell, modifica un señuelo:

```powershell
Add-Content "C:\Users\Public\Documents\!00_trampa_control.docx" "prueba"
```

Esa ventana debería quedar suspendida y debería aparecer la alerta. El agente muestra el comando para cerrar el proceso.

### 4. Restaurar archivos de prueba

Abre `RestaurarECC.exe` con doble clic, o elige la opción 2 del menú de `CanaryDefender.exe`:

1. Presiona Enter para elegir el archivo de claves, o pega una clave de 64 caracteres.
2. Elige la carpeta con los `.ecc`.
3. El programa prueba cada clave y muestra cuál sirve.
4. Confirma con `s` para descifrar.

Se puede usar mientras el agente sigue activo.

Por comandos, reemplaza `1234` por el PID que indicó el agente:

```powershell
.\CanaryDefender.exe --descifrar C:\CanaryDefender\Recovered_Keys_PID_1234.txt C:\carpeta_prueba
```

También acepta una sola clave de 64 caracteres hexadecimales en lugar del archivo. El programa:

- prueba las claves con un archivo de formato conocido, como los señuelos `.docx`;
- no escribe nada si ninguna es correcta;
- no sobrescribe archivos existentes ni borra los `.ecc`.

### 5. Analizar un volcado por separado

```powershell
.\BuscarClaves.exe C:\CanaryDefender\Dump_PID_1234_1700000000.dmp
```

## Cómo funciona

| Etapa | Implementación |
|---|---|
| Señuelos | Tres `.docx` de 5 MB por carpeta, en `C:\`, carpetas públicas y Escritorio, Documentos y Descargas de cada usuario. Se omiten las carpetas de OneDrive |
| Auditoría | Reglas SACL sobre cada señuelo |
| Detección | Suscripción al evento de seguridad 4663 con `EvtSubscribe` |
| Identificación | PID y hora de creación del proceso, para no confundir un PID reutilizado |
| Contención | `NtSuspendProcess` sobre el proceso y sus descendientes |
| Alerta | `WTSSendMessage` en cada sesión activa |
| Evidencia | `MiniDumpWriteDump` con la memoria completa |
| Búsqueda de claves | Cadenas de 64 caracteres hexadecimales en ASCII y UTF-16 |
| Restauración | AES-256-CBC con BCrypt. La clave es el SHA-256 de la semilla encontrada |

Los resultados se guardan en `C:\CanaryDefender`, con acceso solo para `SYSTEM` y Administradores:

- `edr_audit.log`: registro de actividad;
- `Dump_PID_<pid>_<fecha>.dmp`: volcado de memoria;
- `Recovered_Keys_PID_<pid>.txt`: claves candidatas.

## Configuración

Se cambia al inicio de `proyecto_canario.py`:

| Opción | Valor inicial | Efecto |
|---|---|---|
| `AUTO_KILL` | `False` | Termina el proceso después del volcado |
| `HARDEN` | `False` | Protege al agente. **Si se cierra de forma abrupta, provoca una pantalla azul** |
| `DUMP_ON_DETECT` | `True` | Guarda el volcado de memoria |
| `INCLUDE_READ` | `False` | También reacciona a lecturas. Aumenta los falsos positivos |
| `MIN_CANARIES` | `1` | Señuelos distintos que debe tocar un proceso antes de actuar |
| `CANARY_MB` | `5` | Tamaño de cada señuelo |
| `USER_CANARIES` | `True` | Coloca señuelos en las carpetas de cada usuario |
| `POPUP` | `True` | Muestra la alerta en pantalla |

## Compilación y pruebas automáticas

GitHub Actions compila los ejecutables en Windows cada vez que cambia un `.py`. Los cambios en `main` se publican como un Release nuevo si pasan todas las pruebas. Antes de publicarlos comprueba que el restaurador rechace una clave incorrecta, recupere el documento con la correcta y no sobrescriba archivos. También comprueba que el código del agente cargue y que `CanaryDefender.exe` descifre por sí solo.

La detección, la suspensión, el volcado y la alerta **no** se prueban ahí: se validan en la máquina virtual.

## Limitaciones

- No restaura archivos cifrados con una clave distinta para cada uno. En ese caso solo contiene el ataque.
- No encuentra claves guardadas en bytes crudos, algo habitual en ransomware real.
- La restauración solo funciona con el formato `.ecc` usado en el laboratorio.
- La detección ocurre cuando se toca un señuelo, por lo que pueden cifrarse archivos antes.
- Editar, mover o borrar un señuelo desde un programa legítimo puede suspenderlo.
- Los procesos de Windows ubicados en rutas confiables no se suspenden, aunque hayan sido manipulados.
- Los usuarios creados después de iniciar el agente no tienen señuelos hasta que se reinicie.
- El agente se ejecuta como programa de consola. El repositorio no incluye una versión como servicio de Windows ni un instalador.

## Seguridad de las evidencias

Los volcados y las claves candidatas pueden contener información sensible. No los subas al repositorio.
