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
| `proyecto_canario.py` | Programa principal: ventana, agente, búsqueda de claves y descifrado | **`CanaryDefender.exe`** (incluye todo) |
| `canary_scripts_buscar_key_dump.py` | Busca claves candidatas en un volcado `.dmp` | Solo desde el código fuente; la ventana incluye esta función |
| `canary_scripts_restore_all_ecc.py` | Prueba las claves encontradas y restaura archivos `.ecc` | Incluido en `CanaryDefender.exe` |
| `incidentes.py` | Guarda cada incidente y reúne la evidencia | Incluido en `CanaryDefender.exe` |
| `informe.py` | Genera el informe en PDF | Incluido en `CanaryDefender.exe` |
| `recursos.py` | Logo e icono de la ventana | Incluido en `CanaryDefender.exe` |
| `test_windows.py` | Pruebas automáticas | |
| `.github/workflows/build.yml` | Compilación, pruebas y publicación en GitHub Actions | |
| `CARTA_GANTT.md` | Planificación y evolución del proyecto | |

## Requisitos

- Windows 10, Windows 11 o Windows Server en una máquina virtual con *snapshot*.
- Permisos de administrador para ejecutar el agente.
- Python 3.12 solo si se ejecuta desde el código fuente. No necesita paquetes adicionales.

## Descarga

En la máquina virtual, descarga [CanaryDefender.exe](https://github.com/fescobar2017/ProyectoCanario/releases/latest/download/CanaryDefender.exe). Es un solo archivo, no se instala y no requiere iniciar sesión en GitHub.

En cada [Release](https://github.com/fescobar2017/ProyectoCanario/releases) está también `SHA256SUMS.txt`, para comprobar la integridad.

El ejecutable no está firmado, por lo que Windows Defender o SmartScreen pueden advertir sobre él.

## Uso

Abre `CanaryDefender.exe` y acepta los permisos de administrador. Todo se maneja desde la ventana.

### Protección

1. Haz clic en **Probar alerta** para comprobar que se muestren los avisos.
2. Haz clic en **Iniciar protección** y espera a que diga **Protección activa**.
3. Para probar la detección, modifica un señuelo desde PowerShell:

```powershell
Add-Content "C:\Users\Public\Documents\!00_trampa_control.docx" "prueba"
```

Esa ventana de PowerShell debería quedar suspendida y aparecer en **Programas detenidos**. Cuando termine el análisis de su memoria, puedes cerrarla con **Terminar programa**.

### Segundo plano

- Al cerrar la ventana con la **X**, el programa queda junto al reloj y la protección sigue activa.
- Haz clic en el icono para volver a abrirla. Si no lo ves, búscalo en la flecha **^** de la barra de tareas.
- Para cerrarlo por completo, haz clic derecho en el icono y elige **Salir**.
- Marca **Iniciar con Windows** para que se abra protegiendo al iniciar sesión. Se crea la tarea programada `CanaryDefender` y una copia del programa en `C:\Program Files\CanaryDefender`. Al desmarcarla, se quitan.

### Informe del incidente

1. Selecciona el incidente en **Programas detenidos** y espera a que termine su análisis.
2. Haz clic en **Generar informe** y elige dónde guardar el PDF.

El informe incluye un resumen, la línea de tiempo, el origen y el hash del programa, los archivos cifrados, cómo se detuvo, la recuperación y sus límites. Se puede volver a generar después de restaurar archivos o terminar el programa. No incluye las claves.

La lista de archivos cifrados sale del USN Journal de NTFS, sin recorrer el disco. Detecta archivos conocidos a los que se agregó una extensión, por ejemplo `informe.docx.ecc`.

Los incidentes se guardan en `C:\CanaryDefender\incidentes` y siguen en la lista al volver a abrir el programa.

### Descifrar archivos

1. En **Programas detenidos**, haz clic en **Usar sus claves**, o abre la pestaña **Descifrar archivos** y elige un archivo de claves. También puedes pegar una clave de 64 caracteres o buscar claves en un volcado `.dmp`.
2. Elige la carpeta con los `.ecc`.
3. Haz clic en **Probar claves**. La tabla muestra cuál sirve; esta prueba no escribe nada.
4. Si hay una clave correcta, haz clic en **Descifrar archivos**.

El programa comprueba las claves con un archivo de formato conocido, como los señuelos `.docx`. No sobrescribe archivos existentes ni borra los `.ecc`.

### Notificaciones

En la pestaña **Notificaciones** puedes recibir un aviso en Google Chat o Discord cuando se detenga un programa:

1. Crea un webhook en tu espacio de Google Chat (**Apps e integraciones → Webhooks**; requiere Google Workspace) o en tu canal de Discord.
2. Pega el enlace, marca **Enviar notificaciones** y haz clic en **Guardar**.
3. Comprueba que llegue con **Enviar prueba**.

El mensaje incluye el nombre del equipo, la ruta del programa y el señuelo afectado. Nunca incluye las claves. El enlace es secreto y se guarda solo en el equipo, en `C:\CanaryDefender\config.json`.

### Por comandos (opcional)

```powershell
.\CanaryDefender.exe --proteger
.\CanaryDefender.exe --probar-alerta
.\CanaryDefender.exe --descifrar C:\CanaryDefender\Recovered_Keys_PID_1234.txt C:\carpeta_prueba
```

`--proteger` abre la ventana e inicia la protección de inmediato. `--segundo-plano` hace lo mismo, pero lo deja junto al reloj.

## Cómo funciona

| Etapa | Implementación |
|---|---|
| Señuelos | Tres `.docx` de 5 MB por carpeta, en `C:\`, carpetas públicas y Escritorio, Documentos y Descargas de cada usuario. Se omiten las carpetas de OneDrive |
| Auditoría | Reglas SACL sobre cada señuelo |
| Detección | Suscripción al evento de seguridad 4663 con `EvtSubscribe` |
| Identificación | PID y hora de creación del proceso, para no confundir un PID reutilizado |
| Contención | `NtSuspendProcess` sobre el proceso y sus descendientes |
| Alerta | `WTSSendMessage` en cada sesión activa y, si se configura, un webhook de Google Chat o Discord |
| Evidencia | `MiniDumpWriteDump` con la memoria completa |
| Búsqueda de claves | Cadenas de 64 caracteres hexadecimales en ASCII y UTF-16 |
| Restauración | AES-256-CBC con BCrypt. La clave es el SHA-256 de la semilla encontrada |

Los resultados se guardan en `C:\CanaryDefender`, con acceso solo para `SYSTEM` y Administradores:

- `edr_audit.log`: registro de actividad;
- `incidentes\INC-*.json`: datos de cada incidente;
- `config.json`: configuración de las notificaciones;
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

GitHub Actions compila `CanaryDefender.exe` en Windows cada vez que cambia un `.py`. Los cambios en `main` se publican como un Release nuevo si pasan todas las pruebas. Antes de publicarlo comprueba que el restaurador rechace una clave incorrecta, recupere el documento con la correcta y no sobrescriba archivos. También comprueba que el código del agente cargue y que `CanaryDefender.exe` descifre por sí solo.

La detección, la suspensión, el volcado y la alerta **no** se prueban ahí: se validan en la máquina virtual.

## Limitaciones

- No restaura archivos cifrados con una clave distinta para cada uno. En ese caso solo contiene el ataque.
- No encuentra claves guardadas en bytes crudos, algo habitual en ransomware real.
- La restauración solo funciona con el formato `.ecc` usado en el laboratorio.
- El informe no detecta archivos cifrados sin cambiar de nombre y los atribuye al programa por hora y extensión.
- La detección ocurre cuando se toca un señuelo, por lo que pueden cifrarse archivos antes.
- Editar, mover o borrar un señuelo desde un programa legítimo puede suspenderlo.
- Los procesos de Windows ubicados en rutas confiables no se suspenden, aunque hayan sido manipulados.
- Los usuarios creados después de iniciar el agente no tienen señuelos hasta que se reinicie.
- La protección funciona solo con la sesión iniciada y mientras el programa esté abierto o junto al reloj. El repositorio no incluye una versión como servicio de Windows ni un instalador.

## Seguridad de las evidencias

Los volcados y las claves candidatas pueden contener información sensible. No los subas al repositorio.
