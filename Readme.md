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

## Vista de la aplicación

*Las capturas y el informe de esta sección usan datos simulados.*

**Protección:** estado, programas detenidos y registro.

![Pestaña Protección con un programa suspendido](docs/captura_proteccion.png)

**Descifrar archivos:** prueba cada clave y muestra cuál sirve antes de escribir nada.

![Pestaña Descifrar archivos con una clave correcta](docs/captura_descifrado.png)

**Notificaciones:** aviso por Google Chat o Discord.

![Pestaña Notificaciones](docs/captura_notificaciones.png)

**Informe del incidente:** PDF que genera la aplicación. [Ver el ejemplo completo](docs/informe_ejemplo.pdf).

[![Primeras páginas del informe de ejemplo](docs/informe_ejemplo.png)](docs/informe_ejemplo.pdf)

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
| `wannacry.py` | Busca en la memoria la clave de WannaCry y descifra `.WNCRY` | Incluido en `CanaryDefender.exe` |
| `recursos.py` | Logo e icono de la ventana | Incluido en `CanaryDefender.exe` |
| `test_windows.py` | Pruebas automáticas | |
| `.github/workflows/build.yml` | Compilación, pruebas y publicación en GitHub Actions | |
| `CARTA_GANTT.md` | Planificación y evolución del proyecto | |
| `docs/` | Capturas e informe de ejemplo | |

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
3. Haz clic en **Probar claves**. Si los archivos son de una familia no compatible, la aplicación lo indica. La tabla muestra cuál sirve; esta prueba no escribe nada.
4. Si hay una clave correcta, haz clic en **Descifrar archivos**.

El programa comprueba las claves con un archivo de formato conocido, como los señuelos `.docx`. No sobrescribe archivos existentes ni borra los `.ecc`.

### Descifrar archivos de WannaCry (experimental)

Elige la carpeta con los `.WNCRY` y haz clic en **Probar claves**. No hace falta elegir un archivo de claves:

1. La aplicación usa la clave pública `00000000.pky`, que WannaCry deja en su carpeta. La copia automáticamente al detectar el ataque; si falta, se puede elegir a mano.
2. Busca en los volcados guardados uno de los dos números primos que forman la clave privada. Puede tardar varios minutos.
3. Si lo encuentra, reconstruye la clave privada y permite descifrar los archivos.

**No siempre funciona.** Depende de que Windows no haya borrado esos números de la memoria, algo habitual en versiones recientes. En la prueba de laboratorio la clave no estaba en el volcado.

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

## Compilación y publicación con GitHub Actions

El archivo [`.github/workflows/build.yml`](.github/workflows/build.yml) compila, prueba y publica el programa sin pasos manuales. Si una etapa falla, no se publica nada y la versión anterior sigue disponible.

```mermaid
flowchart TD
    A["Cambio en un .py o en build.yml"] --> B
    M["Botón Run workflow"] --> B
    subgraph build["Trabajo build, en Windows"]
        B["Instalar Python 3.12, PyInstaller y cryptography"] --> C["Compilar CanaryDefender.exe"]
        C --> D{"¿Pasan las pruebas?"}
        D -->|Sí| E["Calcular SHA-256 y guardar el artifact"]
    end
    D -->|No| X["Se detiene: no se publica"]
    E --> F{"¿Rama principal o tag v*?"}
    F -->|No| Y["Queda solo el artifact"]
    F -->|Sí| G
    subgraph release["Trabajo release, en Ubuntu"]
        G["Descargar el artifact"] --> H["Definir la versión"]
        H --> I["Publicar el Release"]
    end
```

### Cuándo se ejecuta

| Acción | Compila y prueba | Publica un Release |
|---|---|---|
| Push a `main` que cambia un `.py` o `build.yml` | Sí | Sí |
| Push a `main` que cambia solo documentación o imágenes | No | No |
| Push a otra rama que cambia un `.py` o `build.yml` | Sí | No |
| Botón **Run workflow** en `main` | Sí | Sí |
| Tag que empieza con `v`, por ejemplo `v5.0` | Sí | Sí, con ese nombre |

### Cómo se numeran las versiones

Las versiones automáticas usan `VERSION_BASE` y el número de ejecución de GitHub Actions. Por ejemplo, `v4.1.8` es la ejecución 8 con la base `v4.1`. Si una ejecución falla, su número no se publica, por lo que puede haber saltos.

Para pasar a otra serie, se cambia `VERSION_BASE` en `build.yml`. También se puede publicar una versión con nombre propio:

```bash
git tag v5.0
git push origin v5.0
```

### Qué contiene cada Release

| Archivo | Contenido |
|---|---|
| `CanaryDefender.exe` | Programa completo |
| `SHA256SUMS.txt` | Hash del ejecutable |
| `Source code` | Código fuente de esa versión. Lo agrega GitHub |

Para comprobar la descarga, compara este resultado con `SHA256SUMS.txt`:

```powershell
Get-FileHash .\CanaryDefender.exe -Algorithm SHA256
```

### Permisos

El trabajo que compila solo puede leer el repositorio. El permiso de escritura se da únicamente al que publica, con el token temporal que GitHub crea para cada ejecución. No se guardan contraseñas ni claves en el repositorio.

## Pruebas

### Automáticas

Se ejecutan en Windows con cada versión. El código está en `test_windows.py` y los resultados, en [Actions](https://github.com/fescobar2017/ProyectoCanario/actions).

| Prueba | Qué comprueba |
|---|---|
| Restaurador | Rechaza una clave incorrecta, recupera el documento con la correcta y no sobrescribe archivos |
| Ejecutable | `CanaryDefender.exe` descifra por sí solo |
| Agente | Carga las funciones de Windows, asocia las unidades y lee la hora de creación de un proceso |
| Ventana | Se construye y se cierra sin errores |
| Segundo plano | Crea el icono junto al reloj, evita abrir el programa dos veces y crea y borra la tarea de inicio |
| Notificaciones | Acepta solo enlaces de Google Chat y Discord. No envía mensajes |
| Evidencia | Lee el origen de descarga, el hash, la firma, el usuario y el proceso padre. Busca los archivos cifrados en el USN Journal, si está disponible |
| Formatos | Reconoce extensiones agregadas, como `.ecc` o `.WNCRY`, y no cuenta dos veces un archivo renombrado |
| WannaCry | Con archivos y un volcado de prueba, reconstruye la clave, descifra y rechaza la clave de otro equipo |
| Informe | Genera el PDF de un incidente de prueba |

La detección, la suspensión, el volcado y la alerta **no** se prueban ahí: se validan en la máquina virtual.

### En la máquina virtual

Resultados preliminares, con una muestra de cada familia:

| Resultado | TeslaCrypt | WannaCry |
|---|---|---|
| ¿Se detuvo el cifrado? | Sí | Sí |
| ¿Quedaron archivos a salvo? | Por medir | Sí, quedaron carpetas intactas |
| Archivos cifrados antes de detenerlo | Por medir | 105 |
| ¿Se encontró la clave en memoria? | Sí | No |
| ¿Se recuperaron los archivos cifrados? | Sí | No |

**Qué muestran estos dos casos:**

- **Se puede contener sin conocer la familia.** En ambos bastó con que el ransomware tocara un señuelo.
- **Contener no asegura recuperar.** TeslaCrypt mantiene en memoria la clave que descifra. WannaCry no necesita su clave privada para cifrar, por lo que puede eliminarla antes de empezar.
- **La detección no evita toda la pérdida.** Parte cuando se toca un señuelo, y antes de eso se alcanzan a cifrar archivos. Por eso el prototipo no reemplaza a los respaldos.

En WannaCry no se evaluó si también se detuvo su propagación por la red.

Las mediciones repetidas se completarán durante la validación, según la [carta Gantt](CARTA_GANTT.md).

| Métrica | Cómo se mide | Resultado |
|---|---|---|
| Tasa de contención | Ataques detenidos sobre ataques ejecutados | Pendiente |
| Tiempo de contención | Desde que se toca el señuelo hasta suspender el proceso | Pendiente |
| Archivos afectados | Archivos cifrados antes de la suspensión | Pendiente |
| Captura de evidencias | Volcados obtenidos y claves encontradas | Pendiente |
| Recuperación | Archivos restaurados sobre archivos cifrados | Pendiente |
| Falsos positivos | Programas legítimos suspendidos durante el uso normal | Pendiente |

## Qué tipos de ransomware detiene y con qué efectividad

CanaryDefender no reconoce familias: reacciona cuando un programa modifica o borra un archivo señuelo. Por eso su efectividad depende de **cómo ataca** el ransomware, no de su nombre.

### Contención por tipo de ataque

| Tipo de ataque | Efectividad esperada | Por qué |
|---|---|---|
| Cifra los archivos recorriendo carpetas | **Alta** | Tarde o temprano toca un señuelo. **Probado con TeslaCrypt y WannaCry** |
| Borra o sobrescribe archivos (*wiper*) | **Alta** | Borrar o modificar un señuelo también lo activa |
| Usa PowerShell o scripts para cifrar | **Alta** | Se suspende el proceso que modifica el señuelo, aunque el programa sea legítimo |
| Cifra muy rápido, con varios hilos o solo una parte de cada archivo | **Media** | Lo detecta igual, pero puede cifrar más archivos antes |
| Evita los señuelos o cifra solo ciertas carpetas | **Baja** | Si no toca un señuelo, no hay detección |
| Se oculta en un proceso de Windows de confianza | **Baja** | Esos procesos no se suspenden, para no dañar el sistema |
| Cifra desde otro equipo por una carpeta compartida | **Baja** | El proceso atacante no está en este equipo |
| Cifra el disco completo o el arranque | **Ninguna** | No modifica los archivos uno por uno |
| Solo bloquea la pantalla | **Ninguna** | No toca archivos |
| Roba información sin cifrar | **Ninguna** | Con la configuración inicial, leer un señuelo no activa la detección |

Solo TeslaCrypt y WannaCry están probados. Los demás niveles son una **estimación según el diseño** del prototipo, no resultados medidos.

### Recuperación según el tipo de clave

| Manejo de la clave | Posibilidad de recuperar | Ejemplos |
|---|---|---|
| Una misma clave para todos los archivos, visible en memoria como texto | **Lograda en laboratorio** | TeslaCrypt (`.ecc`) |
| Una misma clave, guardada en memoria en formato binario | No disponible en esta versión | |
| Una clave por archivo, protegida con una clave RSA creada en el equipo | Experimental: solo si los primos de esa clave siguen en memoria. **No se logró en la prueba** | WannaCry (`.WNCRY`) |
| Una clave por archivo, protegida directamente con la clave pública del atacante | Poco probable | LockBit, Akira |

**Detener no asegura encontrar la clave.** La clave privada del atacante nunca pasa por el equipo, y el volcado podría contener, a lo más, las claves de los archivos que se estaban cifrando. Además, el prototipo solo restaura los formatos `.ecc` y `.WNCRY`. En los demás casos, su aporte es **limitar el daño**: lo que no alcanzó a cifrarse se conserva, y el resto se recupera desde un respaldo.

### Cómo se mide la efectividad

| Indicador | Cálculo |
|---|---|
| Tasa de contención | Ataques detenidos ÷ ataques ejecutados × 100 |
| Archivos protegidos | (Archivos totales − archivos cifrados) ÷ archivos totales × 100 |
| Tiempo de contención | Hora de suspensión − hora en que se tocó el señuelo |
| Tasa de recuperación | Archivos restaurados ÷ archivos cifrados × 100 |
| Falsos positivos | Programas legítimos suspendidos durante el uso normal |

Los resultados se publican en la sección [Pruebas](#pruebas) a medida que se completan.

## Limitaciones

- No restaura archivos cifrados con una clave distinta para cada uno. En ese caso solo contiene el ataque.
- No encuentra claves guardadas en bytes crudos, algo habitual en ransomware real.
- La restauración solo funciona con los formatos `.ecc` usado en el laboratorio y `.WNCRY`.
- El informe no detecta archivos cifrados sin cambiar de nombre y los atribuye al programa por hora y extensión.
- La detección ocurre cuando se toca un señuelo, por lo que pueden cifrarse archivos antes.
- Editar, mover o borrar un señuelo desde un programa legítimo puede suspenderlo.
- Los procesos de Windows ubicados en rutas confiables no se suspenden, aunque hayan sido manipulados.
- Los usuarios creados después de iniciar el agente no tienen señuelos hasta que se reinicie.
- La protección funciona solo con la sesión iniciada y mientras el programa esté abierto o junto al reloj. El repositorio no incluye una versión como servicio de Windows ni un instalador.
