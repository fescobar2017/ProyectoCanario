# Carta Gantt: CanaryDefender

Proyecto de título de Francisco Escobar Roa. Período: 23 de octubre de 2026 al 8 de enero de 2027.

```mermaid
gantt
    title CanaryDefender (octubre 2026 - enero 2027)
    dateFormat YYYY-MM-DD
    axisFormat %d/%m
    tickInterval 1week
    weekday monday
    inclusiveEndDates
    todayMarker off

    section Propuesta
    Idea inicial, solo detener               :done, a1, 2026-10-23, 2026-11-08
    Nuevo enfoque, pausar y capturar memoria :done, a2, 2026-11-09, 2026-11-21
    Envío de la primera parte (V1)           :milestone, done, a3, 2026-11-22, 0d
    Ajustes por observaciones                :done, a4, 2026-11-23, 2026-11-28
    Versión corregida (V2)                   :milestone, done, a5, 2026-11-28, 0d

    section Desarrollo
    Construcción del agente hasta v4.0       :done, b1, 2026-11-23, 2026-12-03
    Publicación en GitHub                    :milestone, done, b2, 2026-12-03, 0d
    Preparación del laboratorio (VM)         :b3, 2026-12-04, 2026-12-14
    Diseño de pruebas y métricas             :b4, 2026-12-14, 2026-12-21
    Validación de claves, señuelos y alerta  :done, b5, 2026-12-22, 2026-12-22
    Compilación con GitHub Actions           :done, b6, 2026-12-22, 2026-12-22
    Interfaz gráfica y ejecutable único      :done, b7, 2026-12-26, 2026-12-26
    Notificaciones, segundo plano e inicio con Windows :done, b8, 2026-12-26, 2026-12-26
    Registro e informe de incidentes         :done, b9, 2026-12-26, 2026-12-26
    Publicación de la versión v4.1.8         :milestone, done, b10, 2026-12-26, 0d

    section Revisión
    Interfaz, descifrado y notificaciones    :r1, 2026-12-27, 2026-12-27
    Segundo plano e inicio con Windows       :r2, 2026-12-28, 2026-12-28
    Informe con un incidente de laboratorio  :r3, 2026-12-29, 2026-12-29
    Correcciones y versión candidata         :r4, 2026-12-30, 2026-12-31

    section Validación
    Detección y contención en la VM          :active, c1, 2026-12-23, 2026-12-28
    Medición de tiempos y archivos afectados :c2, 2026-12-28, 2026-12-30
    Captura de evidencias y búsqueda de claves :c3, 2026-12-29, 2026-12-31
    Falsos positivos                         :c4, 2026-12-30, 2027-01-02

    section Cierre
    Capítulo de desarrollo y resultados      :d1, 2026-12-30, 2027-01-04
    Recomendaciones y conclusiones           :d2, 2027-01-04, 2027-01-06
    Bibliografía y revisión final            :d3, 2027-01-05, 2027-01-07
    Preparación de la defensa                :d4, 2027-01-05, 2027-01-08
    Entrega final                            :milestone, crit, d5, 2027-01-08, 0d
```

Actualizada el 26 de diciembre de 2026.

Gris: terminado. Celeste: en curso. Azul: pendiente o por confirmar. Rombo: hito.

## Cómo evolucionó el proyecto

| Etapa | Fecha | Qué cambió |
|---|---|---|
| Idea inicial | Antes del 22-11-2026 | Detectar el ransomware y detenerlo. |
| Primera parte (V1) | 22-11-2026 | En vez de solo detenerlo, se suspende el proceso y se captura su memoria para buscar claves y evaluar la recuperación de archivos. |
| Versión corregida (V2) | 28-11-2026 | Se acota el alcance según las observaciones (detalle abajo). |
| Agente v4.0 | 03-12-2026 | Primera publicación del código en GitHub. |
| Mejoras | 22-12-2026 | Verificación de claves antes de restaurar, señuelos por usuario, alerta en pantalla y compilación automática. |
| Versiones v4.1.2 a v4.1.8 | 26-12-2026 | De un programa por consola a una aplicación con ventana en un solo `.exe`: descifrado integrado, notificaciones, segundo plano, inicio con Windows e informe en PDF (detalle abajo). |

### Cambios entre V1 y V2

| Tema | V1 (22-11) | V2 (28-11) |
|---|---|---|
| Título | Detección y Neutralización de Ransomware | Prototipo de agente de seguridad para la detección y contención de ransomware mediante archivos señuelo |
| Problema | Descripción general | Separado en antecedentes, causas y consecuencias, con datos de CTI Entel Digital 2026 |
| Foco | Neutralizar y evaluar la recuperación de información | Detectar, contener y recopilar evidencias |
| Búsqueda de claves | Parte del objetivo principal | Evaluación experimental, dentro de un objetivo específico |
| Monitoreo | Sensores de kernel | Monitoreo de eventos y procesos |
| Marco teórico | MITRE ATT&CK, tríada CIA, ISO/IEC 27001, Ley 21.663 | Suma NIST SP 800-61 y relaciona cada concepto con CanaryDefender |
| Validación | Pruebas controladas, sin métricas definidas | Tiempo de detección, tiempo de contención, archivos afectados, falsos positivos y captura de evidencias |

### Versiones publicadas el 26-12-2026

| Versión | Qué se agregó |
|---|---|
| [v4.1.2](https://github.com/fescobar2017/ProyectoCanario/releases/tag/v4.1.2) | Publicación automática de cada versión en Releases |
| [v4.1.3](https://github.com/fescobar2017/ProyectoCanario/releases/tag/v4.1.3) | Agente, búsqueda de claves y descifrado en un mismo programa |
| [v4.1.4](https://github.com/fescobar2017/ProyectoCanario/releases/tag/v4.1.4) | Interfaz con ventanas y un solo ejecutable |
| [v4.1.5](https://github.com/fescobar2017/ProyectoCanario/releases/tag/v4.1.5) | Diseño institucional |
| [v4.1.6](https://github.com/fescobar2017/ProyectoCanario/releases/tag/v4.1.6) | Notificaciones por Google Chat y Discord |
| [v4.1.7](https://github.com/fescobar2017/ProyectoCanario/releases/tag/v4.1.7) | Icono junto al reloj e inicio con Windows |
| [v4.1.8](https://github.com/fescobar2017/ProyectoCanario/releases/tag/v4.1.8) | Registro de incidentes e informe en PDF |

Del 27 al 31 de diciembre se revisa cada función en la máquina virtual y se corrigen los errores que aparezcan.

## Actividades y objetivos específicos (V2)

| Objetivo específico | Actividades de la carta |
|---|---|
| 1. Analizar cifrado, velocidad y patrones de recorrido | Preparación del laboratorio; medición de tiempos y archivos afectados |
| 2. Diseñar la defensa con señuelos y monitoreo | Construcción del agente; señuelos y alerta; notificaciones y segundo plano |
| 3. Implementar la suspensión y captura de memoria | Construcción del agente; detección y contención en la VM |
| 4. Desarrollar utilidades de análisis forense | Validación de claves; captura de evidencias y búsqueda de claves; registro e informe de incidentes |
| 5. Validar el prototipo con métricas | Revisión de cada función; diseño de pruebas; medición de tiempos; falsos positivos |

## Detalle de fechas

| Actividad | Inicio | Término | Origen de la fecha |
|---|---|---|---|
| Idea inicial, solo detener | 23-10-2026 | 08-11-2026 | Inicio: creación del archivo de la presentación. Término estimado |
| Nuevo enfoque, pausar y capturar memoria | 09-11-2026 | 21-11-2026 | Estimada |
| Envío de la primera parte (V1) | 22-11-2026 | 22-11-2026 | Real |
| Ajustes por observaciones | 23-11-2026 | 28-11-2026 | Inicio estimado, término real |
| Versión corregida (V2) | 28-11-2026 | 28-11-2026 | Real |
| Construcción del agente hasta v4.0 | 23-11-2026 | 03-12-2026 | Inicio estimado, término por commit |
| Publicación en GitHub | 03-12-2026 | 03-12-2026 | Commit |
| Preparación del laboratorio (VM) | 04-12-2026 | 14-12-2026 | Estimada |
| Diseño de pruebas y métricas | 14-12-2026 | 21-12-2026 | Estimada |
| Validación de claves, señuelos y alerta | 22-12-2026 | 22-12-2026 | Commit |
| Compilación con GitHub Actions | 22-12-2026 | 22-12-2026 | Commit |
| Interfaz gráfica y ejecutable único | 26-12-2026 | 26-12-2026 | Commit |
| Notificaciones, segundo plano e inicio con Windows | 26-12-2026 | 26-12-2026 | Commit |
| Registro e informe de incidentes | 26-12-2026 | 26-12-2026 | Commit |
| Publicación de la versión v4.1.8 | 26-12-2026 | 26-12-2026 | Commit |
| Revisión: interfaz, descifrado y notificaciones | 27-12-2026 | 27-12-2026 | Planificada |
| Revisión: segundo plano e inicio con Windows | 28-12-2026 | 28-12-2026 | Planificada |
| Revisión: informe con un incidente de laboratorio | 29-12-2026 | 29-12-2026 | Planificada |
| Correcciones y versión candidata | 30-12-2026 | 31-12-2026 | Planificada |
| Detección y contención en la VM | 23-12-2026 | 28-12-2026 | Planificada, en curso |
| Medición de tiempos y archivos afectados | 28-12-2026 | 30-12-2026 | Planificada |
| Captura de evidencias y búsqueda de claves | 29-12-2026 | 31-12-2026 | Planificada |
| Falsos positivos | 30-12-2026 | 02-01-2027 | Planificada |
| Capítulo de desarrollo y resultados | 30-12-2026 | 04-01-2027 | Planificada |
| Recomendaciones y conclusiones | 04-01-2027 | 06-01-2027 | Planificada |
| Bibliografía y revisión final | 05-01-2027 | 07-01-2027 | Planificada |
| Preparación de la defensa | 05-01-2027 | 08-01-2027 | Planificada |
| Entrega final | 08-01-2027 | 08-01-2027 | Planificada |
