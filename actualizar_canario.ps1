# Mantiene ProyectoCanario al dia con el ultimo Release publico de GitHub.
# Lo copia y configura el instalador; no hace falta ejecutarlo a mano.

param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$')]
    [string]$Repo,
    [switch]$Instalar       # solo crea la tarea programada
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Tarea = 'Actualizar ProyectoCanario'
$NombreInstalador = 'ProyectoCanario-Instalador.exe'
$Log = Join-Path $PSScriptRoot 'actualizador.log'
$ArchivoVersion = Join-Path $PSScriptRoot 'version.txt'
$Tmp = Join-Path $PSScriptRoot '_descarga'

function Anotar($Texto) {
    $linea = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Texto"
    Add-Content -Path $Log -Value $linea
    Write-Host $linea
}

function CrearTarea {
    $argumentos = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Repo $Repo"
    $usuario = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $accion = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $argumentos
    $disparadores = @(
        (New-ScheduledTaskTrigger -AtLogOn -User $usuario),
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(1) -RepetitionInterval (New-TimeSpan -Hours 1) -RepetitionDuration (New-TimeSpan -Days 3650))
    )
    $permisos = New-ScheduledTaskPrincipal -UserId $usuario -LogonType Interactive -RunLevel Highest
    $ajustes = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -Force -TaskName $Tarea -Action $accion -Trigger $disparadores -Principal $permisos -Settings $ajustes | Out-Null
    Anotar 'Actualizacion automatica activada: al iniciar sesion y cada 1 hora'
}

function Actualizar {
    $release = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'ProyectoCanario' }
    $nueva = $release.tag_name
    $actual = ''
    if (Test-Path $ArchivoVersion) { $actual = "$(Get-Content $ArchivoVersion -Raw)".Trim() }
    if ($nueva -eq $actual) { Anotar "Ya esta al dia ($actual)"; return }

    $abiertos = @(Get-Process -Name 'CanaryDefender', 'RestaurarECC', 'BuscarClaves' -ErrorAction SilentlyContinue)
    if ($abiertos.Count -gt 0) {
        Anotar "Hay version nueva ($nueva), pero el programa esta en uso. Se reintenta despues."
        return
    }

    # Descargar y verificar antes de tocar lo instalado
    if (Test-Path $Tmp) { Remove-Item $Tmp -Recurse -Force }
    New-Item -ItemType Directory -Path $Tmp | Out-Null
    foreach ($nombre in @($NombreInstalador, 'SHA256SUMS.txt')) {
        $asset = $release.assets | Where-Object { $_.name -eq $nombre } | Select-Object -First 1
        if (-not $asset) { throw "El release $nueva no trae $nombre" }
        Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile (Join-Path $Tmp $nombre)
    }
    $exe = Join-Path $Tmp $NombreInstalador
    $esperado = ''
    foreach ($linea in Get-Content (Join-Path $Tmp 'SHA256SUMS.txt')) {
        if ($linea -match '^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$' -and $Matches[2] -eq $NombreInstalador) { $esperado = $Matches[1] }
    }
    if (-not $esperado -or (Get-FileHash -Algorithm SHA256 -Path $exe).Hash -ne $esperado) { throw 'SHA-256 del instalador no coincide' }

    $p = Start-Process -FilePath $exe -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/NOCLOSEAPPLICATIONS' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "El instalador termino con codigo $($p.ExitCode)" }
    Anotar "Actualizado a $nueva"
}

try {
    if ($Instalar) { CrearTarea } else { Actualizar }
} catch {
    Anotar "ERROR: $($_.Exception.Message)"
    exit 1
} finally {
    if (Test-Path $Tmp) { Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
