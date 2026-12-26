# Asistente para descifrar archivos .ecc con RestaurarECC.exe, sin escribir comandos.
# Pide permisos de administrador porque las claves estan en C:\CanaryDefender.

$ErrorActionPreference = 'Stop'
$yo = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $yo.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    try {
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -STA -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    } catch {
        Write-Host 'Se necesitan permisos de administrador para leer las claves.'
        Read-Host 'Presiona Enter para cerrar'
    }
    exit
}

function Descifrar {
    Add-Type -AssemblyName System.Windows.Forms
    $claves = @(Get-ChildItem 'C:\CanaryDefender\Recovered_Keys_PID_*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    if ($claves.Count -eq 0) {
        Write-Host 'No hay claves recuperadas en C:\CanaryDefender.'
        Write-Host 'CanaryDefender las guarda ahi cuando detiene un proceso y encuentra posibles claves en su memoria.'
        Write-Host 'Sin una clave no es posible descifrar los archivos.'
        return
    }

    Write-Host '1) Elige el archivo de claves. El mas reciente ya viene seleccionado.'
    $archivo = New-Object System.Windows.Forms.OpenFileDialog
    $archivo.Title = 'Elige el archivo de claves'
    $archivo.InitialDirectory = 'C:\CanaryDefender'
    $archivo.Filter = 'Claves recuperadas|Recovered_Keys_PID_*.txt'
    $archivo.FileName = $claves[0].Name
    if ($archivo.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { Write-Host 'Cancelado.'; return }

    Write-Host '2) Elige la carpeta que contiene los archivos .ecc.'
    $carpeta = New-Object System.Windows.Forms.FolderBrowserDialog
    $carpeta.Description = 'Elige la carpeta con los archivos .ecc'
    $carpeta.ShowNewFolderButton = $false
    if ($carpeta.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { Write-Host 'Cancelado.'; return }

    Write-Host ''
    & (Join-Path $PSScriptRoot 'RestaurarECC.exe') $archivo.FileName $carpeta.SelectedPath
}

$Host.UI.RawUI.WindowTitle = 'Descifrar archivos - ProyectoCanario'
try { Descifrar } catch { Write-Host "ERROR: $($_.Exception.Message)" }
Write-Host ''
Read-Host 'Presiona Enter para cerrar'
