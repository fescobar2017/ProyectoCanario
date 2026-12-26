; Instalador unico de ProyectoCanario (Inno Setup 6.3 o superior).
; El workflow lo compila con: ISCC /DVersion=v4.1.3 /DRepo=usuario/ProyectoCanario instalador.iss

#ifndef Version
  #define Version "v0.0.0"
#endif
#ifndef Repo
  #error Falta /DRepo=usuario/repositorio
#endif

[Setup]
AppId={{7C1B0E52-6B0D-4C0B-9C55-2F0A6E3D41A7}
AppName=ProyectoCanario
AppVersion={#Version}
AppPublisher=ProyectoCanario
DefaultDirName={autopf}\ProyectoCanario
DefaultGroupName=ProyectoCanario
DisableDirPage=yes
DisableWelcomePage=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=salida
OutputBaseFilename=ProyectoCanario-Instalador
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\CanaryDefender.exe

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"

[Messages]
es.WelcomeLabel2=Se instalara [name/ver].%n%nSOLO PARA LABORATORIO: usalo en una maquina virtual aislada y con un snapshot previo. No lo instales en equipos de produccion.

[Tasks]
Name: "escritorio"; Description: "Crear accesos directos en el escritorio"
Name: "actualizar"; Description: "Mantener ProyectoCanario actualizado automaticamente"

[Files]
Source: "dist\CanaryDefender.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\RestaurarECC.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\BuscarClaves.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\version.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "actualizar_canario.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "descifrar_archivos.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Canary Defender"; Filename: "{app}\CanaryDefender.exe"; WorkingDir: "{app}"
Name: "{group}\Descifrar archivos"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -STA -ExecutionPolicy Bypass -File ""{app}\descifrar_archivos.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\RestaurarECC.exe"
Name: "{group}\Desinstalar ProyectoCanario"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Canary Defender"; Filename: "{app}\CanaryDefender.exe"; WorkingDir: "{app}"; Tasks: escritorio
Name: "{autodesktop}\Descifrar archivos"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -STA -ExecutionPolicy Bypass -File ""{app}\descifrar_archivos.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\RestaurarECC.exe"; Tasks: escritorio

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\actualizar_canario.ps1"" -Repo {#Repo} -Instalar"; StatusMsg: "Configurando la actualizacion automatica..."; Flags: runhidden skipifsilent; Tasks: actualizar

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /F /TN ""Actualizar ProyectoCanario"""; Flags: runhidden; RunOnceId: "QuitarTarea"

[UninstallDelete]
Type: files; Name: "{app}\actualizador.log"
Type: filesandordirs; Name: "{app}\_descarga"
