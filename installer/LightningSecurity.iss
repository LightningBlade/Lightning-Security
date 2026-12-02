#define AppName "Lightning Security"
#define AppVersion "0.2.0"
[Setup]
AppId={{B8E4F2A1-9A31-4D4D-9E22-1B75A0C0F001}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Lightning Security Project
DefaultDirName={autopf}\Lightning Security
DefaultGroupName=Lightning Security
UninstallDisplayName=Lightning Security
UninstallDisplayIcon={app}\LightningSecurity.exe
OutputDir=..\dist-installer
OutputBaseFilename=LightningSecurity-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
Uninstallable=yes
[Files]
Source: "..\dist\LightningSecurity.exe"; DestDir: "{app}"; Flags: ignoreversion
[Icons]
Name: "{group}\Lightning Security"; Filename: "{app}\LightningSecurity.exe"
Name: "{autodesktop}\Lightning Security"; Filename: "{app}\LightningSecurity.exe"; Tasks: desktopicon
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"
[Run]
Filename: "{app}\LightningSecurity.exe"; Description: "Launch Lightning Security"; Flags: postinstall nowait skipifsilent
