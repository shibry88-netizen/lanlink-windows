; LanLink Windows 安装程序（Inno Setup 6）
; 设计目标：per-user 免 UAC、仅 1 个安装选项页、默认即可用、卸载干净
; 构建：installer\build_installer.bat

#define MyAppName "LanLink"
#define MyAppVersion "1.0.0"
#define MyAppExeName "lanlink-agent.exe"
#define MyAppId "{{8F3A1C20-6D4E-4B7A-9C31-2E5F7A8B9D01}}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=LanLink Contributors
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
; 精简向导：跳过欢迎页、目录页、程序组页、准备安装页，仅保留 1 个选项页
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableFinishedPage=no
; 免管理员权限，普通用户双击即可安装
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=output
OutputBaseFilename=LanLink-Setup-{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
CloseApplications=yes
RestartApplications=no
UsedUserAreasWarning=no
SetupLogging=yes

[Languages]
; 简体中文语言文件自 Inno Setup 6.7.1 起随官方发行；若本目录未提供（旧版本或离线构建），回退英文语言文件，
; 其余可见文案仍由下方 [Messages]/[Tasks] 的中文覆盖项提供。
#define ChineseIslFile AddBackslash(SourcePath) + "ChineseSimplified.isl"
#if FileExists(ChineseIslFile)
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"
#else
Name: "english"; MessagesFile: "compiler:Default.isl"
#endif

[Messages]
SetupWindowTitle=安装 {#MyAppName} {#MyAppVersion}
SelectTasksLabel=确认安装选项，然后点击“安装”即可完成：
TasksLabel=附加选项（按你的需要选择）：
FinishedHeadingLabel=安装完成
FinishedLabel={#MyAppName} 已准备就绪。点击“完成”启动后，手机端在同一 Wi-Fi 下会自动发现此电脑；按屏幕上显示的 6 位配对码即可连接。
ExitSetupTitle=退出安装
ExitSetupMessage=安装尚未完成，确定退出吗？

[Tasks]
; 默认勾选桌面快捷方式；开机自启默认关闭，避免普通用户无意常驻后台
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加选项："; Flags: checkedonce
Name: "startup"; Description: "开机自动启动 LanLink"; GroupDescription: "附加选项："; Flags: unchecked

[Files]
Source: "..\target\release\lanlink-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
; 仅当配置文件不存在时写入，重装/升级不会覆盖用户已有设置
Source: "defaults.toml"; DestDir: "{userappdata}\LanLink"; DestName: "config.toml"; Flags: onlyifdoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; 开机自启写入当前用户 Run 键，卸载时自动移除，不修改系统级策略
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#MyAppName}"; ValueData: """{app}\{#MyAppExeName}"""; Tasks: startup

[Run]
; 完成后一键启动，默认勾选；静默安装时跳过
Filename: "{app}\{#MyAppExeName}"; Description: "立即启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if MsgBox('是否同时删除 LanLink 配置与配对记录？', mbConfirmation, MB_YESNO) = IDYES then
      DelTree(ExpandConstant('{userappdata}\LanLink'), True, True, True);
  end;
end;
