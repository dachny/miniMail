[Setup]
AppId={{8F6D3C91-4B2A-4D7E-9A1C-5E3B8F2C1A04}
AppName=MiniMail Server
AppVersion=1.1.0
DefaultDirName={autopf}\MiniMail
DefaultGroupName=MiniMail Server
OutputDir=..\..\dist
OutputBaseFilename=MiniMail-Setup-x64
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
DisableProgramGroupPage=yes

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "firewall"; Description: "Открыть порты SMTP (25, 465, 587), HTTP-01 (80) и веб-админку для LAN в Брандмауэре Windows"; Flags: checkedonce
Name: "startservice"; Description: "Запустить службу MiniMailServer сразу после установки"; Flags: checkedonce
Name: "issuecert"; Description: "Выпустить сертификат Let's Encrypt сразу (только если порт 80 уже проброшен на этот ПК)"; Flags: unchecked

[Files]
Source: "..\..\out\build\win-x64-release-static\minimaild.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\webui\*"; DestDir: "{app}\webui"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "acme\*"; DestDir: "{app}\acme"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{commonappdata}\MiniMail"
Name: "{commonappdata}\MiniMail\certs"

[Icons]
Name: "{group}\MiniMail Веб-админка"; Filename: "{code:GetWebUrl}"
Name: "{group}\Выпустить сертификат Let's Encrypt"; Filename: "{app}\issue-cert.cmd"
Name: "{group}\Удалить MiniMail Server"; Filename: "{uninstallexe}"

[Run]
; Универсальные права доступа (SYSTEM и Администраторы на любой локали Windows)
Filename: "icacls.exe"; Parameters: """{commonappdata}\MiniMail"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden

; Пересоздание службы Windows с автозапуском и автовосстановлением
Filename: "sc.exe"; Parameters: "delete MiniMailServer"; Flags: runhidden
Filename: "sc.exe"; Parameters: "create MiniMailServer binPath= ""\""{app}\minimaild.exe\"""" start= auto DisplayName= ""MiniMail Server"""; Flags: runhidden
Filename: "sc.exe"; Parameters: "description MiniMailServer ""MiniMail C++20 SMTP Server"""; Flags: runhidden
Filename: "sc.exe"; Parameters: "failure MiniMailServer reset= 86400 actions= restart/5000/restart/15000/restart/30000"; Flags: runhidden

; Правила Брандмауэра Windows
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""MiniMail Inbound SMTP"""; Flags: runhidden; Tasks: firewall
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""MiniMail Inbound SMTP"" dir=in action=allow protocol=TCP localport=25,465,587"; Flags: runhidden; Tasks: firewall
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ACME HTTP-01 (80)"""; Flags: runhidden; Tasks: firewall
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""ACME HTTP-01 (80)"" dir=in action=allow protocol=TCP localport=80"; Flags: runhidden; Tasks: firewall
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""MiniMail WebAdmin (LAN)"""; Flags: runhidden; Tasks: firewall
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""MiniMail WebAdmin (LAN)"" dir=in action=allow protocol=TCP localport={code:GetWebPort} remoteip=localsubnet"; Flags: runhidden; Tasks: firewall; Check: IsLanWebBind

; Запуск службы и (опционально) выпуск Let's Encrypt
Filename: "sc.exe"; Parameters: "start MiniMailServer"; Flags: runhidden; Tasks: startservice
Filename: "{app}\issue-cert.cmd"; Flags: shellexec waituntilterminated; Tasks: issuecert

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop MiniMailServer"; Flags: runhidden; RunOnceId: "StopMiniMail"
Filename: "sc.exe"; Parameters: "delete MiniMailServer"; Flags: runhidden; RunOnceId: "DelMiniMail"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""MiniMail Inbound SMTP"""; Flags: runhidden; RunOnceId: "DelFwSmtp"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ACME HTTP-01 (80)"""; Flags: runhidden; RunOnceId: "DelFwAcme"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""MiniMail WebAdmin (LAN)"""; Flags: runhidden; RunOnceId: "DelFwWeb"
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""simple-acme renew (acme-v02.api.letsencrypt.org)"" /F"; Flags: runhidden; RunOnceId: "DelAcmeTask"

[Code]
var
  ConfigPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  ConfigPage := CreateInputQueryPage(wpSelectTasks,
    'Настройка MiniMail Server',
    'Укажите параметры почтового сервера',
    'Параметры будут записаны в C:\ProgramData\MiniMail\config.json (если файл ещё не создан) и в скрипт Let''s Encrypt.');
  ConfigPage.Add('Почтовый хост (hostname):', False);
  ConfigPage.Add('IP веб-админки (127.0.0.1 или LAN IP):', False);
  ConfigPage.Add('Порт веб-админки:', False);
  ConfigPage.Add('Email для Let''s Encrypt:', False);
  ConfigPage.Values[0] := 'mail.example.com';
  ConfigPage.Values[1] := '127.0.0.1';
  ConfigPage.Values[2] := '8081';
  ConfigPage.Values[3] := 'admin@example.com';
end;

function GetWebPort(Param: String): String;
var
  P: Integer;
begin
  P := StrToIntDef(Trim(ConfigPage.Values[2]), 8081);
  if (P < 1) or (P > 65535) then
    P := 8081;
  Result := IntToStr(P);
end;

function IsLanWebBind: Boolean;
var
  BindIp: String;
begin
  BindIp := Trim(ConfigPage.Values[1]);
  Result := (BindIp <> '') and (BindIp <> '127.0.0.1');
end;

function GetWebUrl(Param: String): String;
var
  BindIp: String;
begin
  BindIp := Trim(ConfigPage.Values[1]);
  if (BindIp = '') or (BindIp = '0.0.0.0') then
    BindIp := '127.0.0.1';
  Result := 'http://' + BindIp + ':' + GetWebPort('');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop MiniMailServer', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  DataDir, DataDirSlash, CfgPath, ReloadPath, IssuePath: String;
  Host, WebIp, WebPort, Email, JsonStr, ReloadCmd, IssueCmd: String;
begin
  if CurStep <> ssPostInstall then Exit;

  DataDir := ExpandConstant('{commonappdata}\MiniMail');
  DataDirSlash := DataDir;
  StringChangeEx(DataDirSlash, '\', '/', True);

  Host    := Trim(ConfigPage.Values[0]);
  WebIp   := Trim(ConfigPage.Values[1]);
  WebPort := GetWebPort('');
  Email   := Trim(ConfigPage.Values[3]);
  if Host = '' then Host := 'mail.example.local';
  if WebIp = '' then WebIp := '127.0.0.1';
  if Email = '' then Email := 'postmaster@' + Host;

  // 1. config.json создаём только если его ещё нет (чтобы не затирать при обновлении)
  CfgPath := DataDir + '\config.json';
  if not FileExists(CfgPath) then
  begin
    JsonStr :=
      '{' + #13#10 +
      '  "hostname": "' + Host + '",' + #13#10 +
      '  "data_dir": "",' + #13#10 +
      '  "dkim_selector": "s1",' + #13#10 +
      '  "ports": {' + #13#10 +
      '    "smtp": 25,' + #13#10 +
      '    "submission": 587,' + #13#10 +
      '    "smtps": 465' + #13#10 +
      '  },' + #13#10 +
      '  "web": {' + #13#10 +
      '    "bind_ip": "' + WebIp + '",' + #13#10 +
      '    "port": ' + WebPort + #13#10 +
      '  },' + #13#10 +
      '  "tls": {' + #13#10 +
      '    "cert_file": "",' + #13#10 +
      '    "key_file": ""' + #13#10 +
      '  },' + #13#10 +
      '  "relay": {' + #13#10 +
      '    "host": "",' + #13#10 +
      '    "port": 587,' + #13#10 +
      '    "username": "",' + #13#10 +
      '    "password": ""' + #13#10 +
      '  }' + #13#10 +
      '}' + #13#10;
    SaveStringToFile(CfgPath, JsonStr, False);
  end;

  // 2. Скрипт перезапуска службы для автопродления simple-acme
  ReloadPath := DataDir + '\reload-cert.cmd';
  ReloadCmd :=
    '@echo off' + #13#10 +
    'net stop MiniMailServer >nul 2>&1' + #13#10 +
    'net start MiniMailServer' + #13#10;
  SaveStringToFile(ReloadPath, ReloadCmd, False);

  // 3. Скрипт выпуска/подключения сертификата Let's Encrypt
  IssuePath := ExpandConstant('{app}\issue-cert.cmd');
  IssueCmd :=
    '@echo off' + #13#10 +
    'setlocal' + #13#10 +
    'echo === Issuing Let''s Encrypt certificate for ' + Host + ' ===' + #13#10 +
    '"%~dp0acme\wacs.exe" --baseuri "https://acme-v02.api.letsencrypt.org/" --source manual --host ' + Host +
    ' --validation selfhosting --store pemfiles --pemfilespath "' + DataDir + '\certs"' +
    ' --installation script --script "' + ReloadPath + '" --emailaddress ' + Email + ' --accepttos' + #13#10 +
    'if errorlevel 1 (' + #13#10 +
    '  echo.' + #13#10 +
    '  echo [ERROR] Failed to issue certificate. Check port 80 forwarding and VPN.' + #13#10 +
    '  pause' + #13#10 +
    '  exit /b 1' + #13#10 +
    ')' + #13#10 +
    'powershell -NoProfile -ExecutionPolicy Bypass -Command "$p=''' + CfgPath + '''; $c=Get-Content $p -Raw | ConvertFrom-Json; $c.tls.cert_file=''' + DataDirSlash + '/certs/' + Host + '-chain.pem''; $c.tls.key_file=''' + DataDirSlash + '/certs/' + Host + '-key.pem''; [IO.File]::WriteAllText($p,($c|ConvertTo-Json -Depth 5),(New-Object Text.UTF8Encoding($false))); Restart-Service MiniMailServer"' + #13#10 +
    'echo.' + #13#10 +
    'echo [OK] Certificate configured and MiniMailServer restarted.' + #13#10 +
    'pause' + #13#10;
  SaveStringToFile(IssuePath, IssueCmd, False);
end;