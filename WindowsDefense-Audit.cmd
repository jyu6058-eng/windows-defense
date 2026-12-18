@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "ERRORLEVEL="
set "bits=0"
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "ps=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
echo Windows Defense 1.1 - local read-only audit
echo Pass = meets target. Fail = review setting. Unknown = evidence unavailable.
echo Manual = verify applicability or effective protection yourself.
if not exist "%ps%" goto unavailable

echo.
echo Firewall
"%ps%" -NoLogo -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference = 'Stop'; $PSModuleAutoLoadingPreference = 'None'; Set-StrictMode -Version Latest;" ^
  "if (![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1') { exit 9 };" ^
  "$script:bits = 0;" ^
  "function Rate($v,$good,$bad) { if ($null -ne $v) { if ($good -contains $v) { return 'Pass' }; if ($bad -contains $v) { return 'Fail' } }; 'Unknown' };" ^
  "function Check($id,[scriptblock]$read,$hint) {" ^
  "try { $state = & $read } catch { $state = 'Unknown' }; if ($state -cnotin 'Pass','Fail','Manual','Unknown') { $state = 'Unknown' };" ^
  "if ($state -eq 'Fail') { $script:bits = $script:bits -bor 1 }; if ($state -eq 'Unknown') { $script:bits = $script:bits -bor 2 };" ^
  "'[{0,-7}] {1,-26} {2}' -f $state,$id,$hint };" ^
  "$mi = [Microsoft.Management.Infrastructure.CimSession]::Create([NullString]::Value);" ^
  "$opt = [Microsoft.Management.Infrastructure.Options.CimOperationOptions]::new();" ^
  "$opt.Timeout = [timespan]::FromSeconds(20);" ^
  "function Rows($query, $ns='root\cimv2') { $mi.QueryInstances($ns,'WQL',$query,$opt) };" ^
  "function One($query, $ns='root\cimv2') { $rows = @(Rows $query $ns); if ($rows.Count -ne 1) { throw 'Missing or ambiguous' }; $rows[0] };" ^
  "$p = @{}; try {" ^
  "$opt.SetCustomOption('PolicyStore','ActiveStore',$true);" ^
  "foreach ($item in $mi.EnumerateInstances('root\StandardCimv2','MSFT_NetFirewallProfile',$opt)) {" ^
  "if ($p.ContainsKey($item.Name) -or $item.Name -notin 'Domain','Public','Private') { throw 'Unexpected profile' };" ^
  "$p[$item.Name] = $item }" ^
  "} catch { $p = @{} };" ^
  "foreach ($profile in 'Domain','Private','Public') {" ^
  "Check ($profile+'.Firewall') { Rate $p[$profile].Enabled 1 0 } 'Firewall profile should be enabled.';" ^
  "Check ($profile+'.Inbound') { Rate $p[$profile].DefaultInboundAction 4 2 } 'Default inbound action should block.';" ^
  "Check ($profile+'.LogDrops') { Rate $p[$profile].LogBlocked 1 0 } 'Review dropped packet logging and retention.' };" ^
  "exit (10 + $script:bits)"
call :collect %errorlevel%

echo.
echo Protection and services
"%ps%" -NoLogo -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference = 'Stop'; $PSModuleAutoLoadingPreference = 'None'; Set-StrictMode -Version Latest;" ^
  "if (![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1') { exit 9 };" ^
  "$script:bits = 0;" ^
  "function Rate($v,$good,$bad) { if ($null -ne $v) { if ($good -contains $v) { return 'Pass' }; if ($bad -contains $v) { return 'Fail' } }; 'Unknown' };" ^
  "function Check($id,[scriptblock]$read,$hint) {" ^
  "try { $state = & $read } catch { $state = 'Unknown' }; if ($state -cnotin 'Pass','Fail','Manual','Unknown') { $state = 'Unknown' };" ^
  "if ($state -eq 'Fail') { $script:bits = $script:bits -bor 1 }; if ($state -eq 'Unknown') { $script:bits = $script:bits -bor 2 };" ^
  "'[{0,-7}] {1,-26} {2}' -f $state,$id,$hint };" ^
  "$mi = [Microsoft.Management.Infrastructure.CimSession]::Create([NullString]::Value);" ^
  "$opt = [Microsoft.Management.Infrastructure.Options.CimOperationOptions]::new();" ^
  "$opt.Timeout = [timespan]::FromSeconds(20);" ^
  "function Rows($query, $ns='root\cimv2') { $mi.QueryInstances($ns,'WQL',$query,$opt) };" ^
  "function One($query, $ns='root\cimv2') { $rows = @(Rows $query $ns); if ($rows.Count -ne 1) { throw 'Missing or ambiguous' }; $rows[0] };" ^
  "Check 'Firewall.Service' { Rate (One 'SELECT Started FROM Win32_Service WHERE Name=''MpsSvc''').Started $true $false } 'Filtering service should be running.';" ^
  "try { $av = One 'SELECT AMRunningMode,AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge FROM MSFT_MpComputerStatus' 'root\Microsoft\Windows\Defender' } catch { $av = $null };" ^
  "function Mode { if ($av.AMRunningMode -eq 'Normal') { return 'Active' }; if ($av.AMRunningMode -in 'Passive','Passive Mode','EDR Block Mode','SxS Passive Mode') { return 'Manual' }; 'Unknown' };" ^
  "Check 'Defender.Live' { $m = Mode; if ($m -ne 'Active') { return $m }; $flags = @($av.AMServiceEnabled,$av.AntivirusEnabled,$av.RealTimeProtectionEnabled); foreach ($b in $flags) { if ($b -isnot [bool]) { return 'Unknown' } }; Rate ($flags -contains $false) $false $true } 'Verify primary antivirus and real-time protection.';" ^
  "Check 'Defender.Signature' { $m = Mode; if ($m -ne 'Active') { return $m }; $age = $av.AntivirusSignatureAge; if ($null -eq $age) { return 'Unknown' }; if ($age -in 0,1,2) { return 'Pass' }; if ($age -gt 2) { return 'Fail' }; 'Unknown' } 'Active Defender target is signature age at most two days.';" ^
  "Check 'AV.Registration' { if (@(Rows 'SELECT productState FROM AntiVirusProduct' 'root\SecurityCenter2').Count -gt 0) { return 'Manual' }; 'Unknown' } 'Confirm registered antivirus health with the vendor.';" ^
  "Check 'Updates.Service' { Rate (One 'SELECT StartMode FROM Win32_Service WHERE Name=''wuauserv''').StartMode @('Auto','Manual') 'Disabled' } 'Update service should allow startup.';" ^
  "Check 'CredentialGuard.Running' { $v = (One 'SELECT SecurityServicesRunning FROM Win32_DeviceGuard' 'root\Microsoft\Windows\DeviceGuard').SecurityServicesRunning; if ($null -eq $v) { return 'Unknown' }; if ($v -contains 1) { return 'Pass' }; 'Manual' } 'Review hardware eligibility and runtime protection.';" ^
  "exit (10 + $script:bits)"
call :collect %errorlevel%

echo.
echo File sharing
"%ps%" -NoLogo -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference = 'Stop'; $PSModuleAutoLoadingPreference = 'None'; Set-StrictMode -Version Latest;" ^
  "if (![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1') { exit 9 };" ^
  "$script:bits = 0;" ^
  "function Rate($v,$good,$bad) { if ($null -ne $v) { if ($good -contains $v) { return 'Pass' }; if ($bad -contains $v) { return 'Fail' } }; 'Unknown' };" ^
  "function Check($id,[scriptblock]$read,$hint) {" ^
  "try { $state = & $read } catch { $state = 'Unknown' }; if ($state -cnotin 'Pass','Fail','Manual','Unknown') { $state = 'Unknown' };" ^
  "if ($state -eq 'Fail') { $script:bits = $script:bits -bor 1 }; if ($state -eq 'Unknown') { $script:bits = $script:bits -bor 2 };" ^
  "'[{0,-7}] {1,-26} {2}' -f $state,$id,$hint };" ^
  "$mi = [Microsoft.Management.Infrastructure.CimSession]::Create([NullString]::Value);" ^
  "$opt = [Microsoft.Management.Infrastructure.Options.CimOperationOptions]::new();" ^
  "$opt.Timeout = [timespan]::FromSeconds(20);" ^
  "function Rows($query, $ns='root\cimv2') { $mi.QueryInstances($ns,'WQL',$query,$opt) };" ^
  "function One($query, $ns='root\cimv2') { $rows = @(Rows $query $ns); if ($rows.Count -ne 1) { throw 'Missing or ambiguous' }; $rows[0] };" ^
  "try { $r = $mi.InvokeMethod('root\Microsoft\Windows\SMB','MSFT_SmbServerConfiguration','GetConfiguration',$null,$opt); if ($null -eq $r.ReturnValue.Value -or $r.ReturnValue.Value -ne 0) { throw 'Provider failure' }; $smb = $r.OutParameters['Output'].Value } catch { $smb = $null };" ^
  "Check 'SMB1.Server' { Rate $smb.EnableSMB1Protocol $false $true } 'SMB server should refuse SMBv1.';" ^
  "Check 'SMB.SigningRequired' { Rate $smb.RequireSecuritySignature $true $false } 'Review required signing and legacy peers.';" ^
  "Check 'SMB1.Client' { Rate (One 'SELECT InstallState FROM Win32_OptionalFeature WHERE Name=''SMB1Protocol-Client''').InstallState @(2,3) 1 } 'SMB1 client should be disabled or absent.';" ^
  "exit (10 + $script:bits)"
call :collect %errorlevel%

echo.
echo Remote Desktop and local policy
"%ps%" -NoLogo -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference = 'Stop'; $PSModuleAutoLoadingPreference = 'None'; Set-StrictMode -Version Latest;" ^
  "if (![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1') { exit 9 };" ^
  "$script:bits = 0;" ^
  "function Rate($v,$good,$bad) { if ($null -ne $v) { if ($good -contains $v) { return 'Pass' }; if ($bad -contains $v) { return 'Fail' } }; 'Unknown' };" ^
  "function Check($id,[scriptblock]$read,$hint) {" ^
  "try { $state = & $read } catch { $state = 'Unknown' }; if ($state -cnotin 'Pass','Fail','Manual','Unknown') { $state = 'Unknown' };" ^
  "if ($state -eq 'Fail') { $script:bits = $script:bits -bor 1 }; if ($state -eq 'Unknown') { $script:bits = $script:bits -bor 2 };" ^
  "'[{0,-7}] {1,-26} {2}' -f $state,$id,$hint };" ^
  "function Number($path,$name,[switch]$RequireKey) {" ^
  "$key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64');" ^
  "try { foreach ($part in $path.Split('\')) {" ^
  "if ($key.GetSubKeyNames() -notcontains $part) { if ($RequireKey) { throw 'Parent missing' }; return $null };" ^
  "$next = $key.OpenSubKey($part,$false); if ($null -eq $next) { throw 'Unreadable' }; $key.Dispose(); $key = $next };" ^
  "if ($key.GetValueNames() -notcontains $name) { return $null };" ^
  "if ($key.GetValueKind($name) -ne 'DWord') { throw 'Unexpected type' };" ^
  "$v = $key.GetValue($name); if ($v -isnot [int]) { throw 'Unexpected value' }; $v;" ^
  "} finally { $key.Dispose() } };" ^
  "$ts = 'SYSTEM\CurrentControlSet\Control\Terminal Server'; $policy = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services';" ^
  "Check 'RDP.Denied' { $v = Number $policy 'fDenyTSConnections'; if ($null -eq $v) { $v = Number $ts 'fDenyTSConnections' -RequireKey }; if ($v -eq 0) { return 'Manual' }; Rate $v 1 @() } 'If allowed, review scope, MFA and the gateway.';" ^
  "Check 'RDP.NLA' { $v = Number $policy 'UserAuthentication'; if ($null -eq $v) { $v = Number ($ts+'\WinStations\RDP-Tcp') 'UserAuthentication' -RequireKey }; Rate $v 1 0 } 'Remote Desktop should require network level authentication.';" ^
  "$system = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';" ^
  "Check 'UAC.Enabled' { Rate (Number $system 'EnableLUA') 1 0 } 'Admin Approval Mode should be enabled.';" ^
  "Check 'UAC.AdminPrompt' { Rate (Number $system 'ConsentPromptBehaviorAdmin') @(1,2,3,4,5) 0 } 'Avoid silent elevation.';" ^
  "Check 'SecureDesktop' { $v = Number $system 'PromptOnSecureDesktop' -RequireKey; if ($null -eq $v) { return 'Manual' }; Rate $v 1 0 } 'Explicit target is a secure desktop elevation prompt.';" ^
  "Check 'BlockAutoPlay' { $v = Number 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' -RequireKey; if ($null -eq $v) { return 'Manual' }; Rate $v 255 @(0,128,145,181) } 'Explicit target disables AutoPlay for all drive types.';" ^
  "Check 'Installer.MachineElevation' { $v = Number 'SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'; if ($null -eq $v) { return 'Pass' }; Rate $v 0 1 } 'Machine installer elevation should be unset or zero.';" ^
  "Check 'WDigest.Cache' { $v = Number 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'; if ($null -eq $v) { return 'Manual' }; Rate $v 0 1 } 'Review WDigest credential caching.';" ^
  "exit (10 + $script:bits)"
call :collect %errorlevel%

echo.
echo Logging and updates
"%ps%" -NoLogo -NoProfile -NonInteractive -Command ^
  "$ErrorActionPreference = 'Stop'; $PSModuleAutoLoadingPreference = 'None'; Set-StrictMode -Version Latest;" ^
  "if (![Environment]::Is64BitProcess -or $PSVersionTable.PSVersion.ToString(2) -ne '5.1') { exit 9 };" ^
  "$script:bits = 0;" ^
  "function Rate($v,$good,$bad) { if ($null -ne $v) { if ($good -contains $v) { return 'Pass' }; if ($bad -contains $v) { return 'Fail' } }; 'Unknown' };" ^
  "function Check($id,[scriptblock]$read,$hint) {" ^
  "try { $state = & $read } catch { $state = 'Unknown' }; if ($state -cnotin 'Pass','Fail','Manual','Unknown') { $state = 'Unknown' };" ^
  "if ($state -eq 'Fail') { $script:bits = $script:bits -bor 1 }; if ($state -eq 'Unknown') { $script:bits = $script:bits -bor 2 };" ^
  "'[{0,-7}] {1,-26} {2}' -f $state,$id,$hint };" ^
  "function Number($path,$name,[switch]$RequireKey) {" ^
  "$key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64');" ^
  "try { foreach ($part in $path.Split('\')) {" ^
  "if ($key.GetSubKeyNames() -notcontains $part) { if ($RequireKey) { throw 'Parent missing' }; return $null };" ^
  "$next = $key.OpenSubKey($part,$false); if ($null -eq $next) { throw 'Unreadable' }; $key.Dispose(); $key = $next };" ^
  "if ($key.GetValueNames() -notcontains $name) { return $null };" ^
  "if ($key.GetValueKind($name) -ne 'DWord') { throw 'Unexpected type' };" ^
  "$v = $key.GetValue($name); if ($v -isnot [int]) { throw 'Unexpected value' }; $v;" ^
  "} finally { $key.Dispose() } };" ^
  "foreach ($channel in 'Security','Microsoft-Windows-PowerShell/Operational') { $label = if ($channel -eq 'Security') { 'Security' } else { 'PowerShell' };" ^
  "Check ('Channel.'+$label) { $log = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel); try { Rate $log.IsEnabled $true $false } finally { $log.Dispose() } } 'Check channel enablement, collection and retention.' };" ^
  "Check 'Logging.ScriptBlock' { $v = Number 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'; if ($null -eq $v) { return 'Manual' }; Rate $v 1 0 } 'Review script block logging and access controls.';" ^
  "Check 'Updates.Policy' { $v = Number 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'; if ($null -eq $v) { return 'Manual' }; Rate $v 0 1 } 'Review update policy and any managed replacement.';" ^
  "exit (10 + $script:bits)"
call :collect %errorlevel%

echo.
echo [Manual ] Updates.Currency           Verify actual patches, support and pending restart.
echo [Manual ] Trust.Review              Review scheduled tasks and Defender exclusions privately.
echo [Manual ] Shares.Access             Verify effective share and NTFS permissions.
echo [Manual ] Policy.Authority          Verify policy ownership and role dependencies.
echo.
echo Audit result %bits%: 0 = no Fail or Unknown, 1 = Fail, 2 = Unknown, 3 = both.
goto finish

:collect
if "%1"=="10" exit /b
if "%1"=="11" goto hasfail
if "%1"=="12" goto hasunknown
if "%1"=="13" goto hasboth
echo [Unknown] Section incomplete. Review Windows PowerShell and local provider access.
:hasunknown
set /a "bits|=2" >nul
exit /b
:hasfail
set /a "bits|=1" >nul
exit /b
:hasboth
set "bits=3"
exit /b

:unavailable
echo [Unknown] Native Windows PowerShell is unavailable. Audit could not start.
set "bits=6"
:finish
if not defined WINDOWSDEFENSE_NOPAUSE pause
exit /b %bits%
