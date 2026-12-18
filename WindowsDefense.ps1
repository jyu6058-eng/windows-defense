# Windows Defense 1.1 | Windows PowerShell 5.1, native 64-bit
[CmdletBinding(DefaultParameterSetName='Audit', SupportsShouldProcess=$true,
    ConfirmImpact='High', PositionalBinding=$false)]
param(
    [Parameter(ParameterSetName='Audit')][switch]$Audit,
    [Parameter(ParameterSetName='Apply',Mandatory=$true)]
    [ValidateSet('SecureDesktop','BlockAutoPlay')][string]$Apply,
    [Parameter(ParameterSetName='Restore',Mandatory=$true)]
    [ValidateSet('SecureDesktop','BlockAutoPlay')][string]$Restore,
    [Parameter(ParameterSetName='Apply')][Parameter(ParameterSetName='Restore')]
    [switch]$VerifiedStandalone
)

$PSModuleAutoLoadingPreference = 'None'
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-Rule($Name) {
    switch -CaseSensitive ($Name) {
        'SecureDesktop' {
            return @{Id='SecureDesktop'; Path='SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
                Value='PromptOnSecureDesktop'; Goal=1; Allowed=@(0,1)
                FollowUp='Check the next elevation prompt locally. Test assistive and support tools.'}
        }
        'BlockAutoPlay' {
            return @{Id='BlockAutoPlay'; Path='SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
                Value='NoDriveTypeAutoRun'; Goal=255; Allowed=@(0,128,145,181,255)
                FollowUp='Sign out and back in before testing media and HotStart buttons.'}
        }
        default { throw 'Unsupported control' }
    }
}

# Distinguish missing from unreadable. Never expand a value.
function Open-MachineKey([string]$Path) {
    $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
    try {
        foreach ($part in $Path.Split('\')) {
            if ($key.GetSubKeyNames() -notcontains $part) { return $null }
            $next = $key.OpenSubKey($part,$false)
            if ($null -eq $next) { throw 'Registry state uncertain' }
            $key.Dispose()
            $key = $next
        }
        $result = $key
        $key = $null
        return $result
    } finally { if ($null -ne $key) { $key.Dispose() } }
}

function Read-Number($Path,$Name,[switch]$RequireKey) {
    $key = Open-MachineKey $Path
    if ($null -eq $key) {
        if ($RequireKey) { throw 'Parent missing' }
        return $null
    }
    try {
        if ($key.GetValueNames() -notcontains $Name) { return $null }
        if ($key.GetValueKind($Name) -ne [Microsoft.Win32.RegistryValueKind]::DWord) { throw 'Type mismatch' }
        $number = $key.GetValue($Name,$null,'DoNotExpandEnvironmentNames')
        if ($number -isnot [int]) { throw 'Missing DWORD' }
        return $number
    } finally { $key.Dispose() }
}

function Get-LocalRow($Query,$Namespace='root\cimv2') {
    $opt = [Microsoft.Management.Infrastructure.Options.CimOperationOptions]::new()
    try {
        $opt.Timeout = [timespan]::FromSeconds(20)
        $rows = @($script:session.QueryInstances($Namespace,'WQL',$Query,$opt))
        if ($rows.Count -ne 1) { throw 'Missing or ambiguous result' }
        return $rows[0]
    } finally { $opt.Dispose() }
}

function Get-Platform {
    $os = Get-LocalRow 'SELECT ProductType,BuildNumber,Version FROM Win32_OperatingSystem'
    $cs = Get-LocalRow 'SELECT DomainRole,PartOfDomain FROM Win32_ComputerSystem'
    if ($os.ProductType -isnot [uint32] -or $cs.DomainRole -isnot [uint16] -or
        $cs.PartOfDomain -isnot [bool] -or $os.BuildNumber -cnotmatch '\A[1-9][0-9]{4}\z' -or
        $os.Version -cne ('10.0.' + $os.BuildNumber)) { throw 'Unrecognized platform' }
    return @{Product=$os.ProductType; Build=[int]$os.BuildNumber; Role=$cs.DomainRole; Domain=$cs.PartOfDomain}
}

function Test-Standalone($Platform) {
    return ($Platform.Product -is [uint32] -and $Platform.Product -eq 1 -and
        $Platform.Build -is [int] -and $Platform.Build -in 19045,22631,26100,26200 -and
        $Platform.Role -is [uint16] -and $Platform.Role -eq 0 -and
        $Platform.Domain -is [bool] -and !$Platform.Domain)
}

function Test-Management {
    # Some workgroup images retain a single version-zero registration.
    $gp = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\GPO-List'
    $list = Open-MachineKey $gp
    if ($null -ne $list) {
        try {
            if ($list.SubKeyCount -gt 1 -or $list.ValueCount -gt 0) { return $true }
            if ($list.SubKeyCount -eq 1 -and (Read-Number "$gp\0" 'Version' -RequireKey) -ne 0) { return $true }
        } finally { $list.Dispose() }
    }
    foreach ($rel in 'GroupPolicy\gpt.ini','GroupPolicy\Machine\Registry.pol','GroupPolicy\User\Registry.pol',
        'GroupPolicy\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf',
        'GroupPolicy\Machine\Microsoft\Windows NT\Audit\audit.csv','GroupPolicyUsers','Tasks\Microsoft\Windows\EnterpriseMgmt') {
        try {
            $file = [IO.Path]::Combine([Environment]::SystemDirectory,$rel)
            $attr = [IO.File]::GetAttributes($file)
            if ($rel -notin 'GroupPolicyUsers','Tasks\Microsoft\Windows\EnterpriseMgmt' -or ($attr -band [IO.FileAttributes]::ReparsePoint) -or
                [IO.Directory]::GetFileSystemEntries($file).Length -gt 0) { return $true }
        } catch [IO.FileNotFoundException] { } catch [IO.DirectoryNotFoundException] { }
    }
    foreach ($path in 'SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo',
        'SOFTWARE\Microsoft\Provisioning\OMADM\Accounts',
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History',
        'SOFTWARE\Microsoft\PolicyManager\current\device\LocalPoliciesSecurityOptions',
        'SOFTWARE\Microsoft\PolicyManager\current\device\Autoplay',
        'SOFTWARE\Microsoft\PolicyManager\current\device\ADMX_AutoPlay',
        'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
        'SOFTWARE\Policies\Microsoft\Windows\Installer',
        'SOFTWARE\Policies\Microsoft\Windows\System',
        'SOFTWARE\Policies\Microsoft\Windows\Explorer',
        'SOFTWARE\Policies\Microsoft\WindowsFirewall',
        'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Policies\System',
        'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Policies\Explorer',
        'SOFTWARE\Policies\Microsoft\Windows\PowerShell',
        'SOFTWARE\Microsoft\CCM','SOFTWARE\Microsoft\IntuneManagementExtension') {
        $k = Open-MachineKey $path
        if ($null -ne $k) {
            try {
                if ($k.SubKeyCount -gt 0 -or ($k.ValueCount -gt 0 -and !$path.EndsWith('\History'))) { return $true }
            } finally { $k.Dispose() }
        }
    }
    # Windows ships placeholder enrollments. Inspect names only.
    $k = Open-MachineKey 'SOFTWARE\Microsoft\Enrollments'
    if ($null -ne $k) {
        try {
            foreach ($n in $k.GetSubKeyNames()) {
                $entry = $k.OpenSubKey($n)
                if ($null -eq $entry) { throw 'Unreadable enrollment' }
                try {
                    $names = $entry.GetValueNames()
                    foreach ($marker in 'UPN','DiscoveryServiceFullURL','DMPCertThumbPrint','EnrollmentServiceFullURL') {
                        if ($names -contains $marker) { return $true }
                    }
                } finally { $entry.Dispose() }
            }
        } finally { $k.Dispose() }
    }
    return $false
}

function Test-SensitiveRole {
    $k = Open-MachineKey 'SYSTEM\CurrentControlSet\Services'
    if ($null -eq $k) { throw 'Service inventory unavailable' }
    try {
        $services = $k.GetSubKeyNames()
        if ($services -notcontains 'RpcSs') { throw 'Incomplete inventory' }
        return [bool]($services -match '^(NTDS|ADWS|DFSR|CertSvc|ClusSvc|DHCPServer|DNS|W3SVC|WAS|vmms|MSSQLSERVER|MSSQL\$.+|MSExchange.+|Tssdis|CcmExec|IntuneManagementExtension|HealthService|AzureConnectedMachineAgent|himds|WSUSService|ADSync|adfssrv)$')
    } finally { $k.Dispose() }
}

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $admin = [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        return ($admin -and !$id.IsSystem -and [Environment]::UserInteractive)
    } finally { $id.Dispose() }
}

function Get-Barrier($Platform) {
    $standalone = Test-Standalone $Platform
    if ($standalone -isnot [bool] -or !$standalone) { return 'Report only. Requires a supported standalone workstation build and role.' }
    $managed = Test-Management
    if ($managed -isnot [bool] -or $managed) { return 'Report only. Management or policy evidence detected or uncertain.' }
    $sensitive = Test-SensitiveRole
    if ($sensitive -isnot [bool] -or $sensitive) { return 'Report only. Sensitive role or management agent detected or uncertain.' }
    return 'Clear'
}

function Assert-Eligible($Rule,$ExpectedBuild) {
    if ((Test-Elevated) -ne $true) { throw 'Elevation required' }
    $p = Get-Platform
    if ((Get-Barrier $p) -cne 'Clear' -or $p.Build -ne $ExpectedBuild) { throw 'Ineligible machine' }
    if ($Rule.Id -ceq 'SecureDesktop') {
        if ((Read-Number $Rule.Path 'EnableLUA' -RequireKey) -ne 1 -or
            (Read-Number $Rule.Path 'ConsentPromptBehaviorAdmin' -RequireKey) -notin 1,2,3,4,5) {
            throw 'UAC prerequisites missing'
        }
    }
}

# Audit. Emit fixed text only. No raw provider output or exception details.
function Write-Finding($Id,$State,$Guidance) {
    if ($State -isnot [string] -or $State -cnotin 'Pass','Fail','Unknown','Manual') { $State = 'Unknown' }
    $script:totals[$State]++
    '[{0,-7}] {1,-29} {2}' -f $State,$Id,$Guidance
}

function Invoke-Check($Id,$Guidance,[scriptblock]$Read) {
    try { $state = & $Read } catch { $state = 'Unknown' }
    Write-Finding $Id $state $Guidance
}

function Compare-State($Actual,$Good,$Bad) {
    if ($null -eq $Actual) { return 'Unknown' }
    if ($Good -contains $Actual) { return 'Pass' }
    if ($Bad -contains $Actual) { return 'Fail' }
    return 'Unknown'
}

function Get-FirewallProfiles {
    $options = [Microsoft.Management.Infrastructure.Options.CimOperationOptions]::new()
    try {
        $options.Timeout = [timespan]::FromSeconds(20)
        $options.SetCustomOption('PolicyStore','ActiveStore',$true)
        $profiles = @{}
        foreach ($row in $script:session.EnumerateInstances('root\StandardCimv2','MSFT_NetFirewallProfile',$options)) {
            if ($row.Name -notin 'Domain','Private','Public' -or $profiles.ContainsKey($row.Name)) { throw 'Profile set invalid' }
            $profiles[$row.Name] = $row
        }
        return $profiles
    } finally { $options.Dispose() }
}

function Read-Firewall {
    try { $profiles = Get-FirewallProfiles } catch { $profiles = @{} }
    foreach ($profile in 'Domain','Private','Public') {
        $row = $profiles[$profile]
        Invoke-Check "$profile.Firewall" 'ActiveStore profile should be enabled.' {
            Compare-State $row.Enabled 1 0
        }
        Invoke-Check "$profile.Inbound" 'Default inbound action should block unmatched traffic.' {
            Compare-State $row.DefaultInboundAction 4 2
        }
        Invoke-Check "$profile.LogDrops" 'Log dropped packets. Size and protect logs before enabling.' {
            Compare-State $row.LogBlocked 1 0
        }
    }
    Invoke-Check 'Firewall.Service' 'Filtering service MpsSvc should be running.' {
        $s = Get-LocalRow "SELECT Started FROM Win32_Service WHERE Name='MpsSvc'"
        Compare-State $s.Started $true $false
    }
}

function Read-Antivirus($Platform) {
    try {
        $av = Get-LocalRow ('SELECT AMRunningMode,AMServiceEnabled,AntivirusEnabled,' +
            'RealTimeProtectionEnabled,AntivirusSignatureAge FROM MSFT_MpComputerStatus') 'root\Microsoft\Windows\Defender'
    } catch { $av = $null }
    $mode = 'Unknown'
    try {
        if ($av.AMRunningMode -eq 'Normal') { $mode = 'Active' }
        elseif ($av.AMRunningMode -in 'Passive','Passive Mode','EDR Block Mode','SxS Passive Mode') { $mode = 'Passive' }
    } catch { }
    Invoke-Check 'Defender.Live' 'Normal mode requires engine, AV and real-time protection. Verify other primary AV separately.' {
        if ($mode -eq 'Passive') { return 'Manual' }
        if ($mode -ne 'Active') { return 'Unknown' }
        $flags = @($av.AMServiceEnabled,$av.AntivirusEnabled,$av.RealTimeProtectionEnabled)
        foreach ($flag in $flags) { if ($flag -isnot [bool]) { return 'Unknown' } }
        Compare-State ($flags -contains $false) $false $true
    }
    Invoke-Check 'Defender.Signature' 'Local target for active Defender is signature age at most 2 days.' {
        if ($mode -eq 'Passive') { return 'Manual' }
        if ($mode -ne 'Active' -or $null -eq $av.AntivirusSignatureAge) { return 'Unknown' }
        if ($av.AntivirusSignatureAge -in 0,1,2) { return 'Pass' }
        if ($av.AntivirusSignatureAge -gt 2) { return 'Fail' }
        return 'Unknown'
    }
    if ($null -ne $Platform -and $Platform.Product -eq 1) {
        Invoke-Check 'AV.Registration' 'Client Security Center registration only. Confirm actual engine health with vendor.' {
            $rows = @($script:session.QueryInstances('root\SecurityCenter2','WQL','SELECT productState FROM AntiVirusProduct'))
            if ($rows.Count -eq 0) { return 'Unknown' }
            return 'Manual'
        }
    }
}

function Read-Smb {
    try {
        $r = $script:session.InvokeMethod('root\Microsoft\Windows\SMB','MSFT_SmbServerConfiguration','GetConfiguration',$null)
        if ($null -eq $r.ReturnValue.Value -or $r.ReturnValue.Value -ne 0) { throw 'Provider failure' }
        $smb = $r.OutParameters['Output'].Value
    } catch { $smb = $null }
    Invoke-Check 'SMB1.Server' 'SMB server should refuse SMBv1.' { Compare-State $smb.EnableSMB1Protocol $false $true }
    Invoke-Check 'SMB.SigningRequired' 'Server should require signatures. Check legacy peers and encryption policy.' {
        Compare-State $smb.RequireSecuritySignature $true $false
    }
    Invoke-Check 'SMB1.Client' 'SMB1Protocol-Client should be disabled or absent. Missing provider rows are inconclusive.' {
        $opt = Get-LocalRow "SELECT InstallState FROM Win32_OptionalFeature WHERE Name='SMB1Protocol-Client'"
        Compare-State $opt.InstallState @(2,3) 1
    }
}

function Read-Rdp {
    $ts = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
    $policy = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    try {
        $deny = Read-Number $policy 'fDenyTSConnections'
        if ($null -eq $deny) { $deny = Read-Number $ts 'fDenyTSConnections' -RequireKey }
        $gate = Compare-State $deny 1 0
    } catch { $gate = 'Unknown' }
    if ($gate -eq 'Fail') { $gate = 'Manual' }
    Write-Finding 'RDP.Denied' $gate 'Pass means configured off. If allowed, validate business need, scope, MFA and gateway.'
    Invoke-Check 'RDP.NLA' 'Require NLA before connecting. Review the listener even if access is currently denied.' {
        $nla = Read-Number $policy 'UserAuthentication'
        if ($null -eq $nla) { $nla = Read-Number "$ts\WinStations\RDP-Tcp" 'UserAuthentication' -RequireKey }
        Compare-State $nla 1 0
    }
}

function Read-Installer {
    Invoke-Check 'Installer.MachineElevation' 'Machine AlwaysInstallElevated should be unset or zero. Users can set their own half.' {
        $n = Read-Number 'SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
        if ($null -eq $n) { return 'Pass' }
        Compare-State $n 0 1
    }
}

function Read-LocalControls {
    $uac = (Get-Rule 'SecureDesktop').Path
    Invoke-Check 'UAC.Enabled' 'Admin Approval Mode should be configured on. Verify after any pending restart.' {
        Compare-State (Read-Number $uac 'EnableLUA') 1 0
    }
    Invoke-Check 'UAC.AdminPrompt' 'Avoid silent elevation. Review choice of credentials or consent.' {
        Compare-State (Read-Number $uac 'ConsentPromptBehaviorAdmin') @(1,2,3,4,5) 0
    }
    foreach ($name in 'SecureDesktop','BlockAutoPlay') {
        $rule = Get-Rule $name
        Invoke-Check $name ("Explicit machine DWORD {0} should equal {1}. Missing defaults require review." -f $rule.Value,$rule.Goal) {
            $n = Read-Number $rule.Path $rule.Value -RequireKey
            if ($null -eq $n) { return 'Manual' }
            if ($n -eq $rule.Goal) { return 'Pass' }
            if ($n -in $rule.Allowed) { return 'Fail' }
            return 'Unknown'
        }
    }
    Read-Installer
    Invoke-Check 'WDigest.Cache' 'UseLogonCredential should be 0. Verify OS defaults when absent.' {
        $n = Read-Number 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
        if ($null -eq $n) { return 'Manual' }
        Compare-State $n 0 1
    }
    Invoke-Check 'CredentialGuard.Running' 'Confirm runtime protection and compatibility on eligible hardware.' {
        $dg = Get-LocalRow 'SELECT SecurityServicesRunning FROM Win32_DeviceGuard' 'root\Microsoft\Windows\DeviceGuard'
        if ($null -eq $dg.SecurityServicesRunning) { return 'Unknown' }
        if ($dg.SecurityServicesRunning -contains 1) { return 'Pass' }
        return 'Manual'
    }
    foreach ($channel in 'Security','Microsoft-Windows-PowerShell/Operational') {
        $label = if ($channel -eq 'Security') { 'Security' } else { 'PowerShell' }
        Invoke-Check "Channel.$label" 'Event channel should be enabled. Check actual collection and retention separately.' {
            $log = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel)
            try { Compare-State $log.IsEnabled $true $false } finally { $log.Dispose() }
        }
    }
    Invoke-Check 'Logging.ScriptBlock' 'Review script block logging with protected collection and access controls.' {
        $n = Read-Number 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
        if ($null -eq $n) { return 'Manual' }
        Compare-State $n 1 0
    }
    Invoke-Check 'Updates.Service' 'Windows Update should not be disabled. Trigger start and idle are normal.' {
        $wu = Get-LocalRow "SELECT StartMode FROM Win32_Service WHERE Name='wuauserv'"
        Compare-State $wu.StartMode @('Auto','Manual') 'Disabled'
    }
    Invoke-Check 'Updates.Policy' 'Review automatic updates and any managed replacement when NoAutoUpdate is set.' {
        $n = Read-Number 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
        if ($null -eq $n) { return 'Manual' }
        Compare-State $n 0 1
    }
    Write-Finding 'Updates.Currency' Manual 'Confirm OS support, pending restart and actual patch compliance in approved inventory.'
    Write-Finding 'Trust.Review' Manual 'Verify scheduled tasks and Defender exclusions with owners. Keep arguments and paths private.'
    Write-Finding 'Shares.Access' Manual 'Compare SMB share and NTFS permissions, including effective group membership.'
    Write-Finding 'Policy.Authority' Manual 'Review policy precedence, role dependencies and required DC shares and services before changes.'
}

function Invoke-Audit {
    $script:totals = @{Pass=0;Fail=0;Unknown=0;Manual=0}
    'Windows Defense 1.1 | Local read-only audit | No report saved'
    try {
        $p = Get-Platform
        $product = switch ($p.Product) { 1 {'Client'} 2 {'Domain controller'} 3 {'Server'} default {'Other'} }
        "Platform: $product, build $($p.Build)"
        $barrier = Get-Barrier $p
        if ($barrier -eq 'Clear') { $barrier = 'No known barrier. Independent verification still required.' }
        $barrier
    } catch {
        $p = $null
        Write-Finding 'Platform' Unknown 'Platform or management probes incomplete. Report only.'
    }
    Read-Firewall
    Read-Antivirus $p
    Read-Smb
    Read-Rdp
    Read-LocalControls
    'Pass {0} | Fail {1} | Unknown {2} | Manual {3}' -f $script:totals.Pass,$script:totals.Fail,$script:totals.Unknown,$script:totals.Manual
    $script:status = 0
    if ($script:totals.Fail) { $script:status += 1 }
    if ($script:totals.Unknown) { $script:status += 2 }
}

# One authenticated record per rule. The payload never supplies a target.
function Get-Observed($Rule) {
    $v = Read-Number $Rule.Path $Rule.Value -RequireKey
    if ($null -eq $v) { return 'Absent' }
    if ($v -isnot [int] -or $Rule.Allowed -notcontains $v) { throw 'Unexpected current value' }
    return ('DWord=' + $v.ToString([Globalization.CultureInfo]::InvariantCulture))
}

function Convert-Previous($Rule,[string]$Token) {
    if ($Token.Equals('Absent',[StringComparison]::Ordinal)) { return $null }
    foreach ($v in $Rule.Allowed) {
        $canonical = 'DWord=' + $v.ToString([Globalization.CultureInfo]::InvariantCulture)
        if ($v -ne $Rule.Goal -and $Token.Equals($canonical,[StringComparison]::Ordinal)) {
            return $v
        }
    }
    throw 'Invalid initial state'
}

function Get-Entropy($Rule,$Build) {
    $context = 'WindowsDefense/v1|' + $Build + '|' + $Rule.Id + '|' + $Rule.Path + '|' + $Rule.Value + '|' + $Rule.Goal
    return ,([Text.Encoding]::UTF8.GetBytes($context))
}

function Protect-Previous($Rule,$Build,$Token) {
    $null = Convert-Previous $Rule $Token
    $entropy = Get-Entropy $Rule $Build
    $bytes = [Text.Encoding]::UTF8.GetBytes($Token)
    $sealed = [Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,'CurrentUser')
    return ,([Security.Cryptography.ProtectedData]::Protect($sealed,$entropy,'LocalMachine'))
}

function Unprotect-Previous($Rule,$Build,$Blob) {
    if ($Blob -isnot [byte[]] -or $Blob.Length -lt 64 -or $Blob.Length -gt 8192) { throw 'Invalid backup length' }
    $entropy = Get-Entropy $Rule $Build
    $sealed = [Security.Cryptography.ProtectedData]::Unprotect($Blob,$entropy,'LocalMachine')
    $data = [Security.Cryptography.ProtectedData]::Unprotect($sealed,$entropy,'CurrentUser')
    $prior = [Text.UTF8Encoding]::new($false,$true).GetString($data)
    $null = Convert-Previous $Rule $prior
    return $prior
}

function New-RecordAcl {
    $acl = [Security.AccessControl.RegistrySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in 'S-1-5-32-544','S-1-5-18') {
        $principal = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($principal,'FullControl','Allow'))
    }
    return $acl
}

function Assert-RecordAcl($Acl) {
    $sidType = [Security.Principal.SecurityIdentifier]
    if (!$Acl.AreAccessRulesProtected -or $Acl.GetOwner($sidType).Value -cne 'S-1-5-32-544') { throw 'Unsafe ownership' }
    $rules = $Acl.GetAccessRules($true,$true,$sidType)
    if ($rules.Count -ne 2) { throw 'Unexpected access rule count' }
    $expected = @{'S-1-5-32-544'=1; 'S-1-5-18'=1}
    foreach ($ace in $rules) {
        $id = $ace.IdentityReference.Value
        if (!$expected.ContainsKey($id) -or $ace.IsInherited -or $ace.AccessControlType -ne 'Allow' -or
            $ace.RegistryRights -ne [Security.AccessControl.RegistryRights]::FullControl) { throw 'Unsafe permissions' }
        $expected.Remove($id)
    }
}

function Open-RecordKey([switch]$Write,[switch]$Create) {
    $path = 'SOFTWARE\CodexWindowsDefense.Rollback.v1'
    $key = Open-MachineKey $path
    if ($null -eq $key -and !$Create) { return $null }
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
    try {
        if ($null -eq $key) {
            $key = $hklm.CreateSubKey($path,'ReadWriteSubTree',(New-RecordAcl))
        } elseif ($Write) {
            Assert-RecordAcl $key.GetAccessControl()
            $key.Dispose()
            $key = $hklm.OpenSubKey($path,$true)
        }
        Assert-RecordAcl $key.GetAccessControl()
        if ($key.SubKeyCount -ne 0) { throw 'Unexpected storage structure' }
        foreach ($item in $key.GetValueNames()) {
            if ($item -cnotin 'BlockAutoPlay','SecureDesktop') { throw 'Unexpected record' }
        }
        $result = $key
        $key = $null
        return $result
    } finally {
        $hklm.Dispose()
        if ($null -ne $key) { $key.Dispose() }
    }
}

function Read-Record($Rule) {
    $key = Open-RecordKey
    if ($null -eq $key) { return $null }
    try {
        if ($key.GetValueNames() -cnotcontains $Rule.Id) { return $null }
        if ($key.GetValueKind($Rule.Id) -ne [Microsoft.Win32.RegistryValueKind]::Binary) { throw 'Wrong record type' }
        $data = $key.GetValue($Rule.Id,$null,'DoNotExpandEnvironmentNames')
        if ($data -isnot [byte[]]) { throw 'Unreadable record' }
        return ,$data
    } finally { $key.Dispose() }
}

function Save-Record($Rule,[byte[]]$Blob) {
    $key = Open-RecordKey -Write -Create
    try {
        if ($key.GetValueNames() -contains $Rule.Id) { throw 'Existing record' }
        $key.SetValue($Rule.Id,$Blob,[Microsoft.Win32.RegistryValueKind]::Binary)
        $key.Flush()
    } finally { $key.Dispose() }
}

function Complete-Record($Rule,$Expected) {
    $key = Open-RecordKey -Write
    if ($null -eq $key) { throw 'Missing backup' }
    try {
        if ($key.GetValueKind($Rule.Id) -ne [Microsoft.Win32.RegistryValueKind]::Binary -or
            [Convert]::ToBase64String($key.GetValue($Rule.Id)) -cne [Convert]::ToBase64String($Expected)) {
            throw 'Backup replaced'
        }
        $key.DeleteValue($Rule.Id,$true)
        $key.Flush()
    } finally { $key.Dispose() }
    if ($null -ne (Read-Record $Rule)) { throw 'Retirement failed' }
}

function Set-Observed($Rule,$From,$To) {
    $fixed = Get-Rule $Rule.Id
    $goal = 'DWord=' + $fixed.Goal
    if ($To -ceq $goal) {
        $null = Convert-Previous $fixed $From
        $data = $fixed.Goal
    } else {
        if ($From -cne $goal) { throw 'Invalid transition' }
        $data = Convert-Previous $fixed $To
    }
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
    try {
        $key = $hklm.OpenSubKey($fixed.Path,$true)
        if ($null -eq $key) { throw 'Parent missing' }
        try {
            if ((Get-Observed $fixed) -cne $From) { throw 'Target drift' }
            if ($null -eq $data) { $key.DeleteValue($fixed.Value,$true) }
            else { $key.SetValue($fixed.Value,$data,[Microsoft.Win32.RegistryValueKind]::DWord) }
            $key.Flush()
        } finally { $key.Dispose() }
    } finally { $hklm.Dispose() }
}

function New-ChangeLock {
    return [Threading.Mutex]::new($false,'Global\CodexWindowsDefense.Rollback.v1')
}

function Invoke-Change($Mode,$Name,$Attested,$Caller) {
    $script:status = 4
    $stage = 'validate named operation'
    $mutex = $null
    $held = $false
    try {
        if ($Mode -cnotin 'Apply','Restore') { throw 'Unsupported operation' }
        $rule = Get-Rule $Name
        $goal = 'DWord=' + $rule.Goal
        $target = 'HKLM\' + $rule.Path + '\' + $rule.Value
        "$Mode $Name | $target | hardening target $goal"
        if ($Attested -ne $true) { 'Blocked. Independently verify ownership and role before using -VerifiedStandalone.'; return }
        if ((Test-Elevated) -ne $true) { 'Blocked. Requires an elevated interactive administrator.'; return }
        $stage = 'read platform, role and management evidence'
        $platform = Get-Platform
        $barrier = Get-Barrier $platform
        if ($barrier -cne 'Clear') { "$barrier"; return }
        $build = $platform.Build
        $stage = 'verify platform, role, policy and UAC prerequisites'
        Assert-Eligible $rule $build
        $stage = 'read existing key and validate the original DWORD or absence'
        $from = Get-Observed $rule
        $stage = 'check protected record, administrator identity and build'
        $blob = Read-Record $rule
        if ($null -ne $blob) { $old = Unprotect-Previous $rule $build $blob }
        if ($Mode -ceq 'Apply') {
            if ($from -ceq $goal) { "$Name already configured. No change."; $script:status=0; return }
            if ($null -ne $blob) { 'Blocked. Pending backup with a different live state. Investigate drift.'; return }
            $to = $goal
            $action = "Save protected rollback and change $from to $to"
        } else {
            if ($null -eq $blob) { 'Blocked. No saved state.'; return }
            if ($from -cne $goal) { 'Blocked. Live state differs from the hardening target.'; return }
            $to = $old
            $action = "Restore original state from $from to $to and retire backup. This may reduce protection"
        }
        $stage = 'request interactive confirmation'
        if (!$Caller.ShouldProcess($target,$action)) {
            if ($WhatIfPreference) { $script:status=0 } else { 'Cancelled. No changes.' }
            return
        }
        $stage = 'acquire exclusive change lock'
        $mutex = New-ChangeLock
        $held = $mutex.WaitOne(0)
        if (!$held) { throw 'Busy' }
        $stage = 'recheck guardrails and live state after confirmation'
        Assert-Eligible $rule $build
        if ((Get-Observed $rule) -cne $from) { throw 'Target drift' }
        if ($Mode -ceq 'Apply') {
            if ($null -ne (Read-Record $rule)) { throw 'Backup appeared' }
            $stage = 'protect and persist original state'
            $script:status = 5
            $blob = Protect-Previous $rule $build $from
            Save-Record $rule $blob
            $old = $from
        }
        $stage = 'verify saved record before target write'
        $check = Read-Record $rule
        if ([Convert]::ToBase64String($check) -cne [Convert]::ToBase64String($blob) -or
            (Unprotect-Previous $rule $build $check) -cne $old) { throw 'Record mismatch' }
        $stage = 'recheck guardrails before write'
        Assert-Eligible $rule $build
        if ((Get-Observed $rule) -cne $from) { throw 'Late drift' }
        $script:status = 5
        $stage = 'write and verify live Registry64 type and value'
        Set-Observed $rule $from $to
        if ((Get-Observed $rule) -cne $to) { throw 'Readback failed' }
        $stage = 'verify post-write policy and role state'
        Assert-Eligible $rule $build
        if ($Mode -ceq 'Restore') {
            $stage = 'retire backup after verified restore'
            Complete-Record $rule $blob
        }
        $script:status = 0
        "$Mode verified | $Name | $from -> $to. No automatic restart."
        $rule.FollowUp
    } catch {
        "Stopped at stage [$stage]."
        if ($script:status -eq 5) { 'State may have changed. Preserve the backup, audit and reconcile before retrying.' }
        else { 'No target write attempted. Review prerequisites and saved state.' }
    } finally {
        if ($held) { $mutex.ReleaseMutex() }
        if ($null -ne $mutex) { $mutex.Dispose() }
    }
}

# Dot-sourcing exposes the functions for local tests without running an operation.
if ($MyInvocation.InvocationName -eq '.') { return }
$script:status = 6
$script:session = $null
try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1 -or ![Environment]::Is64BitProcess) {
        throw 'Unsupported host'
    }
    # The NullString overload selects the local MI session. No remote session or credentials.
    $script:session = [Microsoft.Management.Infrastructure.CimSession]::Create([NullString]::Value)
    $mode = $PSCmdlet.ParameterSetName
    if ($mode -eq 'Audit') { Invoke-Audit }
    elseif ($PSBoundParameters.ContainsKey('Confirm') -and !$PSBoundParameters['Confirm']) {
        'Blocked. Do not suppress interactive confirmation.'
        $script:status = 4
    } else {
        $ConfirmPreference = 'High'
        [void][Reflection.Assembly]::Load('System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
        $name = if ($mode -eq 'Apply') { $Apply } else { $Restore }
        Invoke-Change $mode $name ([bool]$VerifiedStandalone) $PSCmdlet
    }
} catch {
    'Execution stopped. Use native 64-bit Windows PowerShell 5.1 with local CIM available. Review system policy.'
    $script:status = 6
} finally {
    if ($null -ne $script:session) { $script:session.Dispose() }
}
exit $script:status
