# Run unelevated using Windows PowerShell 5.1. Live operations are replaced with in-memory fixtures.
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
Set-StrictMode -Version Latest
if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) { throw 'Use Windows PowerShell 5.1' }
[void][Reflection.Assembly]::Load('System.Security, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
foreach ($file in 'Tests.ps1','WindowsDefense.ps1') {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile([IO.Path]::Combine($PSScriptRoot,$file),[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "Syntax error in $file" }
}
. "$PSScriptRoot\WindowsDefense.ps1"
function Reset-Fixture {
    $script:state = @{
        platform=@{Product=[uint32]1;Role=[uint16]0;Domain=$false;Build=26100}
        admin=$true; managed=$false; role=$false; approve=$true; prompted=0
        number=0; record=$null; saved=0; writes=0; retired=0; fault=''
        policy=@{}; local=@{EnableLUA=1;ConsentPromptBehaviorAdmin=5}; log=''; plan=''
    }
    $script:totals = @{Pass=0;Fail=0;Manual=0;Unknown=0}
}
function Test-Elevated { return $state.admin }
function Get-Platform { return $state.platform }
function Test-Management {
    if ($state.fault -eq 'PolicyError') { throw 'Denied' }
    return $state.managed
}
function Test-SensitiveRole { return $state.role }
function New-ChangeLock { return [Threading.Mutex]::new() }
function Read-Number($Path,$Name,[switch]$RequireKey) {
    if ($Name -in 'PromptOnSecureDesktop','NoDriveTypeAutoRun') {
        if (!$RequireKey -or $state.fault -eq 'MissingKey') { throw 'Missing key' }
        return $state.number
    }
    if ($Path.StartsWith('SOFTWARE\Policies\')) { return $state.policy[$Name] }
    return $state.local[$Name]
}
function Get-FirewallProfiles { return $state.profiles }
function Get-LocalRow { return $state.row }
function Read-Record($Rule) { return ,$state.record }
function Save-Record($Rule,$Blob) {
    if ($state.fault -eq 'Storage') { throw 'Denied' }
    if ($null -ne $state.record) { throw 'Overwrite' }
    $state.record = $Blob.Clone()
    $state.saved++
    if ($state.fault -eq 'Corrupt') { $state.record[20] = $state.record[20] -bxor 1 }
    if ($state.fault -eq 'LatePolicy') { $state.managed = $true }
}
function Set-Observed($Rule,$From,$To) {
    if ($null -eq $state.record) { throw 'No protected record' }
    $state.writes++
    if ($state.fault -eq 'Write') { throw 'Denied' }
    if ($state.fault -eq 'Readback') { return }
    if ($state.fault -eq 'PostPolicy') { $state.managed=$true }
    if ($To -ceq 'Absent') { $state.number = $null }
    else { $state.number = [int]$To.Split('=')[1] }
}
function Complete-Record($Rule,$Expected) {
    if ($state.fault -eq 'Cleanup') { throw 'Denied' }
    $state.retired++
    $state.record = $null
}
$prompt = [pscustomobject]@{}
$prompt.PSObject.Members.Add([Management.Automation.PSScriptMethod]::new('ShouldProcess',{
    param($target,$action)
    $state.prompted++
    $state.plan = "$target | $action"
    if ($state.fault -eq 'AfterPrompt') { $state.managed=$true }
    if ($state.fault -eq 'Drift') { $state.number=1 }
    return ($state.approve -and !$WhatIfPreference)
}))
function Run-Case($Mode='Apply',$Rule='SecureDesktop',$Attested=$true,[switch]$Preview) {
    $WhatIfPreference = [bool]$Preview
    $state.log = (Invoke-Change $Mode $Rule $Attested $prompt) -join ' '
}
$script:checks=0
function Assert-Test($Name,$OK) {
    if ($OK -isnot [bool] -or !$OK) { throw "Failed [$Name] $($state.log)" }
    $script:checks++
}
function Assert-Reject($Name,[scriptblock]$Code) {
    $refused = $false
    try { $null = & $Code } catch { $refused = $true }
    Assert-Test $Name $refused
}
function Assert-Blocked($Name) {
    Assert-Test $Name ($script:status -eq 4 -and !$state.writes -and !$state.saved -and !$state.retired)
}

Reset-Fixture
function Test-Binding {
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
$PSCmdlet.ParameterSetName
}
if ((Get-Command Test-Binding).ScriptBlock.Ast.Body.ParamBlock.Extent.Text -cne $ast.ParamBlock.Extent.Text) { throw 'Binding fixture differs from production parameters' }
Assert-Test 'Default audit' ((Test-Binding) -ceq 'Audit')
Assert-Test 'Named apply binding' ((Test-Binding -Apply SecureDesktop -VerifiedStandalone -WhatIf) -ceq 'Apply')
Assert-Test 'Named restore binding' ((Test-Binding -Restore BlockAutoPlay -VerifiedStandalone -WhatIf) -ceq 'Restore')
Assert-Reject 'CLI arbitrary path' { Test-Binding -Restore '..\file' }
Assert-Reject 'CLI arbitrary data' { Test-Binding -Apply BlockAutoPlay -Value 0 }
Assert-Reject 'CLI path override' { Test-Binding -Restore SecureDesktop -Path 'HKCU:\Other' }
Assert-Reject 'CLI conflicting modes' { Test-Binding -Apply SecureDesktop -Restore BlockAutoPlay }
Assert-Reject 'CLI positional mode' { Test-Binding 'SecureDesktop' }
Assert-Test 'Script uses advanced parameter binding' ($ast.ParamBlock.Attributes.Count -gt 0)
Assert-Test 'No operator path parameter' (($ast.ParamBlock.Parameters.Name.VariablePath.UserPath -join ',') -ceq 'Audit,Apply,Restore,VerifiedStandalone')
function Invoke-NativePreview {
    [CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
    param()
    Invoke-Change Apply SecureDesktop $true $PSCmdlet
}
$state.log = (Invoke-NativePreview -WhatIf) -join ' '
Assert-Test 'Native ShouldProcess vetoes WhatIf' ($status -eq 0 -and !$state.writes -and !$state.saved)
$state.fault='PostPolicy'
Run-Case
Assert-Test 'Policy changed after write' ($status -eq 5 -and $state.writes -eq 1 -and $null -ne $state.record)
Reset-Fixture
$acl = New-RecordAcl
Assert-RecordAcl $acl
$acl.SetAccessRuleProtection($false,$false)
Assert-Reject 'Inherited ACL' { Assert-RecordAcl $acl }
$acl = New-RecordAcl
$everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($everyone,'ReadKey','Allow'))
Assert-Reject 'Extra ACE' { Assert-RecordAcl $acl }
$rule = Get-Rule 'SecureDesktop'
foreach ($bad in 'DWord=1','DWord=00','DWord=-1','DWord=8','String=0','Absent|Other','..\file',('Absent'+[char]0)) {
    Assert-Reject "Forged token $bad" { Convert-Previous $rule $bad }
}
$blob = Protect-Previous $rule 26100 'DWord=0'
Assert-Reject 'Wrong rule' { Unprotect-Previous (Get-Rule 'BlockAutoPlay') 26100 $blob }
Assert-Reject 'Wrong build' { Unprotect-Previous $rule 22631 $blob }
Assert-Reject 'Oversized' { Unprotect-Previous $rule 26100 ([byte[]]::new(8193)) }
Assert-Reject 'Wrong type' { Unprotect-Previous $rule 26100 'plaintext' }
foreach ($name in 'SecureDesktop','BlockAutoPlay') {
    $spec = Get-Rule $name
    foreach ($initial in @($null) + $spec.Allowed) {
        Reset-Fixture
        $state.number = $initial
        Run-Case Apply $name -Preview
        Assert-Test 'Preview writes nothing' ($status -eq 0 -and !$state.writes -and !$state.saved)
        if ($initial -eq $spec.Goal) {
            Run-Case Apply $name
            Assert-Test 'Already compliant' ($status -eq 0 -and !$state.saved -and !$state.writes)
            continue
        }
        Assert-Test 'Preview describes target and delta' ($state.plan.Contains($spec.Value) -and $state.plan.Contains('to DWord='))
        Run-Case Apply $name
        Assert-Test 'Apply' ($status -eq 0 -and $state.number -eq $spec.Goal -and $state.saved -eq 1 -and $state.writes -eq 1)
        Run-Case Apply $name
        Assert-Test 'Repeat preserves initial backup' ($status -eq 0 -and $state.saved -eq 1 -and $state.writes -eq 1)
        Run-Case Restore $name -Preview
        Assert-Test 'Restore preview' ($status -eq 0 -and $state.writes -eq 1 -and !$state.retired -and $state.plan.Contains('Restore original'))
        Run-Case Restore $name
        Assert-Test 'Restore type or absence' ($status -eq 0 -and $state.number -eq $initial -and
            ($null -eq $state.number -or $state.number -is [int]) -and $state.retired -eq 1)
        Run-Case Restore $name
        Assert-Test 'Consumed record' ($status -eq 4 -and $state.writes -eq 2)
    }
}
foreach ($field in 'admin','managed','role','approve') {
    Reset-Fixture
    $state[$field] = !$state[$field]
    Run-Case
    Assert-Blocked $field
}
foreach ($field in 'managed','role') {
    Reset-Fixture
    $state[$field]=$null
    Run-Case
    Assert-Blocked "Unknown $field"
}
foreach ($role in 1,2,3,4,5,6) {
    Reset-Fixture
    $state.platform.Role = [uint16]$role
    Run-Case
    Assert-Blocked "DomainRole $role"
}
foreach ($product in 2,3) {
    Reset-Fixture
    $state.platform.Product=[uint32]$product
    Run-Case
    Assert-Blocked "ProductType $product"
}
foreach ($field in 'Product','Domain','Build','Role') {
    Reset-Fixture
    $state.platform[$field]=$null
    Run-Case
    Assert-Blocked "Missing $field"
}
Reset-Fixture
$state.platform.Build=99999
Run-Case
Assert-Blocked 'Unsupported build'
Reset-Fixture
$state.platform.Domain=$true
Run-Case
Assert-Blocked 'Domain mismatch'
Reset-Fixture
Run-Case Apply SecureDesktop $false
Assert-Blocked 'No attestation'
Run-Case Apply '..\..\file.reg'
Assert-Blocked 'Arbitrary input'
Run-Case 'Other'
Assert-Blocked 'Unknown mode'
foreach ($bad in '0',([long]0),99,-1) {
    Reset-Fixture
    $state.number=$bad
    Run-Case
    Assert-Blocked 'Unexpected DWORD or type'
}
foreach ($field in 'EnableLUA','ConsentPromptBehaviorAdmin') {
    Reset-Fixture
    $state.local[$field]=0
    Run-Case
    Assert-Blocked "Unsafe prerequisite $field"
}
foreach ($fault in 'PolicyError','MissingKey','AfterPrompt','Drift') {
    Reset-Fixture
    $state.fault=$fault
    Run-Case
    Assert-Blocked $fault
}
foreach ($fault in 'Storage','Corrupt','LatePolicy','Write','Readback') {
    Reset-Fixture
    $state.fault=$fault
    Run-Case
    Assert-Test $fault ($status -eq 5 -and $state.number -eq 0 -and !$state.retired)
    if ($fault -notin 'Write','Readback') { Assert-Test 'No premature write' (!$state.writes) }
    if ($fault -ne 'Storage') { Assert-Test 'Preserve record' ($null -ne $state.record) }
}
foreach ($fault in 'Tamper','Policy','Drift','Readback','Cleanup') {
    Reset-Fixture
    Run-Case
    switch ($fault) {
        'Tamper' { $state.record[50] = $state.record[50] -bxor 1 }
        'Policy' { $state.managed=$true }
        'Drift' { $state.number=$null }
        default { $state.fault=$fault }
    }
    Run-Case Restore
    if ($fault -in 'Readback','Cleanup') { Assert-Test 'Restore failed' ($status -eq 5 -and !$state.retired) }
    else { Assert-Test 'Restore blocked' ($status -eq 4 -and $state.writes -eq 1 -and !$state.retired) }
    if ($fault -eq 'Drift') {
        Run-Case
        Assert-Test 'Pending record blocks reapply' ($status -eq 4 -and $state.saved -eq 1 -and $state.writes -eq 1)
    }
}

Reset-Fixture
$state.local.fDenyTSConnections=0
$state.local.UserAuthentication=0
$rows = Read-Rdp
Assert-Test 'Allowed RDP without NLA' ($rows[0] -match 'Manual' -and $rows[1] -match 'Fail')
$state.local.UserAuthentication=$null
Assert-Test 'Unknown NLA' ((Read-Rdp)[1] -match 'Unknown')
$state.policy.UserAuthentication=1
$state.policy.fDenyTSConnections=1
$rows = Read-Rdp
Assert-Test 'Policy overrides local RDP' ($rows[0] -match 'Pass' -and $rows[1] -match 'Pass')
$state.policy.AlwaysInstallElevated=1
Assert-Test 'Machine installer risk' ((Read-Installer) -match 'Fail')
$state.policy.Clear()
Assert-Test 'Machine installer policy absent' ((Read-Installer) -match 'Pass')
$state.profiles=@{Domain=@{Enabled=1;DefaultInboundAction=4;LogBlocked=0};Private=@{Enabled=0;DefaultInboundAction=2;LogBlocked=1}}
$state.row=@{Started=$true}
$rows = Read-Firewall
Assert-Test 'Profile action and logging' ($rows[1] -match 'Pass' -and $rows[2] -match 'Fail' -and $rows[4] -match 'Fail' -and $rows[5] -match 'Pass')
Assert-Test 'Missing profile' ($rows[6] -match 'Unknown')
$state.row=@{AMRunningMode='Passive Mode'}
Assert-Test 'Passive AV' ((Read-Antivirus $null)[0] -match 'Manual')
$state.row=@{AMRunningMode='Normal';AMServiceEnabled=$true;AntivirusEnabled=$true;RealTimeProtectionEnabled=$false;AntivirusSignatureAge=4}
$rows = Read-Antivirus $null
Assert-Test 'Inactive and stale AV' ($rows[0] -match 'Fail' -and $rows[1] -match 'Fail')
$state.row=$null
Assert-Test 'Missing AV provider' ((Read-Antivirus $null)[0] -match 'Unknown')
"PASS | 2 parsed scripts | $checks assertions | no live changes"
exit 0
