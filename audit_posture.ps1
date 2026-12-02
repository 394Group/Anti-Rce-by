<#
.SYNOPSIS
    Read-only posture audit for the controls AntiRceGuard depends on.

.DESCRIPTION
    Checks the OS build, PowerShell logging, ASR, AMSI, WDAC/AppLocker,
    Sysmon, the guard's own service/task, and recent audit output.

    This script makes no changes. Run it before and after hardening.

.PARAMETER Json
    Emit machine-readable JSON instead of the console table.

.PARAMETER Strict
    Exit with code 1 when at least one FAIL is found.

.NOTES
    AntiRceGuard is a userland tripwire. This audit reports whether the
    kernel/OS-level controls that actually prevent execution are present.
#>
[CmdletBinding()]
param(
    [switch]$Json,
    [switch]$Strict
)

$ErrorActionPreference = 'Continue'
$checks = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param(
        [string]$Category,
        [string]$Check,
        [string]$Status,
        [string]$Detail
    )
    $checks.Add([pscustomobject]@{
        Category = $Category
        Check    = $Check
        Status   = $Status
        Detail   = $Detail
    }) | Out-Null
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $null
    }
}

function Get-AsrActionName {
    param($Value)
    switch ([string]$Value) {
        '0' { return 'DISABLED' }
        '1' { return 'BLOCK' }
        '2' { return 'AUDIT' }
        '6' { return 'WARN' }
        default { return "UNKNOWN($Value)" }
    }
}

$asrCatalog = @(
    @{ Id = 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A'; Name = 'Office child processes' }
    @{ Id = '3B56CC15-ED5F-4617-A915-1C2AAD329C17'; Name = 'Office executable content' }
    @{ Id = '7565DF09-B611-4AD3-A278-39B622A2EB19'; Name = 'Office code injection' }
    @{ Id = '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC'; Name = 'Obfuscated scripts' }
    @{ Id = '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B'; Name = 'Win32 calls from Office macros' }
    @{ Id = 'D1E49AAC-8F56-4280-B9BA-993A6D77406C'; Name = 'PSExec / WMI child processes' }
    @{ Id = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Name = 'Email/webmail executable content' }
    @{ Id = 'D3E037E1-3EB8-44C8-A917-57927947596D'; Name = 'JS/VBS downloaded executable' }
    @{ Id = '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2'; Name = 'LSASS credential theft' }
    @{ Id = '7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C'; Name = 'Adobe Reader child processes' }
    @{ Id = '26190899-1602-49E8-8B27-EB1D0A1CE869'; Name = 'Office communication child processes' }
    @{ Id = '01443614-CD74-433A-B99E-2ECBD07A1F83'; Name = 'Prevalence/age/trusted list' }
    @{ Id = 'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4'; Name = 'Untrusted USB processes' }
    @{ Id = 'E6DB77E5-3DF2-4CF1-B95A-636979351E5B'; Name = 'WMI event subscription persistence' }
    @{ Id = '56A863A9-875E-4185-98A7-B882C64B5CE5'; Name = 'Vulnerable signed drivers' }
    @{ Id = 'C1DB55AB-C21A-4637-BB3F-A12568109D35'; Name = 'Advanced ransomware protection' }
    @{ Id = '33DDEDF1-C6E0-47CB-833E-DE6133960387'; Name = 'Safe Mode reboot' }
)

# ---------------------------------------------------------------- OS / update
$os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
if ($os) {
    $build = 0
    [int]::TryParse([string]$os.BuildNumber, [ref]$build) | Out-Null
    $caption = [string]$os.Caption
    $isLtsc = $caption -match 'LTSC'
    # Windows 10 Enterprise LTSC 2021 (build 19044) is supported to Jan 2027;
    # it should not be confused with end-of-life consumer 19044.
    if ($build -ge 22000) { $osStatus = 'PASS' }
    elseif ($build -ge 19045) { $osStatus = 'PASS' }
    elseif ($isLtsc -and $build -ge 19044) { $osStatus = 'PASS' }
    elseif ($build -ge 19044) { $osStatus = 'WARN' }
    else { $osStatus = 'FAIL' }
    Add-Check 'OS' 'Version/build' $osStatus ("{0} {1} build {2}{3}" -f $caption, $os.Version, $os.BuildNumber, $(if ($isLtsc) { ' (LTSC)' } else { '' }))
} else {
    Add-Check 'OS' 'Version/build' 'UNKNOWN' 'Win32_OperatingSystem unavailable'
}

$hotfix = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hotfix) {
    $ageDays = -1
    if ($hotfix.InstalledOn) { try { $ageDays = [int]((Get-Date) - [datetime]$hotfix.InstalledOn).TotalDays } catch { $ageDays = -1 } }
    $hfStatus = if ($ageDays -lt 0) { 'INFO' } elseif ($ageDays -le 45) { 'PASS' } else { 'WARN' }
    Add-Check 'OS' 'Latest hotfix' $hfStatus ("{0} installed {1}; age={2} days" -f $hotfix.HotFixID, $hotfix.InstalledOn, $ageDays)
} else {
    Add-Check 'OS' 'Latest hotfix' 'WARN' 'Get-HotFix returned nothing'
}

try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    Add-Check 'Platform' 'Secure Boot' ($(if ($sb) { 'PASS' } else { 'WARN' })) ([string]$sb)
} catch {
    Add-Check 'Platform' 'Secure Boot' 'UNKNOWN' $_.Exception.Message
}

# ---------------------------------------------------------------- PowerShell
$sblPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$sbl = Get-RegValue $sblPath 'EnableScriptBlockLogging'
Add-Check 'PowerShell' 'Script Block Logging' ($(if ($sbl -eq 1) { 'PASS' } else { 'FAIL' })) ("EnableScriptBlockLogging={0}" -f $sbl)

$sblInv = Get-RegValue $sblPath 'EnableScriptBlockInvocationLogging'
Add-Check 'PowerShell' 'Invocation logging' ($(if ($sblInv -eq 1) { 'PASS' } else { 'WARN' })) ("EnableScriptBlockInvocationLogging={0}" -f $sblInv)

$mlPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
$ml = Get-RegValue $mlPath 'EnableModuleLogging'
$mn = Get-RegValue (Join-Path $mlPath 'ModuleNames') '*'
Add-Check 'PowerShell' 'Module Logging' ($(if ($ml -eq 1 -and $mn) { 'PASS' } elseif ($ml -eq 1) { 'WARN' } else { 'FAIL' })) ("EnableModuleLogging={0}; ModuleNames\*={1}" -f $ml, $mn)

$trPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
$tr = Get-RegValue $trPath 'EnableTranscripting'
$trOut = Get-RegValue $trPath 'OutputDirectory'
Add-Check 'PowerShell' 'Transcription' ($(if ($tr -eq 1) { 'PASS' } else { 'WARN' })) ("EnableTranscripting={0}; OutputDirectory={1}" -f $tr, $trOut)

$clmMachine = [Environment]::GetEnvironmentVariable('__PSLockdownPolicy', 'Machine')
$clmCurrent = $ExecutionContext.SessionState.LanguageMode
Add-Check 'PowerShell' 'Constrained Language' ($(if ($clmMachine -eq '4' -or $clmCurrent -eq 'ConstrainedLanguage') { 'PASS' } else { 'WARN' })) ("__PSLockdownPolicy={0}; current={1}" -f $clmMachine, $clmCurrent)

$v2Names = @('MicrosoftWindowsPowerShellV2', 'MicrosoftWindowsPowerShellV2Root')
$v2States = @()
foreach ($name in $v2Names) {
    try {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction Stop
        $v2States += ("{0}={1}" -f $name, $f.State)
    } catch {
        $v2States += ("{0}=UNAVAILABLE" -f $name)
    }
}
Add-Check 'PowerShell' 'PowerShell v2' ($(if ($v2States -match 'Enabled') { 'FAIL' } elseif ($v2States -match 'UNAVAILABLE') { 'UNKNOWN' } else { 'PASS' })) ($v2States -join '; ')

# ---------------------------------------------------------------- Defender/ASR
$mp = $null
try {
    $mp = Get-MpPreference -ErrorAction Stop
} catch {
    Add-Check 'ASR' 'Defender preference query' 'UNKNOWN' $_.Exception.Message
}

if ($mp) {
    $ids = @($mp.AttackSurfaceReductionRules_Ids)
    $actions = @($mp.AttackSurfaceReductionRules_Actions)
    $map = @{}
    for ($i = 0; $i -lt $ids.Count; $i++) {
        $map[[string]$ids[$i]] = if ($i -lt $actions.Count) { $actions[$i] } else { 0 }
    }
    foreach ($rule in $asrCatalog) {
        if ($map.ContainsKey($rule.Id)) {
            $action = Get-AsrActionName $map[$rule.Id]
            $status = if ($action -eq 'BLOCK') { 'PASS' } elseif ($action -eq 'AUDIT' -or $action -eq 'WARN') { 'WARN' } else { 'FAIL' }
            Add-Check 'ASR' $rule.Name $status $action
        } else {
            Add-Check 'ASR' $rule.Name 'FAIL' 'NOT CONFIGURED'
        }
    }
}

try {
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    Add-Check 'Defender' 'Antivirus enabled' ($(if ($mpStatus.AntivirusEnabled) { 'PASS' } else { 'FAIL' })) ([string]$mpStatus.AntivirusEnabled)
    Add-Check 'Defender' 'Real-time protection' ($(if ($mpStatus.RealTimeProtectionEnabled) { 'PASS' } else { 'FAIL' })) ([string]$mpStatus.RealTimeProtectionEnabled)
    Add-Check 'Defender' 'Signature age' ($(if ($mpStatus.AntivirusSignatureAge -le 3) { 'PASS' } else { 'WARN' })) ("age={0} day(s), version={1}" -f $mpStatus.AntivirusSignatureAge, $mpStatus.AntivirusSignatureVersion)
} catch {
    Add-Check 'Defender' 'Status query' 'UNKNOWN' $_.Exception.Message
}

# ---------------------------------------------------------------- AMSI
$amsiPath = Join-Path $env:SystemRoot 'System32\amsi.dll'
if (Test-Path $amsiPath) {
    $vi = (Get-Item $amsiPath).VersionInfo
    $sig = Get-AuthenticodeSignature $amsiPath -ErrorAction SilentlyContinue
    $sigText = if ($sig) { [string]$sig.Status } else { 'UNKNOWN' }
    Add-Check 'AMSI' 'amsi.dll' 'PASS' ("version={0}; signature={1}" -f $vi.FileVersion, $sigText)
} else {
    Add-Check 'AMSI' 'amsi.dll' 'FAIL' 'C:\Windows\System32\amsi.dll not found'
}

$amsiEnable = Get-RegValue 'HKCU:\Software\Microsoft\Windows Script\Settings' 'AmsiEnable'
if ($amsiEnable -eq 0) {
    Add-Check 'AMSI' 'Script AMSI setting' 'FAIL' 'HKCU AmsiEnable=0'
} else {
    Add-Check 'AMSI' 'Script AMSI setting' 'PASS' ("HKCU AmsiEnable={0}" -f $amsiEnable)
}

$providers = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue)
Add-Check 'AMSI' 'Registered providers' ($(if ($providers.Count -gt 0) { 'PASS' } else { 'WARN' })) ("count={0}" -f $providers.Count)

try {
    $loaded = @((Get-Process -Id $PID).Modules | Where-Object { $_.ModuleName -eq 'amsi.dll' })
    Add-Check 'AMSI' 'Loaded in this PowerShell' ($(if ($loaded.Count -gt 0) { 'PASS' } else { 'INFO' })) ("loaded={0}" -f ($loaded.Count -gt 0))
} catch {
    Add-Check 'AMSI' 'Loaded in this PowerShell' 'UNKNOWN' $_.Exception.Message
}

# ---------------------------------------------------------------- WDAC/AppLocker
$dg = $null
try {
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
} catch { }

$ciStatus = if ($dg) { $dg.CodeIntegrityPolicyEnforcementStatus } else { $null }
$ciText = switch ([string]$ciStatus) {
    '0' { 'OFF' }
    '1' { 'ENFORCED' }
    '2' { 'AUDIT' }
    default { "UNKNOWN($ciStatus)" }
}
$cip = @(Get-ChildItem (Join-Path $env:SystemRoot 'System32\CodeIntegrity\CiPolicies\Active') -Filter '*.cip' -ErrorAction SilentlyContinue)
$si = Test-Path (Join-Path $env:SystemRoot 'System32\CodeIntegrity\SiPolicy.p7b')
$wdacStatus = if ($ciStatus -eq 1) { 'PASS' } elseif ($ciStatus -eq 2 -or $cip.Count -gt 0 -or $si) { 'WARN' } else { 'FAIL' }
Add-Check 'WDAC' 'Code integrity policy' $wdacStatus ("status={0}; active_cip={1}; SiPolicy={2}" -f $ciText, $cip.Count, $si)

$appIdSvc = Get-Service AppIDSvc -ErrorAction SilentlyContinue
$appLockerCmd = Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue
if (-not $appIdSvc -and -not $appLockerCmd) {
    Add-Check 'AppLocker' 'Availability' 'INFO' 'AppLocker is not available on this edition'
} else {
    Add-Check 'AppLocker' 'AppIDSvc' ($(if ($appIdSvc -and $appIdSvc.Status -eq 'Running') { 'PASS' } else { 'WARN' })) ([string]$appIdSvc.Status)
    if ($appLockerCmd) {
        try {
            $xml = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
            $collections = @(([xml]$xml).AppLockerPolicy.RuleCollection)
            $enforced = @($collections | Where-Object { $_.EnforcementMode -eq 'Enforce' })
            Add-Check 'AppLocker' 'Effective policy' ($(if ($enforced.Count -gt 0) { 'PASS' } else { 'WARN' })) ("collections={0}; enforced={1}" -f $collections.Count, $enforced.Count)
        } catch {
            Add-Check 'AppLocker' 'Effective policy' 'UNKNOWN' $_.Exception.Message
        }
    }
}

# ---------------------------------------------------------------- Sysmon
$sysmon = Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($sysmon) {
    Add-Check 'Sysmon' 'Service' ($(if ($sysmon.Status -eq 'Running') { 'PASS' } else { 'FAIL' })) ("{0}; status={1}; start={2}" -f $sysmon.Name, $sysmon.Status, $sysmon.StartType)
} else {
    Add-Check 'Sysmon' 'Service' 'FAIL' 'Sysmon64/Sysmon is not installed'
}
try {
    $sysLog = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop
    Add-Check 'Sysmon' 'Operational log' 'PASS' ("enabled={0}; records={1}" -f $sysLog.IsEnabled, $sysLog.RecordCount)
} catch {
    Add-Check 'Sysmon' 'Operational log' 'WARN' $_.Exception.Message
}

# ---------------------------------------------------------------- Guard itself
$guardSvc = Get-Service AntiRceGuard -ErrorAction SilentlyContinue
if ($guardSvc) {
    Add-Check 'AntiRceGuard' 'Windows service' ($(if ($guardSvc.Status -eq 'Running') { 'PASS' } else { 'FAIL' })) ("status={0}; start={1}" -f $guardSvc.Status, $guardSvc.StartType)
} else {
    Add-Check 'AntiRceGuard' 'Windows service' 'INFO' 'Not installed (console or task mode)'
}

$taskCmd = Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue
if ($taskCmd) {
    try {
        $task = Get-ScheduledTask -TaskName 'AntiRceGuard' -ErrorAction Stop
        Add-Check 'AntiRceGuard' 'Scheduled task' 'PASS' ("state={0}" -f $task.State)
    } catch {
        Add-Check 'AntiRceGuard' 'Scheduled task' 'INFO' 'Not present'
    }
}

$runValue = Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'AntiRceGuard'
Add-Check 'AntiRceGuard' 'HKCU Run value' ($(if ($runValue) { 'INFO' } else { 'INFO' })) ([string]$runValue)

$dataDir = Join-Path $env:ProgramData 'AntiRceGuard'
if (Test-Path $dataDir) {
    $csv = Join-Path $dataDir 'anti_rce_audit.csv'
    if (Test-Path $csv) {
        $item = Get-Item $csv
        Add-Check 'AntiRceGuard' 'Audit CSV' 'PASS' ("{0}; size={1}; modified={2}" -f $csv, $item.Length, $item.LastWriteTime)
    } else {
        Add-Check 'AntiRceGuard' 'Audit CSV' 'WARN' 'No audit CSV yet'
    }
} else {
    Add-Check 'AntiRceGuard' 'Data directory' 'WARN' "$dataDir does not exist"
}

# ---------------------------------------------------------------- Audit policy
# Use the auditpol CSV output and the stable subcategory GUID; "Process Creation"
# and "Success" are localized strings on non-English Windows.
try {
    $audit = & auditpol.exe /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /r 2>$null
    $line = $audit | Where-Object { $_ -match '0CCE922B' } | Select-Object -First 1
    $value = 0
    if ($line -and ([string]$line -match '([0-9]+)"?\s*$')) { $value = [int]$Matches[1] }
    # 1 = success, 2 = failure, 3 = both; 0 = no auditing
    $auditStatus = if ($value -band 1) { 'PASS' } else { 'WARN' }
    $auditText = "Process Creation audit setting=$value (1=success,3=both)"
    if (-not $line) { $auditText = 'No Process Creation audit row returned' }
    Add-Check 'Audit' 'Process creation' $auditStatus $auditText
} catch {
    Add-Check 'Audit' 'Process creation' 'UNKNOWN' $_.Exception.Message
}

# Command-line inclusion for event 4688.
try {
    $cmdIncl = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    Add-Check 'Audit' '4688 command line' ($(if ($cmdIncl -eq 1) { 'PASS' } else { 'WARN' })) ("ProcessCreationIncludeCmdLine_Enabled={0}" -f $cmdIncl)
} catch {
    Add-Check 'Audit' '4688 command line' 'UNKNOWN' $_.Exception.Message
}

# ---------------------------------------------------------------- Output
if ($Json) {
    $checks | ConvertTo-Json -Depth 4
    return
}

Write-Host ""
Write-Host "  Anti RCE | Posture Audit (read-only)" -ForegroundColor Yellow
Write-Host "  Host: $env:COMPUTERNAME    User: $env:USERNAME    Time: $(Get-Date -Format o)" -ForegroundColor DarkGray
Write-Host ""

$checks | Format-Table -AutoSize -Wrap Category, Check, Status, Detail

$pass = @($checks | Where-Object Status -eq 'PASS').Count
$warn = @($checks | Where-Object Status -eq 'WARN').Count
$fail = @($checks | Where-Object Status -eq 'FAIL').Count
$unknown = @($checks | Where-Object { $_.Status -eq 'UNKNOWN' -or $_.Status -eq 'INFO' }).Count
Write-Host ("  Summary: PASS={0}  WARN={1}  FAIL={2}  INFO/UNKNOWN={3}" -f $pass, $warn, $fail, $unknown) -ForegroundColor Cyan
Write-Host "  Interpretation: PASS is present, WARN is partial/audit, FAIL is missing or unsafe." -ForegroundColor DarkGray
Write-Host ""

if ($Strict -and $fail -gt 0) { exit 1 }
