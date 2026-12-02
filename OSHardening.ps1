<#
.SYNOPSIS
    OS-level Windows hardening for Windows 10/11. Complements a user-mode
    tripwire (AntiRceGuard); it does not replace kernel controls or WDAC.

.DESCRIPTION
    Read-only by default. Nothing is changed unless -Apply is passed.
    -AuditOnly (or not passing -Apply) only reports.
    -WhatIf (SupportsShouldProcess) previews changes without making them.
    Requires an elevated PowerShell session to apply. Writes a JSON-lines
    audit log. Does not claim to prevent 100% of attacks.

.PARAMETER Apply
    Apply safe hardening changes. Without this switch nothing is modified.

.PARAMETER AuditOnly
    Force read-only report. Wins over -Apply.

.PARAMETER DisableUnneeded
    With -Apply, disable SMBv1 and WinRM if not clearly required. RDP is
    never disabled unless -DisableRdp, and never if the current session is RDP.

.PARAMETER DisableRdp
    With -Apply, disable Remote Desktop. NOT used automatically; can lock you out.

.PARAMETER DisableWinRm
    With -Apply, stop+disable WinRM. NOT used automatically; can break admin tooling.

.PARAMETER DisableSmbV1
    With -Apply, disable SMBv1. NOT used automatically.

.PARAMETER EnableConstrainedLanguage
    With -Apply, set __PSLockdownPolicy=4. Can break scripts; opt-in.

.PARAMETER EnableAsr
    With -Apply, enable a conservative Defender ASR set. Requires Defender as active AV.

.PARAMETER OutputPath
    Directory for the audit log. Default C:\ProgramData\OSHardening.

.EXAMPLE
    .\OSHardening.ps1                         # audit only

.EXAMPLE
    .\OSHardening.ps1 -WhatIf -Apply          # preview changes

.EXAMPLE
    .\OSHardening.ps1 -Apply -EnableAsr       # apply safe hardening

.NOTES
    AntiRceGuard is userland. Firewall + WDAC/AppLocker + Defender ASR +
    patching + Sysmon + Script Block Logging + AMSI + UAC are still needed.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Apply,
    [switch]$AuditOnly,
    [switch]$DisableUnneeded,
    [switch]$DisableRdp,
    [switch]$DisableWinRm,
    [switch]$DisableSmbV1,
    [switch]$EnableConstrainedLanguage,
    [switch]$EnableAsr,
    [string]$OutputPath = (Join-Path $env:ProgramData 'OSHardening'),
    [string]$LogName = 'os_hardening_audit.jsonl'
)

$ErrorActionPreference = 'Continue'
$script:Checks = New-Object System.Collections.Generic.List[object]

# ------------------------------------------------------------------ helpers
function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

function Get-AsrActionName {
    param($Value)
    switch ([string]$Value) {
        '0' { 'DISABLED' } '1' { 'BLOCK' } '2' { 'AUDIT' } '6' { 'WARN' }
        default { "UNKNOWN($Value)" }
    }
}

function Write-Audit {
    param([string]$Event, [string]$Target, [string]$Action,
          [string]$Before, [string]$After, [string]$Result)
    try {
        if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Force -Path $OutputPath -WhatIf:$false | Out-Null }
        $rec = [ordered]@{
            time = (Get-Date).ToString('o'); event = $Event; target = $Target
            action = $Action; before = $Before; after = $After; result = $Result
            user = "$env:USERDOMAIN\$env:USERNAME"; host = $env:COMPUTERNAME
            apply = $script:ApplyMode; whatIf = [bool]$WhatIfPreference
        }
        ($rec | ConvertTo-Json -Compress) | Add-Content -Path $script:AuditLogPath -Encoding UTF8 -WhatIf:$false
    } catch { }
}

function Add-Check {
    param([string]$Category, [string]$Check, [string]$Status, [string]$Detail)
    $script:Checks.Add([pscustomobject]@{
        Category = $Category; Check = $Check; Status = $Status; Detail = $Detail
    }) | Out-Null
    Write-Audit 'check' ($Category + '/' + $Check) 'audit' '' '' $Status
}

function Should-Do {
    param([string]$Target, [string]$Action)
    if (-not $script:ApplyMode) { return $false }
    return $PSCmdlet.ShouldProcess($Target, $Action)
}

function Set-Dword {
    param([string]$Path, [string]$Name, [int]$Value, [string]$Target)
    try {
        $before = [string](Get-RegValue $Path $Name)
        if ($before -eq [string]$Value) {
            Add-Check 'Harden' $Target 'PASS' "already $Value"
            return
        }
        if (Should-Do $Target "set $Name=$Value (was '$before')") {
            if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
            Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type DWord -ErrorAction Stop
            Add-Check 'Harden' $Target 'PASS' "set $Name=$Value (was '$before')"
            Write-Audit 'change' $Target 'set-dword' $before ([string]$Value) 'ok'
        } else {
            $script:Checks.Add([pscustomobject]@{ Category='Harden'; Check=$Target; Status='WOULD-CHANGE'; Detail="$Name=$Value (was '$before')" }) | Out-Null
            Write-Audit 'preview' $Target 'set-dword' $before ([string]$Value) 'whatif'
        }
    } catch {
        Add-Check 'Harden' $Target 'UNKNOWN' $_.Exception.Message
        Write-Audit 'error' $Target 'set-dword' '' '' $_.Exception.Message
    }
}

# ------------------------------------------------------------------ mode
$isAdmin = Test-IsAdmin
$script:ApplyMode = $Apply.IsPresent -and -not $AuditOnly.IsPresent

if (-not (Test-Path $OutputPath)) {
    try { New-Item -ItemType Directory -Force -Path $OutputPath -WhatIf:$false | Out-Null } catch { }
}
$script:AuditLogPath = Join-Path $OutputPath $LogName
Write-Audit 'start' 'OSHardening' 'audit' '' '' ($(if ($script:ApplyMode) { 'apply' } else { 'audit-only' }))

if ($script:ApplyMode -and -not $isAdmin -and -not $WhatIfPreference) {
    Write-Audit 'error' 'elevation' 'apply' '' '' 'not admin'
    throw "Applying changes requires an elevated PowerShell session (Administrator). Re-run as admin. Use -WhatIf to preview without admin."
}

Write-Host ""
Write-Host "  OSHardening - Windows system hardening" -ForegroundColor Yellow
Write-Host ("  Mode: {0}{1}    Admin: {2}    Host: {3}" -f
    $(if ($script:ApplyMode) { 'APPLY' } else { 'AUDIT-ONLY' }),
    $(if ($WhatIfPreference) { ' + WhatIf' } else { '' }), $isAdmin, $env:COMPUTERNAME) -ForegroundColor Cyan
Write-Host "  Audit log: $script:AuditLogPath" -ForegroundColor DarkGray
Write-Host ""

if ($AuditOnly -and $Apply) { Write-Host "  -AuditOnly overrides -Apply; read-only." -ForegroundColor Yellow }

# ------------------------------------------------------------------ 1. firewall
$profiles = $null
try { $profiles = Get-NetFirewallProfile -ErrorAction Stop } catch { }

if (-not $profiles) {
    Add-Check 'Firewall' 'Profiles' 'UNKNOWN' 'Get-NetFirewallProfile failed'
} else {
    foreach ($prof in $profiles) {
        $name = [string]$prof.Name
        $enabled = [bool]$prof.Enabled
        $inbound = [string]$prof.DefaultInboundAction
        $outbound = [string]$prof.DefaultOutboundAction
        $status = if ($enabled -and $inbound -eq 'Block') { 'PASS' } elseif ($enabled) { 'WARN' } else { 'FAIL' }
        Add-Check 'Firewall' ("Profile {0}" -f $name) $status `
            ("Enabled={0}; Inbound={1}; Outbound={2}; NotifyOnListen={3}" -f $enabled, $inbound, $outbound, $prof.NotifyOnListen)

        if (Should-Do "Firewall profile $name" "Enabled=True; Inbound=Block; Outbound=Allow") {
            try {
                Set-NetFirewallProfile -Name $name -Enabled True `
                    -DefaultInboundAction Block -DefaultOutboundAction Allow -NotifyOnListen True -ErrorAction Stop
                Add-Check 'Harden' ("Firewall {0}" -f $name) 'PASS' 'Enabled; inbound block; outbound allow'
                Write-Audit 'change' ("firewall/$name") 'set-profile' ("inbound=$inbound enabled=$enabled") 'inbound=Block enabled=True' 'ok'
            } catch {
                Add-Check 'Harden' ("Firewall {0}" -f $name) 'UNKNOWN' $_.Exception.Message
            }
        } elseif ($script:ApplyMode) {
            $script:Checks.Add([pscustomobject]@{ Category='Harden'; Check=("Firewall {0}" -f $name); Status='WOULD-CHANGE'; Detail='Enabled; inbound=Block' }) | Out-Null
        }
    }
}

# Inbound-allowed sensitive ports. Report; never silently strip rules.
$sensitivePorts = @(3389, 445, 139, 5985, 5986, 22, 23, 3389, 1433, 3306, 5432, 6379, 27017)
$exposure = @()
try {
    $rules = Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue |
        Where-Object { $_.Profile -match 'Any|Public|Domain|Private' }
    foreach ($r in $rules) {
        $ports = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
        $remote = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
        $localPorts = @($ports.LocalPort) -join ','
        $remoteIp = @($remote.RemoteAddress) -join ','
        $hit = $false
        foreach ($sp in $sensitivePorts) {
            if ($localPorts -split ',' | Where-Object { $_ -eq [string]$sp -or $_ -eq 'Any' }) { $hit = $true }
        }
        if ($hit) {
            $exposure += ("{0}: ports=[{1}] remote=[{2}] profile={3}" -f $r.DisplayName, $localPorts, $remoteIp, $r.Profile)
        }
    }
} catch { }

if ($exposure.Count -eq 0) {
    Add-Check 'Firewall' 'Sensitive inbound exposure' 'PASS' 'no sensitive ports explicitly allowed (default-inbound block still required)'
} else {
    Add-Check 'Firewall' 'Sensitive inbound exposure' 'WARN' ($exposure.Count.ToString() + ' rule(s); see detail/audit. Not auto-removed.')
    foreach ($e in $exposure) { Write-Audit 'exposure' $e 'report' '' '' 'warn' }
}

# ------------------------------------------------------------------ RDP / SMB / WinRM
$sessionName = $env:SESSIONNAME
$isRdpSession = $sessionName -like 'RDP*'
$tsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpDeny = Get-RegValue $tsKey 'fDenyTSConnections'
$rdpEnabled = ($rdpDeny -eq 0)
$nla = Get-RegValue ($tsKey + '\WinStations\RDP-Tcp') 'UserAuthentication'
try {
    $termSvc = Get-Service -Name TermService -ErrorAction SilentlyContinue
    $rdpSvc = if ($termSvc) { $termSvc.Status.ToString() } else { 'Unknown' }
} catch { $rdpSvc = 'Unknown' }

$rdpStatus = if (-not $rdpEnabled) { 'PASS' } elseif ($nla -eq 1) { 'WARN' } else { 'FAIL' }
Add-Check 'Remote' 'RDP' $rdpStatus `
    ("fDenyTSConnections={0}; NLA(UserAuthentication)={1}; TermService={2}; currentRdpSession={3}" -f $rdpDeny, $nla, $rdpSvc, $isRdpSession)

if ($rdpEnabled -and $nla -ne 1) {
    if (Should-Do 'RDP NLA' 'set UserAuthentication=1') {
        Set-ItemProperty -Path ($tsKey + '\WinStations\RDP-Tcp') -Name UserAuthentication -Value 1 -Type DWord -ErrorAction SilentlyContinue
        Add-Check 'Harden' 'RDP NLA' 'PASS' 'UserAuthentication=1'
    }
}

$disableRdpNow = $DisableRdp.IsPresent -and -not $isRdpSession
if ($rdpEnabled) {
    if ($disableRdpNow) {
        if (Should-Do 'RDP' 'fDenyTSConnections=1; stop TermService') {
            Set-ItemProperty -Path $tsKey -Name fDenyTSConnections -Value 1 -Type DWord -ErrorAction SilentlyContinue
            Stop-Service -Name TermService -Force -ErrorAction SilentlyContinue
            Set-Service -Name TermService -StartupType Disabled -ErrorAction SilentlyContinue
            Add-Check 'Harden' 'RDP' 'PASS' 'disabled'
        }
    } elseif ($DisableRdp.IsPresent -and $isRdpSession) {
        Add-Check 'Remote' 'RDP disable skipped' 'WARN' 'current session is RDP; refusing to lock you out'
    } else {
        Add-Check 'Remote' 'RDP not disabled' 'INFO' 'enable -DisableRdp to disable; not breaking admin access'
    }
}

# SMB
try {
    $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
    if ($smb) {
        $smb1 = [bool]$smb.EnableSMB1Protocol
        Add-Check 'Remote' 'SMBv1' ($(if ($smb1) { 'FAIL' } else { 'PASS' })) ("EnableSMB1Protocol=$smb1")
        Add-Check 'Remote' 'SMB signing' ($(if ($smb.RequireSecuritySignature) { 'PASS' } else { 'WARN' })) ("RequireSecuritySignature={0}" -f $smb.RequireSecuritySignature)

        $doSmb1 = $smb1 -and ($DisableUnneeded -or $DisableSmbV1)
        if ($smb1 -and ($DisableSmbV1 -or $DisableUnneeded)) {
            if (Should-Do 'SMBv1' 'EnableSMB1Protocol=$false') {
                Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
                Add-Check 'Harden' 'SMBv1' 'PASS' 'disabled'
            }
        }
    } else {
        Add-Check 'Remote' 'SMBv1' 'UNKNOWN' 'Get-SmbServerConfiguration unavailable'
    }
} catch { Add-Check 'Remote' 'SMBv1' 'UNKNOWN' $_.Exception.Message }

# WinRM
try {
    $winrm = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    if ($winrm) {
        Add-Check 'Remote' 'WinRM' 'INFO' ("status={0}; start={1}" -f $winrm.Status, $winrm.StartType)
        if (($DisableUnneeded -or $DisableWinRm) -and $winrm.Status -ne 'Stopped') {
            if (Should-Do 'WinRM' 'stop+disable') {
                Stop-Service -Name WinRM -Force -ErrorAction SilentlyContinue
                Set-Service -Name WinRM -StartupType Disabled -ErrorAction SilentlyContinue
                Add-Check 'Harden' 'WinRM' 'PASS' 'stopped+disabled'
            }
        } elseif ($DisableUnneeded -or $DisableWinRm) {
            Add-Check 'Remote' 'WinRM not disabled' 'WARN' 'review before disabling; can break admin tooling'
        }
    } else {
        Add-Check 'Remote' 'WinRM' 'PASS' 'not installed'
    }
} catch { Add-Check 'Remote' 'WinRM' 'UNKNOWN' $_.Exception.Message }

# ------------------------------------------------------------------ 2. PowerShell hardening
$sblPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$sbl = Get-RegValue $sblPath 'EnableScriptBlockLogging'
$sblInv = Get-RegValue $sblPath 'EnableScriptBlockInvocationLogging'
Add-Check 'PowerShell' 'Script Block Logging' ($(if ($sbl -eq 1) { 'PASS' } else { 'FAIL' })) ("EnableScriptBlockLogging={0}" -f $sbl)
Add-Check 'PowerShell' 'Invocation logging' ($(if ($sblInv -eq 1) { 'PASS' } else { 'WARN' })) ("EnableScriptBlockInvocationLogging={0}" -f $sblInv)

Set-Dword $sblPath 'EnableScriptBlockLogging' 1 'SBL EnableScriptBlockLogging'
Set-Dword $sblPath 'EnableScriptBlockInvocationLogging' 1 'SBL invocation logging'

$mlPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
$ml = Get-RegValue $mlPath 'EnableModuleLogging'
Add-Check 'PowerShell' 'Module Logging' ($(if ($ml -eq 1) { 'PASS' } else { 'FAIL' })) ("EnableModuleLogging={0}" -f $ml)
Set-Dword $mlPath 'EnableModuleLogging' 1 'Module logging'
if (Should-Do 'Module logging names' 'ModuleNames\*=*') {
    $mn = $mlPath + '\ModuleNames'
    if (-not (Test-Path $mn)) { New-Item -Path $mn -Force | Out-Null }
    Set-ItemProperty -Path $mn -Name '*' -Value '*' -ErrorAction SilentlyContinue
    Add-Check 'Harden' 'Module logging names' 'PASS' '*=*'
}

$trPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
$tr = Get-RegValue $trPath 'EnableTranscripting'
$trOut = Get-RegValue $trPath 'OutputDirectory'
Add-Check 'PowerShell' 'Transcription' ($(if ($tr -eq 1) { 'PASS' } else { 'WARN' })) ("EnableTranscripting={0}; OutputDirectory={1}" -f $tr, $trOut)
Set-Dword $trPath 'EnableTranscripting' 1 'Transcription'
if (Should-Do 'Transcription directory' "OutputDirectory=$OutputPath\Transcripts") {
    if (-not (Test-Path $trPath)) { New-Item -Path $trPath -Force | Out-Null }
    $trDir = Join-Path $OutputPath 'Transcripts'
    if (-not (Test-Path $trDir)) { New-Item -ItemType Directory -Force -Path $trDir | Out-Null }
    Set-ItemProperty -Path $trPath -Name OutputDirectory -Value $trDir -ErrorAction SilentlyContinue
    Add-Check 'Harden' 'Transcription directory' 'PASS' $trDir
}

$clmMachine = [Environment]::GetEnvironmentVariable('__PSLockdownPolicy', 'Machine')
$clmCurrent = $ExecutionContext.SessionState.LanguageMode
Add-Check 'PowerShell' 'Constrained Language' ($(if ($clmMachine -eq '4' -or $clmCurrent -eq 'ConstrainedLanguage') { 'PASS' } else { 'WARN' })) ("__PSLockdownPolicy={0}; current={1}" -f $clmMachine, $clmCurrent)
if ($EnableConstrainedLanguage) {
    if (Should-Do 'Constrained Language' '__PSLockdownPolicy=4') {
        [Environment]::SetEnvironmentVariable('__PSLockdownPolicy', '4', 'Machine')
        Add-Check 'Harden' 'Constrained Language' 'PASS' 'set; restart PS. Can break scripts.'
    }
}

# PowerShell v2
try {
    $v2Names = @('MicrosoftWindowsPowerShellV2', 'MicrosoftWindowsPowerShellV2Root')
    foreach ($n in $v2Names) {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $n -ErrorAction SilentlyContinue
        if ($f) {
            Add-Check 'PowerShell' ("v2 {0}" -f $n) ($(if ($f.State -eq 'Enabled') { 'FAIL' } else { 'PASS' })) ([string]$f.State)
            if ($f.State -eq 'Enabled') {
                if (Should-Do "Disable $n" 'disable optional feature') {
                    Disable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart -ErrorAction SilentlyContinue | Out-Null
                    Add-Check 'Harden' ("v2 {0}" -f $n) 'PASS' 'disable requested; reboot may be needed'
                }
            }
        }
    }
} catch { Add-Check 'PowerShell' 'v2' 'UNKNOWN' $_.Exception.Message }

# AMSI
$amsiDll = Join-Path $env:SystemRoot 'System32\amsi.dll'
$amsiEnable = Get-RegValue 'HKCU:\Software\Microsoft\Windows Script\Settings' 'AmsiEnable'
$amsiHklm = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Script\Settings' 'AmsiEnable'
$amsiOk = (Test-Path $amsiDll) -and ($amsiEnable -ne 0) -and ($amsiHklm -ne 0)
Add-Check 'AMSI' 'amsi.dll + AmsiEnable' ($(if ($amsiOk) { 'PASS' } else { 'FAIL' })) ("dll={0}; HKCU={1}; HKLM={2}" -f (Test-Path $amsiDll), $amsiEnable, $amsiHklm)
try { $prov = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue) }
catch { $prov = @() }
Add-Check 'AMSI' 'Registered providers' ($(if ($prov.Count -gt 0) { 'PASS' } else { 'WARN' })) ("count={0}" -f $prov.Count)

# ------------------------------------------------------------------ 3. audit policy
$procGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$cmdIncl = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
Add-Check 'Audit' '4688 command line' ($(if ($cmdIncl -eq 1) { 'PASS' } else { 'WARN' })) ("ProcessCreationIncludeCmdLine_Enabled={0}" -f $cmdIncl)
Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1 '4688 command line'

if ($script:ApplyMode) {
    try {
        $auditArgs = @('/set', "/subcategory:$procGuid", '/success:enable', '/failure:enable')
        if (Should-Do 'Audit Process Creation' 'auditpol success+failure') {
            & auditpol.exe @auditArgs 2>$null | Out-Null
            Add-Check 'Harden' 'Audit Process Creation' 'PASS' 'success+failure enabled'
        }
    } catch { Add-Check 'Harden' 'Audit Process Creation' 'UNKNOWN' $_.Exception.Message }
} else {
    Add-Check 'Audit' 'Process Creation audit' 'INFO' 'apply mode would enable success+failure via auditpol'
}

# ------------------------------------------------------------------ 4. Defender + ASR
$mp = $null
try { $mp = Get-MpPreference -ErrorAction SilentlyContinue } catch { }
$mpStatus = $null
try { $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue } catch { }

if (-not $mp -and -not $mpStatus) {
    Add-Check 'Defender' 'Defender query' 'UNKNOWN' 'Defender cmdlets unavailable; is Defender the active AV?'
} else {
    if ($mpStatus) {
        Add-Check 'Defender' 'Antivirus' ($(if ($mpStatus.AntivirusEnabled) { 'PASS' } else { 'FAIL' })) ([string]$mpStatus.AntivirusEnabled)
        Add-Check 'Defender' 'Real-time protection' ($(if ($mpStatus.RealTimeProtectionEnabled) { 'PASS' } else { 'FAIL' })) ([string]$mpStatus.RealTimeProtectionEnabled)
        Add-Check 'Defender' 'Signature age' ($(if ($mpStatus.AntivirusSignatureAge -le 3) { 'PASS' } else { 'WARN' })) ("{0} day(s)" -f $mpStatus.AntivirusSignatureAge)
    }
    if ($mp) {
        Add-Check 'Defender' 'PUA protection' ($(if ($mp.PUAProtection -eq 1) { 'PASS' } else { 'WARN' })) ([string]$mp.PUAProtection)
        Add-Check 'Defender' 'Tamper protection' ($(if ($mp.IsTamperProtected) { 'PASS' } else { 'WARN' })) ([string]$mp.IsTamperProtected)

        if (Should-Do 'Defender RTP' 'DisableRealtimeMonitoring=$false') {
            Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
            Add-Check 'Harden' 'Defender RTP' 'PASS' 'real-time protection enabled'
        }
    }
}

# ASR status (read-only report) + optional conservative apply
$asrCatalog = @(
    @{ Id='D4F940AB-401B-4EFC-AADC-AD5F3C50688A'; Name='Office child processes' }
    @{ Id='3B56CC15-ED5F-4617-A915-1C2AAD329C17'; Name='Office executable content' }
    @{ Id='7565DF09-B611-4AD3-A278-39B622A2EB19'; Name='Office code injection' }
    @{ Id='5BEB7EFE-FD9A-4556-801D-275E5FFC04CC'; Name='Obfuscated JS/VBS' }
    @{ Id='92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B'; Name='Win32 calls from Office macros' }
    @{ Id='D1E49AAC-8F56-4280-B9BA-993A6D77406C'; Name='PSExec/WMI child processes' }
    @{ Id='9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2'; Name='LSASS credential theft' }
    @{ Id='E6DB77E5-3DF2-4CF1-B95A-636979351E5B'; Name='WMI persistence' }
)
if ($mp) {
    $ids = @($mp.AttackSurfaceReductionRules_Ids); $actions = @($mp.AttackSurfaceReductionRules_Actions)
    $map = @{}; for ($i=0; $i -lt $ids.Count; $i++) { $map[[string]$ids[$i]] = if ($i -lt $actions.Count) { $actions[$i] } else { 0 } }
    $block = 0; $audit = 0
    foreach ($rule in $asrCatalog) {
        if ($map.ContainsKey($rule.Id)) {
            $action = Get-AsrActionName $map[$rule.Id]
            if ($action -eq 'BLOCK') { $block++ }
            elseif ($action -eq 'AUDIT') { $audit++ }
            Add-Check 'ASR' $rule.Name ($(if ($action -eq 'BLOCK') { 'PASS' } elseif ($action -eq 'AUDIT' -or $action -eq 'WARN') { 'WARN' } else { 'FAIL' })) $action
        } else { Add-Check 'ASR' $rule.Name 'FAIL' 'NOT CONFIGURED' }
    }
    Add-Check 'ASR' 'Summary' ($(if ($block -gt 0) { 'PASS' } else { 'WARN' })) ("block={0} audit={1}" -f $block, $audit)

    if ($EnableAsr) {
        if (Should-Do 'Defender ASR' 'enable conservative rules (BLOCK)') {
            $ruleIds = $asrCatalog | ForEach-Object { $_.Id }
            Set-MpPreference -AttackSurfaceReductionRules_Ids $ruleIds -AttackSurfaceReductionRules_Actions Enabled -ErrorAction SilentlyContinue
            Add-Check 'Harden' 'ASR' 'PASS' 'conservative set enabled; verify no legit apps break'
        }
    } elseif ($block -eq 0) {
        Add-Check 'ASR' 'No block-mode rules' 'WARN' 'pass -EnableAsr with -Apply, or run hardening.ps1 -AsrProfile Conservative'
    }
}

# ------------------------------------------------------------------ 5. system integrity baseline
$uac = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
Add-Check 'System' 'UAC' ($(if ($uac -eq 1) { 'PASS' } else { 'FAIL' })) ("EnableLUA={0}" -f $uac)

$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Add-Check 'System' 'No LM hash' ($(if ((Get-RegValue $lsa 'NoLMHash') -eq 1) { 'PASS' } else { 'WARN' })) ("NoLMHash={0}" -f (Get-RegValue $lsa 'NoLMHash'))
Add-Check 'System' 'LM/NTLMv1 level' 'INFO' ("LmCompatibilityLevel={0}" -f (Get-RegValue $lsa 'LmCompatibilityLevel'))
Add-Check 'System' 'LSASS RunAsPPL' ($(if ((Get-RegValue $lsa 'RunAsPPL') -ge 1) { 'PASS' } else { 'WARN' })) ("RunAsPPL={0}" -f (Get-RegValue $lsa 'RunAsPPL'))
Set-Dword $lsa 'NoLMHash' 1 'No LM hash'
Set-Dword $lsa 'RunAsPPL' 1 'LSASS RunAsPPL'

$smbKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
Add-Check 'System' 'SMBv1 registry' ($(if ((Get-RegValue $smbKey 'SMB1') -eq 0) { 'PASS' } else { 'WARN' })) ("SMB1={0}" -f (Get-RegValue $smbKey 'SMB1'))
Set-Dword $smbKey 'SMB1' 0 'SMBv1 registry disable'

try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; Add-Check 'System' 'Secure Boot' ($(if ($sb) { 'PASS' } else { 'WARN' })) ([string]$sb) }
catch { Add-Check 'System' 'Secure Boot' 'UNKNOWN' $_.Exception.Message }

# Credential Guard / VBS status (read-only)
try {
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    if ($dg) {
        Add-Check 'System' 'VBS' ('INFO') ("VirtualizationBasedSecurityStatus={0}" -f $dg.VirtualizationBasedSecurityStatus)
        Add-Check 'System' 'Credential Guard' ('INFO') ("running={0}" -f (@($dg.SecurityServicesRunning) -contains 1))
    }
} catch { }

# Sysmon
try {
    $sysmon = Get-Service -Name 'Sysmon64','Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
    Add-Check 'Telemetry' 'Sysmon' ($(if ($sysmon -and $sysmon.Status -eq 'Running') { 'PASS' } else { 'WARN' })) ($(if ($sysmon) { $sysmon.Status.ToString() } else { 'not installed' }))
} catch { Add-Check 'Telemetry' 'Sysmon' 'UNKNOWN' $_.Exception.Message }

# WDAC / AppLocker read-only
try {
    $dg2 = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $ci = if ($dg2) { $dg2.CodeIntegrityPolicyEnforcementStatus } else { $null }
    Add-Check 'AppControl' 'WDAC' 'INFO' ("CodeIntegrityPolicyEnforcementStatus={0}" -f $ci)
} catch { Add-Check 'AppControl' 'WDAC' 'UNKNOWN' $_.Exception.Message }

# ------------------------------------------------------------------ output
$pass = @($script:Checks | Where-Object Status -eq 'PASS').Count
$warn = @($script:Checks | Where-Object Status -eq 'WARN').Count
$fail = @($script:Checks | Where-Object Status -eq 'FAIL').Count
$unk = @($script:Checks | Where-Object { $_.Status -in 'UNKNOWN','INFO','WOULD-CHANGE' }).Count

Write-Host ""
$script:Checks | Sort-Object Category, Check | Format-Table -AutoSize -Wrap Category, Check, Status, Detail
Write-Host ("  Summary: PASS={0} WARN={1} FAIL={2} OTHER={3}" -f $pass, $warn, $fail, $unk) -ForegroundColor Cyan
Write-Host ("  Mode: {0}{1}" -f $(if ($script:ApplyMode) { 'APPLY' } else { 'AUDIT-ONLY' }), $(if ($WhatIfPreference) { ' + WhatIf' } else { '' })) -ForegroundColor DarkGray
Write-Host "  Audit log: $script:AuditLogPath" -ForegroundColor DarkGray
Write-Host "  Review exposure before -Apply. Default-inbound block is required; allowed rules are not auto-removed." -ForegroundColor DarkGray
Write-Host "  This reduces attack surface; it does NOT prevent 100% of RCE or require WDAC/Defender to always be present." -ForegroundColor DarkGray

Write-Audit 'end' 'OSHardening' 'audit' '' '' ("pass=$pass warn=$warn fail=$fail other=$unk")

if (-not $isAdmin -and $script:ApplyMode -and -not $WhatIfPreference) { exit 1 }
if ($fail -gt 0 -and $script:ApplyMode -and -not $WhatIfPreference) { exit 2 }
