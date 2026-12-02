<#
.SYNOPSIS
    Windows hardening for PowerShell visibility and ASR prevention.

.DESCRIPTION
    Applies the OS-level controls a userland monitor cannot provide by itself:
    Script Block Logging, Module Logging, Transcription, PowerShell v2 removal,
    and a conservative set of Defender ASR rules.

    Run from an elevated PowerShell. Use -WhatIf to preview, -Rollback to undo.

.NOTES
    This reduces attack surface. It does not guarantee prevention.
    Test on a lab machine before production.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Rollback,
    [switch]$EnableConstrainedLanguage,
    [switch]$SkipPowerShellV2,
    [ValidateSet('Conservative', 'Extended', 'Audit', 'None')]
    [string]$AsrProfile = 'Conservative'
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $WhatIfPreference -and -not $isAdmin) {
    throw "Run this from an elevated PowerShell session."
}

function Set-RegDword {
    param($Path, $Name, $Value)
    if (-not (Test-Path $Path)) {
        if ($PSCmdlet.ShouldProcess($Path, 'Create registry key')) {
            New-Item -Path $Path -Force | Out-Null
        }
    }
    if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set to $Value")) {
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    }
}

function Set-RegString {
    param($Path, $Name, $Value)
    if (-not (Test-Path $Path)) {
        if ($PSCmdlet.ShouldProcess($Path, 'Create registry key')) {
            New-Item -Path $Path -Force | Out-Null
        }
    }
    if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set to $Value")) {
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
    }
}

$sbPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$mlPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
$mnPath   = Join-Path $mlPath 'ModuleNames'
$trPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
# Conservative rules are widely compatible. Extended adds rules that can break
# older line-of-business apps, so test them in Audit first.
$asrCore = @(
    @{ Id = 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A'; Name = 'Office child processes' }
    @{ Id = '3B56CC15-ED5F-4617-A915-1C2AAD329C17'; Name = 'Office executable content' }
    @{ Id = '7565DF09-B611-4AD3-A278-39B622A2EB19'; Name = 'Office code injection' }
    @{ Id = '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC'; Name = 'Obfuscated JS/VBS' }
    @{ Id = '92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B'; Name = 'Win32 calls from Office macros' }
    @{ Id = 'D1E49AAC-8F56-4280-B9BA-993A6D77406C'; Name = 'PSExec / WMI child processes' }
)
$asrExtended = @(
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
$asrAll = @($asrCore + $asrExtended)
switch ($AsrProfile) {
    'Conservative' { $asrSelected = $asrCore }
    'Extended'     { $asrSelected = $asrAll }
    'Audit'        { $asrSelected = $asrAll }
    'None'         { $asrSelected = @() }
}
$asrAction = if ($AsrProfile -eq 'Audit') { 'AuditMode' } else { 'Enabled' }

if ($Rollback) {
    Write-Host "== Rollback ==" -ForegroundColor Yellow

    foreach ($path in @($sbPath, $mlPath, $trPath)) {
        if (Test-Path $path) {
            if ($PSCmdlet.ShouldProcess($path, 'Remove policy key')) {
                Remove-Item -Path $path -Recurse -Force
            }
        }
    }

    if ($PSCmdlet.ShouldProcess('__PSLockdownPolicy', 'Remove machine variable')) {
        [Environment]::SetEnvironmentVariable('__PSLockdownPolicy', $null, 'Machine')
    }

    try {
        $ids = $asrAll | ForEach-Object { $_.Id }
        if ($PSCmdlet.ShouldProcess('Defender ASR', 'Disable selected rules')) {
            Set-MpPreference -AttackSurfaceReductionRules_Ids $ids `
                             -AttackSurfaceReductionRules_Actions Disabled -ErrorAction Stop
        }
        Write-Host "  ASR rules disabled." -ForegroundColor DarkGray
    } catch {
        Write-Host "  ASR rollback skipped: $($_.Exception.Message)" -ForegroundColor DarkGray
    }

    Write-Host "  Done. Restart PowerShell sessions for registry changes to apply." -ForegroundColor Green
    return
}

Write-Host "== Applying hardening ==" -ForegroundColor Cyan

# Visibility: Script Block Logging (feeds Event ID 4104 to AntiRceGuard).
Set-RegDword $sbPath 'EnableScriptBlockLogging' 1
Set-RegDword $sbPath 'EnableScriptBlockInvocationLogging' 1
Write-Host "  Script Block Logging: on" -ForegroundColor DarkGray

# Module Logging captures the full command text of loaded modules.
Set-RegDword $mlPath 'EnableModuleLogging' 1
if (-not (Test-Path $mnPath)) {
    if ($PSCmdlet.ShouldProcess($mnPath, 'Create key')) {
        New-Item -Path $mnPath -Force | Out-Null
    }
}
if ($PSCmdlet.ShouldProcess($mnPath, 'Log all modules')) {
    New-ItemProperty -Path $mnPath -Name '*' -Value '*' -PropertyType String -Force | Out-Null
}
Write-Host "  Module Logging: on (all modules)" -ForegroundColor DarkGray

# Transcription gives a separate on-disk record of sessions.
Set-RegDword $trPath 'EnableTranscripting' 1
Set-RegDword $trPath 'EnableInvocationHeader' 1
Set-RegString $trPath 'OutputDirectory' 'C:\Windows\Logs\PowerShellTranscripts'
Write-Host "  Transcription: on" -ForegroundColor DarkGray

# PowerShell v2 has no script block logging and is frequently abused.
if (-not $SkipPowerShellV2) {
    try {
        # The DISM module auto-imports on first use and floods -WhatIf output with
        # "Set Alias" lines. Read-only query, so preview it without the noise.
        $savedWhatIf = $WhatIfPreference
        $WhatIfPreference = $false
        try {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -ErrorAction Stop
        } finally {
            $WhatIfPreference = $savedWhatIf
        }
        if ($feature.State -eq 'Enabled') {
            if ($PSCmdlet.ShouldProcess('PowerShell v2', 'Disable optional feature')) {
                Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -NoRestart | Out-Null
                Write-Host "  PowerShell v2: disabled (restart may be required)" -ForegroundColor DarkGray
            }
        } else {
            Write-Host "  PowerShell v2: already disabled" -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "  PowerShell v2 check skipped: $($_.Exception.Message)" -ForegroundColor DarkGray
    }
}

# Constrained Language Mode is opt-in because it can break legacy scripts.
if ($EnableConstrainedLanguage) {
    if ($PSCmdlet.ShouldProcess('__PSLockdownPolicy', 'Set to 4 (Constrained Language)')) {
        [Environment]::SetEnvironmentVariable('__PSLockdownPolicy', '4', 'Machine')
        Write-Host "  Constrained Language Mode: on (new sessions only)" -ForegroundColor DarkGray
    }
}

# ASR rules require Microsoft Defender to be the active AV.
if ($AsrProfile -eq 'None') {
    Write-Host "  ASR: skipped (-AsrProfile None)" -ForegroundColor DarkGray
} else {
    if ($AsrProfile -eq 'Extended') {
        Write-Host "  WARNING: Extended ASR can break older applications. Test with -AsrProfile Audit first." -ForegroundColor Yellow
    }
    try {
        $ids = $asrSelected | ForEach-Object { $_.Id }
        if ($PSCmdlet.ShouldProcess('Defender ASR', "Set $AsrProfile profile to $asrAction")) {
            Set-MpPreference -AttackSurfaceReductionRules_Ids $ids `
                             -AttackSurfaceReductionRules_Actions $asrAction -ErrorAction Stop
            foreach ($rule in $asrSelected) {
                Write-Host ("  ASR: {0} = {1}" -f $rule.Name, $asrAction) -ForegroundColor DarkGray
            }
        }
    } catch {
        Write-Host "  ASR skipped: $($_.Exception.Message)" -ForegroundColor DarkGray
    }
}

Write-Host "`n== Verification ==" -ForegroundColor Cyan
Get-ItemProperty $sbPath -ErrorAction SilentlyContinue |
    Select-Object EnableScriptBlockLogging, EnableScriptBlockInvocationLogging |
    Format-List
Get-ItemProperty $mlPath -ErrorAction SilentlyContinue |
    Select-Object EnableModuleLogging | Format-List
Get-ItemProperty $trPath -ErrorAction SilentlyContinue |
    Select-Object EnableTranscripting, OutputDirectory | Format-List
try {
    $p = Get-MpPreference -ErrorAction Stop
    $ids = @($p.AttackSurfaceReductionRules_Ids)
    $actions = @($p.AttackSurfaceReductionRules_Actions)
    $map = @{}
    for ($i = 0; $i -lt $ids.Count; $i++) {
        $map[[string]$ids[$i]] = if ($i -lt $actions.Count) { $actions[$i] } else { 0 }
    }
    foreach ($rule in $asrAll) {
        if ($map.ContainsKey($rule.Id)) {
            Write-Host ("  ASR: {0} = {1}" -f $rule.Name, $map[$rule.Id]) -ForegroundColor DarkGray
        } else {
            Write-Host ("  ASR: {0} = NOT CONFIGURED" -f $rule.Name) -ForegroundColor DarkGray
        }
    }
} catch {
    Write-Host "  Defender preference query unavailable." -ForegroundColor DarkGray
}

Write-Host "`nDone. Reopen PowerShell so the new session picks up the policy." -ForegroundColor Green
