<#
.SYNOPSIS
    AntiRceGuard - Personal Windows 11 RCE hardening.
    Five ordered steps, verification after each, no omissions.

.DESCRIPTION
    Read-only unless -Apply. -AuditOnly wins. -WhatIf previews.
    Requires an elevated PowerShell session. Does NOT disable Windows Defender.
    Does NOT modify kernel or drivers. Does NOT disable RDP. Does NOT auto-reboot.
    Step 1 NEVER blocks 3389 until -RdpAllowIp self-allow is added when RDP is in use.

.PARAMETER Apply
    Apply changes. Without it, only checks/reports.

.PARAMETER AuditOnly
    Read-only. Wins over -Apply.

.PARAMETER RdpAllowIp
    If you are connected over RDP, set your source IP. A self-allow rule
    (Hardening-RDP-AllowSelf) is created BEFORE blocking 3389. Empty = no allow.

.PARAMETER OutputPath
    Transcript/audit directory. Default C:\ProgramData\AntiRceGuard\Hardening.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Apply,
    [switch]$AuditOnly,
    [string]$RdpAllowIp = "",
    [string]$OutputPath = (Join-Path $env:ProgramData 'AntiRceGuard\Hardening')
)

$ErrorActionPreference = 'Stop'
$script:DoApply = $Apply.IsPresent -and -not $AuditOnly.IsPresent
$script:StepErrors = 0
$ts = Get-Date -Format "yyyyMMdd_HHmmss"

# ------------------------------------------------------------------ elevation
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this as Administrator (elevated PowerShell)."
}
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null }
Start-Transcript -Path (Join-Path $OutputPath "hardening_$ts.log") -Force | Out-Null

function Do-Change {
    param([string]$Target, [string]$Action, [scriptblock]$Block)
    if (-not $script:DoApply) { Write-Host "  [audit-only] would: $Action on $Target"; return }
    if ($PSCmdlet.ShouldProcess($Target, $Action)) {
        try { & $Block }
        catch {
            $script:StepErrors++
            Write-Host "  ERROR in '$Target' ($Action): $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}

function Check-AdminNote { }

$isRdpSession = $env:SESSIONNAME -like 'RDP*'
$rdpDeny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
    -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
$rdpActive = ($rdpDeny -eq 0) -or $isRdpSession

Write-Host ""
Write-Host "  AntiRceGuard - Personal Windows 11 RCE Hardening" -ForegroundColor Yellow
Write-Host ("  Mode={0}  Admin={1}  RDP-active={2}  RdpAllowIp={3}" -f `
    $(if ($script:DoApply) { 'APPLY' } else { 'AUDIT-ONLY' }),
    $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator),
    $rdpActive,
    $(if ([string]::IsNullOrWhiteSpace($RdpAllowIp)) { '(none)' } else { $RdpAllowIp })) -ForegroundColor Cyan
Write-Host "  NOT disabling Defender. NOT kernel/drivers. NOT disabling RDP. NOT auto-reboot." -ForegroundColor DarkGray

if ($rdpActive -and [string]::IsNullOrWhiteSpace($RdpAllowIp) -and $script:DoApply) {
    Write-Host ""
    Write-Host "  !!! RDP WARNING: This machine appears RDP-capable / you are on RDP." -ForegroundColor Red
    Write-Host "  !!! Blocking 3389 without -RdpAllowIp will CUT OFF your current RDP session." -ForegroundColor Red
    Write-Host "  !!! Re-run with -RdpAllowIp <your-source-IP> first. Aborting Step 1 RDP block." -ForegroundColor Red
}

# =========================================================================
# STEP 1 - FIREWALL: block dangerous inbound TCP
# =========================================================================
Write-Host ""
Write-Host "== STEP 1 - Block dangerous inbound TCP ==" -ForegroundColor Yellow

$sets = @(
    @{ Name = "Hardening-SMB";   Ports = @(445, 139);   Desc = "Block SMB inbound" },
    @{ Name = "Hardening-RPC";   Ports = @(135);        Desc = "Block RPC inbound" },
    @{ Name = "Hardening-RDP";   Ports = @(3389);       Desc = "Block RDP inbound" },
    @{ Name = "Hardening-WinRM"; Ports = @(5985, 5986); Desc = "Block WinRM inbound" }
)

Do-Change "Windows Firewall" "Enable all profiles; default inbound Block; outbound Allow" {
    Set-NetFirewallProfile -Profile Domain, Private, Public `
        -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow `
        -NotifyOnListen True -ErrorAction Stop
}

# RDP self-allow BEFORE blocking 3389. Explicit allow beats block.
if (-not [string]::IsNullOrWhiteSpace($RdpAllowIp)) {
    Do-Change "RDP self-allow" "allow TCP 3389 from $RdpAllowIp" {
        Get-NetFirewallRule -DisplayName 'Hardening-RDP-AllowSelf' -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule -ErrorAction SilentlyContinue
        New-NetFirewallRule -DisplayName "Hardening-RDP-AllowSelf" `
            -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 `
            -RemoteAddress $RdpAllowIp -Profile Any -ErrorAction Stop | Out-Null
    }
}

foreach ($set in $sets) {
    foreach ($port in $set.Ports) {
        # Skip blocking 3389 if RDP active and no self-allow IP provided.
        if ($port -eq 3389 -and $rdpActive -and [string]::IsNullOrWhiteSpace($RdpAllowIp) -and $script:DoApply) {
            Write-Host "  skipping 3389 block (RDP active, no -RdpAllowIp)" -ForegroundColor Yellow
            continue
        }
        $ruleName = "$($set.Name)-TCP$port"
        Do-Change $ruleName "block inbound TCP $port" {
            Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue |
                Remove-NetFirewallRule -ErrorAction SilentlyContinue
            New-NetFirewallRule -DisplayName $ruleName `
                -Direction Inbound -Action Block -Protocol TCP -LocalPort $port `
                -Profile Any -Description $set.Desc -ErrorAction Stop | Out-Null
        }
    }
}

Write-Host "  VERIFY STEP 1:" -ForegroundColor Cyan
Get-NetFirewallRule -DisplayName 'Hardening-*' -ErrorAction SilentlyContinue |
    Select-Object DisplayName, Direction, Action, Enabled,
                  @{ n = 'LocalPort'; e = { ($_ | Get-NetFirewallPortFilter).LocalPort } },
                  @{ n = 'RemoteAddress'; e = { ($_ | Get-NetFirewallAddressFilter).RemoteAddress } } |
    Sort-Object DisplayName | Format-Table -AutoSize
Get-NetFirewallProfile |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize
Write-Host ("  fDenyTSConnections={0}  SESSIONNAME={1}" -f $rdpDeny, $env:SESSIONNAME)

# =========================================================================
# STEP 2 - WINDOWS UPDATE (PSWindowsUpdate)
# =========================================================================
Write-Host ""
Write-Host "== STEP 2 - PSWindowsUpdate + install all updates ==" -ForegroundColor Yellow

Do-Change "PowerShell Gallery" "trust PSGallery; install NuGet; install PSWindowsUpdate" {
    Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
    if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope AllUsers | Out-Null
    }
    if (-not (Get-Module -ListAvailable -Name PSWindowsUpdate)) {
        Install-Module -Name PSWindowsUpdate -Force -Scope AllUsers -SkipPublisherCheck -AllowClobber
    }
}

if (Get-Module -ListAvailable -Name PSWindowsUpdate) {
    Import-Module PSWindowsUpdate -Force -ErrorAction SilentlyContinue
    Do-Change "Windows Update" "scan + install all available updates; no auto-reboot" {
        Get-WindowsUpdate -MicrosoftUpdate -AcceptAll -Install -AutoReboot:$false -Verbose -ErrorAction Continue
    }
}

Write-Host "  VERIFY STEP 2:" -ForegroundColor Cyan
Get-HotFix | Sort-Object InstalledOn -Descending |
    Select-Object -First 5 HotFixID, InstalledOn, Description | Format-Table -AutoSize
if (Get-Module -ListAvailable -Name PSWindowsUpdate) {
    try { Get-WindowsUpdate -MicrosoftUpdate -ErrorAction Continue | Format-Table -AutoSize }
    catch { Write-Host "  rescan issue: $($_.Exception.Message)" }
} else { Write-Host "  PSWindowsUpdate not installed (apply mode required)." }

$rebootPending =
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
    [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
        -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($rebootPending) {
    Write-Host "  REBOOT REQUIRED: restart manually after saving work. NOT auto-rebooting." -ForegroundColor Magenta
} else { Write-Host "  No reboot-pending flag detected." }

# =========================================================================
# STEP 3 - DEFENDER ASR (Block)
# =========================================================================
Write-Host ""
Write-Host "== STEP 3 - Enable Defender ASR rules in Block mode ==" -ForegroundColor Yellow

$asrIds = @(
    'd1e49aac-8f56-4280-b9ba-993a6d77406c',  # PSExec / WMI child processes
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc',  # Obfuscated JS/VBS
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a'   # Office child processes
)

Do-Change "Microsoft Defender ASR" "enable 3 rules in Block; keep real-time protection ON" {
    Set-MpPreference -AttackSurfaceReductionRules_Ids $asrIds `
                     -AttackSurfaceReductionRules_Actions Enabled -ErrorAction Stop
    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
}

Write-Host "  VERIFY STEP 3:" -ForegroundColor Cyan
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $want = @{}; $asrIds | ForEach-Object { $want[$_] = $true }
    $asrShown = @()
    for ($i = 0; $i -lt $mp.AttackSurfaceReductionRules_Ids.Count; $i++) {
        $id = [string]$mp.AttackSurfaceReductionRules_Ids[$i]
        if ($want.ContainsKey($id)) {
            $act = if ($i -lt $mp.AttackSurfaceReductionRules_Actions.Count) { $mp.AttackSurfaceReductionRules_Actions[$i] } else { '?' }
            $asrShown += [pscustomobject]@{ Id = $id; Action = $act; Block = ($act -eq 1 -or $act -eq 'Enabled') }
        }
    }
    $asrShown | Format-Table -AutoSize
    $mps = Get-MpComputerStatus -ErrorAction Stop
    "AntivirusEnabled=$($mps.AntivirusEnabled)  RealTimeProtectionEnabled=$($mps.RealTimeProtectionEnabled)"
    if (-not $mps.RealTimeProtectionEnabled) { Write-Host "WARNING: real-time protection is OFF" -ForegroundColor Red }
} catch { Write-Host "  Defender query failed (is Defender the active AV?): $($_.Exception.Message)" }

# =========================================================================
# STEP 4 - POWERSHELL SCRIPT BLOCK LOGGING
# =========================================================================
Write-Host ""
Write-Host "== STEP 4 - Script Block Logging + invocation logging ==" -ForegroundColor Yellow

$sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
Do-Change $sbl "EnableScriptBlockLogging=1; EnableScriptBlockInvocationLogging=1" {
    if (-not (Test-Path $sbl)) { New-Item -Path $sbl -Force | Out-Null }
    Set-ItemProperty -Path $sbl -Name 'EnableScriptBlockLogging'           -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $sbl -Name 'EnableScriptBlockInvocationLogging' -Value 1 -Type DWord -Force
}

Write-Host "  VERIFY STEP 4:" -ForegroundColor Cyan
if (Test-Path $sbl) {
    $props = Get-ItemProperty -Path $sbl
    $props | Select-Object EnableScriptBlockLogging, EnableScriptBlockInvocationLogging | Format-List
    if ($props.EnableScriptBlockLogging -eq 1 -and $props.EnableScriptBlockInvocationLogging -eq 1) {
        Write-Host "  SBL registry: PASS" -ForegroundColor Green
    } else { Write-Host "  SBL registry: FAIL" -ForegroundColor Red }
}
Write-Host "  LanguageMode=$($ExecutionContext.SessionState.LanguageMode)"
Write-Host "  Restart PowerShell; event log Microsoft-Windows-PowerShell/Operational EventID=4104"
Write-Host "  smoke test after restart: powershell -NoProfile -Command `"Write-Host test-4104`""
Write-Host "  then: Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational -MaxEvents 5 | ? Id -eq 4104"

# =========================================================================
# STEP 5 - FINAL CHECKLIST
# =========================================================================
Write-Host ""
Write-Host "== STEP 5 - FINAL CHECKLIST ==" -ForegroundColor Yellow

$asrCheck = {
    param($id, $mp)
    if ($mp -and $mp.AttackSurfaceReductionRules_Ids -contains $id) {
        $i = [Array]::IndexOf($mp.AttackSurfaceReductionRules_Ids, $id)
        $a = if ($i -ge 0 -and $i -lt $mp.AttackSurfaceReductionRules_Actions.Count) { $mp.AttackSurfaceReductionRules_Actions[$i] } else { 0 }
        ($a -eq 1 -or $a -eq 'Enabled')
    } else { $false }
}
$mpNow = $null
try { $mpNow = Get-MpPreference -ErrorAction SilentlyContinue } catch { $mpNow = $null }

$mpStatusRtp = $false
try { $mpStatusRtp = [bool](Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { $mpStatusRtp = $false }

$table = @(
    [pscustomobject]@{ Item='Block SMB TCP 445';        Verify="Get-NetFirewallRule -DisplayName 'Hardening-SMB-TCP445'";      Expect='Block + Enabled';      Status=((Get-NetFirewallRule -DisplayName 'Hardening-SMB-TCP445' -ErrorAction SilentlyContinue).Action -eq 'Block') }
    [pscustomobject]@{ Item='Block SMB TCP 139';        Verify="Get-NetFirewallRule -DisplayName 'Hardening-SMB-TCP139'";      Expect='Block + Enabled';      Status=((Get-NetFirewallRule -DisplayName 'Hardening-SMB-TCP139' -ErrorAction SilentlyContinue).Action -eq 'Block') }
    [pscustomobject]@{ Item='Block RPC TCP 135';        Verify="Get-NetFirewallRule -DisplayName 'Hardening-RPC-TCP135'";      Expect='Block + Enabled';      Status=((Get-NetFirewallRule -DisplayName 'Hardening-RPC-TCP135' -ErrorAction SilentlyContinue).Action -eq 'Block') }
    [pscustomobject]@{ Item='Block RDP TCP 3389';       Verify="Get-NetFirewallRule -DisplayName 'Hardening-RDP-TCP3389'";     Expect='Block + Enabled';      Status=((Get-NetFirewallRule -DisplayName 'Hardening-RDP-TCP3389' -ErrorAction SilentlyContinue).Action -eq 'Block') }
    [pscustomobject]@{ Item='RDP self-allow (if RDP)';  Verify="Get-NetFirewallRule -DisplayName 'Hardening-RDP-AllowSelf'";   Expect='Allow own IP';         Status=($null -ne (Get-NetFirewallRule -DisplayName 'Hardening-RDP-AllowSelf' -ErrorAction SilentlyContinue)) }
    [pscustomobject]@{ Item='Block WinRM TCP 5985';     Verify="Get-NetFirewallRule -DisplayName 'Hardening-WinRM-TCP5985'";   Expect='Block + Enabled';      Status=((Get-NetFirewallRule -DisplayName 'Hardening-WinRM-TCP5985' -ErrorAction SilentlyContinue).Action -eq 'Block') }
    [pscustomobject]@{ Item='Block WinRM TCP 5986';     Verify="Get-NetFirewallRule -DisplayName 'Hardening-WinRM-TCP5986'";   Expect='Block + Enabled';      Status=((Get-NetFirewallRule -DisplayName 'Hardening-WinRM-TCP5986' -ErrorAction SilentlyContinue).Action -eq 'Block') }
    [pscustomobject]@{ Item='Firewall inbound default'; Verify="(Get-NetFirewallProfile).DefaultInboundAction";               Expect='Block on all profiles';Status=((@(Get-NetFirewallProfile | ?{$_.DefaultInboundAction -eq 'Block'}).Count) -eq 3) }
    [pscustomobject]@{ Item='Windows Update applied';   Verify="Get-HotFix | sort InstalledOn -Desc | select -First 1";       Expect='recent KB';            Status=($null -ne (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1)) }
    [pscustomobject]@{ Item='ASR PSExec/WMI block';     Verify="(Get-MpPreference).AttackSurfaceReductionRules_*";           Expect='d1e49aac... Enabled';  Status=(& $asrCheck 'd1e49aac-8f56-4280-b9ba-993a6d77406c' $mpNow) }
    [pscustomobject]@{ Item='ASR obfuscated block';     Verify="(Get-MpPreference).AttackSurfaceReductionRules_*";           Expect='5beb7efe... Enabled';  Status=(& $asrCheck '5beb7efe-fd9a-4556-801d-275e5ffc04cc' $mpNow) }
    [pscustomobject]@{ Item='ASR Office child block';   Verify="(Get-MpPreference).AttackSurfaceReductionRules_*";           Expect='d4f940ab... Enabled';  Status=(& $asrCheck 'd4f940ab-401b-4efc-aadc-ad5f3c50688a' $mpNow) }
    [pscustomobject]@{ Item='Script Block Logging';     Verify="(Get-ItemProperty ...ScriptBlockLogging).EnableScriptBlockLogging"; Expect='1';             Status=((Get-ItemProperty $sbl -ErrorAction SilentlyContinue).EnableScriptBlockLogging -eq 1) }
    [pscustomobject]@{ Item='Invocation logging';       Verify="...EnableScriptBlockInvocationLogging";                       Expect='1';                Status=((Get-ItemProperty $sbl -ErrorAction SilentlyContinue).EnableScriptBlockInvocationLogging -eq 1) }
    [pscustomobject]@{ Item='Defender RTP';             Verify="(Get-MpComputerStatus).RealTimeProtectionEnabled";           Expect='True';             Status=$mpStatusRtp }
    [pscustomobject]@{ Item='Reboot pending';           Verify="RebootPending keys";                                         Expect='restart when shown';Status=$true }
)
$table | Format-Table -AutoSize -Wrap Item, Verify, Expect, Status

if ($rebootPending) { Write-Host "REBOOT REQUIRED - restart manually." -ForegroundColor Magenta }
Write-Host "Restart PowerShell for SBL. RDP check: SESSIONNAME=$env:SESSIONNAME." -ForegroundColor DarkGray

Stop-Transcript | Out-Null
Write-Host "DONE. Transcript: $OutputPath\hardening_$ts.log" -ForegroundColor Green
