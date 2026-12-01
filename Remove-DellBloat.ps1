<#
.SYNOPSIS
    Removes Dell consumer/support bloatware (SupportAssist, TechHub/Core Services, Digital Delivery,
    Optimizer, Peripheral Manager, Connected Service Delivery, Fusion Service, etc.) and the OEM
    extras Dell preloads (SmartByte, McAfee Store app, CyberLink apps, Mobile Connect) silently.

.DESCRIPTION
    Built for SuperOps (runs as SYSTEM). SuperOps saved script: "Windows - Remove Dell Bloatware"
    (Run as System, timeout 30 min).

    Order of operations:
      1. Stop + disable matching services, kill their processes (breaks update/repair loops)
      2. Remove matching scheduled tasks
      3. Uninstall matching Win32 apps (bundles first, then any leftover hidden MSIs), 3 passes
      4. Remove matching AppX / provisioned AppX packages
      5. Delete leftover folders (in-file setting RemoveLeftovers)
      6. Verify: Win32, AppX, provisioned AppX, services, tasks and folders, independent of the above
    KEPT by default: Dell Command suite (Update/Configure/Monitor), drivers, firmware/BIOS,
    Dell Display Manager, audio (Waves/Realtek), Dell TypeC Status, and Dell Encryption /
    Data Protection / Trusted Device / Security Management (removing those can break encrypted machines).

    SUPEROPS RUNTIME VARIABLE (one; it must be given a value on every run)
      DellModeHere  PREVIEW | REMOVE                               do-nothing value: PREVIEW
                    PREVIEW lists everything REMOVE would stop, uninstall and delete, and changes nothing.
                    REMOVE does it.
                    Blank, never attached, or any other value: REFUSED, exit 2, nothing done.
    Declare it in the SuperOps script editor as DellModeHere (Dropdown PREVIEW/REMOVE).
    Outside SuperOps (elevated):  $env:DELLBLOAT_OPERATION = 'PREVIEW'; .\Remove-DellBloat.ps1

    IN-FILE SETTINGS (edit the value in quotes in the Settings section)
      RemoveLeftovers      Yes   delete leftover program/data folders after uninstall
      RemoveCommandUpdate  No    also remove Dell Command | Update

    Output ends with a RESULT line: PREVIEW, CLEAN, CLEAN-REBOOT-REQUIRED or LEFTOVERS (reboot and re-run).
    Exit 0 = it ran; 2 = refused (mode not set) or not elevated.
    Transcript and per-MSI logs: %ProgramData%\DellCleanup

.NOTES
    1.x        Command-line switches (-ListOnly, -RemoveLeftovers, -RemoveCommandUpdate); exit 0/1/3010.
    2.0.0      2026-12-01 SuperOps runtime variable DellModeHere replaces the switches (SuperOps cannot pass
               parameters). Output via Write-Output so SuperOps captures it. Relaunches 64-bit from a 32-bit
               host. Verification now covers provisioned AppX, services, tasks and folders, and ends with a
               RESULT line. Leftover folders: added ProgramData\Dell\Dell TechHub (the real name;
               "TechHub" alone never existed there), CoreServices.Client, Fusion, MyDell Notification Manager,
               OS Recovery Tool (seen after a REMOVE run on a Dell consumer image).
#>

$ScriptVersion = '2.0.0'

# ============================================================================================
# Settings
# DellModeHere is the one SuperOps runtime variable. SuperOps replaces its placeholder text
# everywhere in the script, so it appears exactly ONCE, below, inside double quotes.
# The other lines are in-file settings: edit the value in quotes.
# ============================================================================================
$RawSettings = [ordered]@{
    Operation           = "$DellModeHere"     # runtime variable: PREVIEW | REMOVE
    RemoveLeftovers     = 'Yes'
    RemoveCommandUpdate = 'No'
}
$TimeoutSeconds = 900                          # per uninstaller
$LogDir         = Join-Path $env:ProgramData 'DellCleanup'
$SettingsWarnings = New-Object System.Collections.Generic.List[string]

# Leftover placeholders from text substitution with an empty value (e.g. "{{RemoveLeftovers}}") count as empty
foreach ($k in @($RawSettings.Keys)) {
    $v = ([string]$RawSettings[$k]).Trim()
    if ($v -match '^\{\{.*\}\}$|^\$') { $v = '' }
    # Fall back to environment (used for the 64-bit relaunch and for running outside SuperOps)
    if (-not $v) { $v = [string][Environment]::GetEnvironmentVariable("DELLBLOAT_$($k.ToUpper())") }
    $RawSettings[$k] = $v.Trim()
}

function ConvertTo-Flag([string]$Name, [bool]$Default) {
    $v = $RawSettings[$Name]
    if (-not $v) { return $Default }
    if ($v -match '^(1|true|yes|y|on|enabled?)$')   { return $true }
    if ($v -match '^(0|false|no|n|off|disabled?)$') { return $false }
    $SettingsWarnings.Add("Unrecognised value '$v' for $Name - using default ($Default)")
    return $Default
}

# The mode must be given. Blank (never attached, or left empty) or anything else is refused: nothing runs.
switch -Regex ($RawSettings.Operation) {
    '^preview$' { $ListOnly = $true }
    '^remove$'  { $ListOnly = $false }
    default {
        Write-Output "Dell bloatware removal v$ScriptVersion on $env:COMPUTERNAME"
        Write-Output "RESULT: REFUSED - runtime variable DellModeHere is '$($RawSettings.Operation)'; it must be PREVIEW or REMOVE. Nothing was done."
        exit 2
    }
}
$RemoveLeftovers     = ConvertTo-Flag 'RemoveLeftovers'     $true
$RemoveCommandUpdate = ConvertTo-Flag 'RemoveCommandUpdate' $false

# --- Relaunch in 64-bit PowerShell: a 32-bit host sees only WOW6432Node and cannot remove provisioned AppX.
# Settings travel to the child through DELLBLOAT_* environment variables.
$Is32On64 = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
if ($Is32On64 -and $PSCommandPath) {
    $ps64 = Join-Path $env:WINDIR 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        foreach ($k in @($RawSettings.Keys)) {
            [Environment]::SetEnvironmentVariable("DELLBLOAT_$($k.ToUpper())", $RawSettings[$k], 'Process')
        }
        & $ps64 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
        exit $LASTEXITCODE
    }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Output 'RESULT: ERROR - must run as SYSTEM or elevated administrator'; exit 2 }

# ============================================================================================
# What to remove / keep
# ============================================================================================
$Targets = @(
    'SupportAssist'               # SupportAssist, Agent, Remediation, OS Recovery Plugin
    'Dell Core Services'
    'Dell TechHub'
    'Dell Digital Delivery'
    'Dell Optimizer'
    'DellOptimizer'               # "DellOptimizerUI" has no space
    'Dell Precision Optimizer'
    'Dell Power Manager'
    'Dell Peripheral Manager'
    'Dell Customer Connect'
    'Dell Mobile Connect'
    'Dell Pair'
    'Dell Update'                 # consumer "Dell Update" (not Command | Update)
    'Dell Foundation Services'
    'Dell Help & Support'
    'Dell Product Registration'
    'My Dell'
    'Dell Partner Promo'
    'Dell Cinema'
    'Dell Connected Service Delivery'   # incl. SubAgent
    'Fusion Service'                    # publisher Dell.Inc
    'SmartByte'                         # Rivet Networks, preloaded by Dell
)
# Removed even if they also match $Keep ("SmartByte Drivers and Services" contains "Driver").
$ForceTargets = @('SmartByte')
$Keep = @(
    'Dell Command', 'Driver', 'Firmware', 'BIOS', 'Dell Display Manager', 'Waves', 'Realtek',
    'Audio', 'Touchpad', 'Encryption', 'Data Protection', 'Trusted Device', 'Security Management',
    'Dell Threat'
)
$AppxTargets = @(
    'DellSupportAssistforPCs', 'DellDigitalDelivery', 'DellCustomerConnect', 'DellPowerManager',
    'DellOptimizer', 'PartnerPromo', 'DellUpdate', 'MyDell', 'DellMobileConnect', 'DellPair',
    'DellProductRegistration', 'DellHelpSupport', 'DellCinemaGuide'
)
# Non-DellInc Store apps preloaded on Dell images (full package names).
# Waves MaxxAudio and Dell TypeC Status are deliberately not listed.
$OtherAppxTargets = @(
    'ScreenovateTechnologies.DellMobileConnectPlus'
    'RivetNetworks.SmartByte'
    '5A894077.McAfeeSecurity'
    'DB6EA5DB.MediaSuiteEssentialsforDell'
    'DB6EA5DB.Power2GoforDell'
    'DB6EA5DB.PowerDirectorforDell'
    'DB6EA5DB.PowerMediaPlayerforDell'
)
if ($RemoveCommandUpdate) {
    $Targets     += 'Dell Command \| Update'
    $Keep         = $Keep | Where-Object { $_ -ne 'Dell Command' }
    $Keep        += 'Dell Command \| (Configure|Monitor|Power)'
    $AppxTargets += 'DellCommandUpdate'
}
$TaskPattern = 'SupportAssist|TechHub|Digital Delivery|DellOptimizer|Dell Optimizer|Dell Update|Dell Core Services|Peripheral Manager|SmartByte|Connected Service Delivery'
# Left deliberately: ProgramData\Dell\UpdatePackage (Dell Update Package logs, also used by Command | Update),
# drivers, ePSA, DellDataVault, DTP, DeviceQuery, InventoryCollector, orca, Plugins, UIEngine.
$LeftoverFolders = @(
    "$env:ProgramFiles\Dell\SupportAssistAgent"
    "$env:ProgramFiles\Dell\SARemediation"
    "$env:ProgramFiles\Dell\TechHub"
    "$env:ProgramFiles\Dell\DellOptimizer"
    "$env:ProgramFiles\Dell\Dell Peripheral Manager"
    "$env:ProgramFiles\Dell\DellPowerManager"
    "$env:ProgramFiles\Dell\Dell Connected Service Delivery"
    "$env:ProgramFiles\Dell\Fusion"
    "${env:ProgramFiles(x86)}\Dell Digital Delivery Services"
    "$env:ProgramData\Dell\SARemediation"
    "$env:ProgramData\Dell\TechHub"
    "$env:ProgramData\Dell\Dell TechHub"
    "$env:ProgramData\Dell\CoreServices.Client"
    "$env:ProgramData\Dell\Fusion"
    "$env:ProgramData\Dell\MyDell Notification Manager"
    "$env:ProgramData\Dell\OS Recovery Tool"
    "$env:ProgramData\SupportAssist"
    "$env:ProgramData\Dell\DellOptimizer"
)

$TargetRx  = ($Targets | ForEach-Object { if ($_ -match '\\') { $_ } else { [regex]::Escape($_) } }) -join '|'
$KeepRx    = ($Keep    | ForEach-Object { if ($_ -match '\\') { $_ } else { [regex]::Escape($_) } }) -join '|'
$ForceRx   = ($ForceTargets | ForEach-Object { [regex]::Escape($_) }) -join '|'
$AppxRx    = '^(DellInc\.(' + ($AppxTargets -join '|') + ')|' +
             (($OtherAppxTargets | ForEach-Object { [regex]::Escape($_) + '$' }) -join '|') + ')'
$FolderRx  = ($LeftoverFolders | Where-Object { $_ -notmatch '^\\' } | ForEach-Object { '^' + [regex]::Escape($_) }) -join '|'

# ============================================================================================
# Helpers
# ============================================================================================
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
$Transcript = Join-Path $LogDir ("DellCleanup_{0:yyyyMMdd_HHmmss}.log" -f (Get-Date))
Start-Transcript -Path $Transcript -Force | Out-Null

# Write-Output so SuperOps captures it. Functions that RETURN values must not call this.
function Log([string]$m) { Write-Output ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) }

function Test-Target([string]$Name) {
    $Name -and (($ForceRx -and $Name -match $ForceRx) -or ($Name -match $TargetRx -and $Name -notmatch $KeepRx))
}

# The Get-* functions return objects and do not log.
function Get-DellApps {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { (Test-Target $_.DisplayName) -and ($_.Publisher -match 'Dell|Rivet Networks' -or $_.DisplayName -match '^Dell|SupportAssist') } |
        Sort-Object @{ e = { [int]($_.SystemComponent -eq 1) } }, DisplayName   # visible bundles before hidden MSIs
}
function Get-DellAppx { @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $AppxRx }) }
function Get-DellProvisioned { @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match $AppxRx }) }
function Get-DellServices {
    @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
        ((Test-Target $_.DisplayName) -or ($FolderRx -and $_.PathName -and ($_.PathName.Trim('"') -match $FolderRx))) -and
        (($ForceRx -and $_.DisplayName -match $ForceRx) -or $_.DisplayName -notmatch $KeepRx) })
}
function Get-DellTasks {
    @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        "$($_.TaskPath)$($_.TaskName)" -match $TaskPattern -and "$($_.TaskPath)$($_.TaskName)" -notmatch $KeepRx })
}

# Logs as it goes and leaves the uninstaller's exit code in $script:LastRc (1 = could not run).
# Called as a statement, never assigned, so its log lines reach the output.
function Invoke-Uninstall($App) {
    $script:LastRc = 1
    $name = $App.DisplayName
    $guid = if ($App.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$') { $App.PSChildName }
    $cmd  = if ($App.QuietUninstallString) { $App.QuietUninstallString } else { $App.UninstallString }

    if ($cmd -match 'msiexec' -or ($guid -and $App.WindowsInstaller -eq 1)) {
        if (-not $guid -and $cmd -match '\{[0-9A-Fa-f-]{36}\}') { $guid = $Matches[0] }
        if (-not $guid) { Log "  !! $name : MSI but no product code found"; return }
        $file    = "$env:SystemRoot\System32\msiexec.exe"
        $argList = "/x $guid /qn /norestart REBOOT=ReallySuppress /L*v `"$LogDir\$guid.log`""
    }
    elseif ($cmd) {
        if     ($cmd -match '^\s*"([^"]+)"\s*(.*)$')   { $file = $Matches[1]; $argList = $Matches[2] }
        elseif ($cmd -match '^\s*(.+?\.exe)\s*(.*)$') { $file = $Matches[1]; $argList = $Matches[2] }
        else   { $file = $cmd; $argList = '' }

        if (-not $App.QuietUninstallString) {
            if ($file -match 'Package Cache' -or $argList -match '/uninstall') {        # WiX Burn bundle
                if ($argList -notmatch '/uninstall') { $argList += ' /uninstall' }
                if ($argList -notmatch '/quiet')     { $argList += ' /quiet /norestart' }
            }
            elseif ($cmd -match 'InstallShield|-remove') {                             # InstallShield (e.g. Dell Optimizer)
                if ($argList -notmatch 'silent') { $argList += ' -silent' }
            }
            elseif ($argList -notmatch '(^|\s)[/-](S|silent|quiet|qn)\b') {            # NSIS / generic
                $argList += ' /S'
            }
        }
        if (-not (Test-Path $file)) { Log "  !! $name : uninstaller missing ($file)"; return }
    }
    else { Log "  !! $name : no uninstall string"; return }

    Log "  -> $name : `"$file`" $argList"
    try {
        $p = Start-Process -FilePath $file -ArgumentList $argList -PassThru -WindowStyle Hidden -ErrorAction Stop
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            Log "  !! $name : timed out after $TimeoutSeconds s, killing"
            $p | Stop-Process -Force -ErrorAction SilentlyContinue
            return
        }
        Log "     exit code $($p.ExitCode)"
        $script:LastRc = $p.ExitCode
    } catch { Log "  !! $name : $($_.Exception.Message)" }
}

# ============================================================================================
# Inventory
# ============================================================================================
Log "===== Dell bloatware removal v$ScriptVersion on $env:COMPUTERNAME as $([Security.Principal.WindowsIdentity]::GetCurrent().Name) ====="
Log "Settings: Operation=$(if ($ListOnly) { 'PREVIEW' } else { 'REMOVE' }) RemoveLeftovers=$RemoveLeftovers RemoveCommandUpdate=$RemoveCommandUpdate"
foreach ($w in $SettingsWarnings) { Log "WARNING: $w" }
if ($Is32On64) { Log 'WARNING: running in 32-bit PowerShell and could not relaunch 64-bit - results may be incomplete' }

$apps = @(Get-DellApps)
Log "Win32 apps targeted: $($apps.Count)"
$apps | ForEach-Object { Log ("  {0} {1}  [{2}]" -f $_.DisplayName, $_.DisplayVersion, $_.PSChildName) }

$appx = Get-DellAppx
$prov = Get-DellProvisioned
Log "AppX targeted: $($appx.Count) installed, $($prov.Count) provisioned"
$appx | ForEach-Object { Log "  $($_.PackageFullName)" }
$prov | ForEach-Object { Log "  provisioned: $($_.PackageName)" }

$services = Get-DellServices
Log "Services targeted: $($services.Count)"
$services | ForEach-Object { Log "  $($_.Name) ($($_.DisplayName)) $($_.State)" }

$tasks = Get-DellTasks
Log "Scheduled tasks targeted: $($tasks.Count)"
$tasks | ForEach-Object { Log "  $($_.TaskPath)$($_.TaskName)" }

$folders = @(if ($RemoveLeftovers) { $LeftoverFolders | Where-Object { Test-Path -LiteralPath $_ } })
Log "Leftover folders targeted: $($folders.Count)$(if (-not $RemoveLeftovers) { ' (RemoveLeftovers is off)' })"
$folders | ForEach-Object { Log "  $_" }

if ($ListOnly) {
    Log ("RESULT: PREVIEW - {0} Win32, {1} AppX, {2} provisioned, {3} services, {4} tasks, {5} folders would be removed; nothing was changed" -f
         $apps.Count, $appx.Count, $prov.Count, $services.Count, $tasks.Count, $folders.Count)
    Stop-Transcript | Out-Null
    exit 0
}

# ============================================================================================
# 1. Services + processes
# ============================================================================================
foreach ($s in $services) {
    Log "Stopping/disabling service $($s.Name)"
    Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
    Set-Service  -Name $s.Name -StartupType Disabled -ErrorAction SilentlyContinue
}
if ($FolderRx) {
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -match $FolderRx } | ForEach-Object {
        Log "Killing process $($_.Name) ($($_.Id))"
        $_ | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

# ============================================================================================
# 2. Scheduled tasks
# ============================================================================================
foreach ($t in $tasks) {
    Log "Removing task $($t.TaskPath)$($t.TaskName)"
    Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction SilentlyContinue
}

# ============================================================================================
# 3. Win32 uninstalls (multi-pass)
# ============================================================================================
$reboot = $false
$tried  = @{}
for ($pass = 1; $pass -le 3; $pass++) {
    $todo = @(Get-DellApps | Where-Object { -not $tried.ContainsKey($_.PSChildName) })
    if (-not $todo) { break }
    Log "--- Uninstall pass $pass ($($todo.Count) items) ---"
    foreach ($a in $todo) {
        # skip if an earlier uninstall in this pass already removed it
        $still = Get-DellApps | Where-Object { $_.PSChildName -eq $a.PSChildName }
        if (-not $still) { continue }
        $tried[$a.PSChildName] = $true
        Invoke-Uninstall $a
        if ($script:LastRc -in 3010, 1641) { $reboot = $true }
    }
}

# ============================================================================================
# 4. AppX (re-queried: uninstalling a Win32 app can remove its Store app too)
# ============================================================================================
foreach ($p in (Get-DellAppx)) {
    Log "Removing AppX $($p.PackageFullName)"
    try { Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction Stop }
    catch { Log "  !! $($_.Exception.Message)" }
}
foreach ($p in (Get-DellProvisioned)) {
    Log "Removing provisioned AppX $($p.PackageName)"
    try { Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -ErrorAction Stop | Out-Null }
    catch { Log "  !! $($_.Exception.Message)" }
}

# ============================================================================================
# 5. Leftover folders
# ============================================================================================
if ($RemoveLeftovers) {
    foreach ($f in $LeftoverFolders) {
        if (Test-Path -LiteralPath $f) {
            Log "Deleting leftover folder $f"
            Remove-Item -LiteralPath $f -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $f) { Log "  !! could not fully delete (files in use? reboot and re-run)" }
        }
    }
}

# ============================================================================================
# 6. Verification (independent of what we think we did)
# ============================================================================================
Log '--- Verification'
$left = New-Object System.Collections.Generic.List[string]
Get-DellApps        | ForEach-Object { $left.Add("Win32: $($_.DisplayName) [$($_.PSChildName)]  $($_.UninstallString)") }
Get-DellAppx        | ForEach-Object { $left.Add("AppX: $($_.PackageFullName)") }
Get-DellProvisioned | ForEach-Object { $left.Add("Provisioned AppX: $($_.PackageName)") }
Get-DellServices    | ForEach-Object { $left.Add("Service: $($_.Name) ($($_.DisplayName)) $($_.State)") }
Get-DellTasks       | ForEach-Object { $left.Add("Task: $($_.TaskPath)$($_.TaskName)") }
if ($RemoveLeftovers) {
    $LeftoverFolders | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { $left.Add("Folder: $_") }
}
Log "Log: $Transcript"

if ($left.Count -gt 0) {
    foreach ($l in $left) { Log "LEFTOVER: $l" }
    Log "RESULT: LEFTOVERS ($($left.Count)) - reboot and re-run"
}
elseif ($reboot) { Log 'RESULT: CLEAN-REBOOT-REQUIRED' }
else             { Log 'RESULT: CLEAN' }
Stop-Transcript | Out-Null
exit 0
