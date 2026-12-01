# Remove-DellBloat

PowerShell tools for removing Dell consumer/support software from managed Windows machines, plus a tracer for finding what keeps creating `C:\Config.Msi\*.rbf` rollback files.

## Background

SentinelOne kept flagging `C:\Config.Msi\<random>.rbf` as ransomware ("Shadow Copy Deletion detected" / "Application was hijacked by a suspicious DLL"). The file kept coming back after each mitigation.

- `.rbf` files are Windows Installer rollback backups. When MSI replaces a file, it first moves the old copy into `Config.Msi` under a random name.
- In this case the process behind it was **Dell TechHub** (`C:\Program Files\Dell\TechHub\Dell.TechHub.exe`, the `DellTechHub` service, installed as part of Dell Core Services), running as SYSTEM under `services.exe`.
- The Application event log showed MsiInstaller event **1035** ("Windows Installer reconfigured the product") for every Dell product within a few seconds, repeating every few days. Each repair wrote new `.rbf` files and set off the EDR again.

Removing the Dell support software stops the loop.

## Remove-DellBloat.ps1

Silently removes Dell support software. It's safe to run as SYSTEM from an RMM tool.

**Removes:** SupportAssist (and Remediation, OS Recovery Plugin), Dell Core Services / TechHub, Dell Digital Delivery, Dell Optimizer (Core, UI), Power Manager, Peripheral Manager, Customer Connect, Mobile Connect, Dell Pair, consumer Dell Update, Foundation Services, Help & Support, Product Registration, My Dell, and their AppX / provisioned AppX packages, services, and scheduled tasks.

**Also removes the non-Dell extras Dell preloads:** Dell Connected Service Delivery (and SubAgent), Fusion Service, SmartByte (Win32 and Store app), the McAfee Security Store app, Dell Mobile Connect Plus, and the CyberLink "for Dell" Store apps (Media Suite Essentials, Power2Go, PowerDirector, PowerMediaPlayer). SmartByte is removed even though its name contains "Drivers".

**Keeps by default:** Dell Command suite (Update / Configure / Monitor), drivers, firmware/BIOS, Dell Display Manager, audio (Waves MaxxAudio/Realtek), Dell TypeC Status, and Dell Encryption / Data Protection / Trusted Device / Security Management. Removing those can break encrypted machines.

### What it does, in order

1. Stops and disables the matching services and kills their processes, which breaks any repair loop right away.
2. Removes the matching scheduled tasks.
3. Uninstalls the Win32 apps: visible bundles first, then any leftover hidden MSIs, in up to 3 passes.
   - MSI packages: `msiexec /x {GUID} /qn /norestart`
   - WiX Burn bundles: `/uninstall /quiet /norestart`
   - InstallShield (e.g. Dell Optimizer): `-silent`
4. Removes the AppX and provisioned AppX packages.
5. Deletes leftover folders (in-file setting `RemoveLeftovers`, on by default).
6. Verifies Win32 apps, AppX, provisioned AppX, services, tasks and folders, and ends with a `RESULT:` line.

### Usage in SuperOps

SuperOps can't pass command-line parameters, so the mode comes from one **runtime variable**:

| Runtime variable | Values | Meaning |
|---|---|---|
| `DellModeHere` | `PREVIEW` | List everything that would be removed. Changes nothing. |
| | `REMOVE` | Remove it. |

Declare it in the SuperOps script editor as `DellModeHere`, type Dropdown, values `PREVIEW` / `REMOVE`. Run as System, timeout 30 minutes. If the variable is blank, missing or anything else, the script refuses and does nothing (`RESULT: REFUSED`, exit 2).

Two **in-file settings** sit at the top of the script. Edit the value in quotes:

| Setting | Default | Purpose |
|---|---|---|
| `RemoveLeftovers` | `Yes` | Delete leftover program/data folders afterwards |
| `RemoveCommandUpdate` | `No` | Also remove Dell Command \| Update |

### Running it by hand

From an elevated PowerShell prompt, set the mode through an environment variable:

```powershell
$env:DELLBLOAT_OPERATION = 'PREVIEW'; .\Remove-DellBloat.ps1
```

`DELLBLOAT_REMOVELEFTOVERS` and `DELLBLOAT_REMOVECOMMANDUPDATE` work the same way when the in-file value is blank.

### Result

The last line is always a `RESULT:` line:

| Result | Meaning |
|---|---|
| `PREVIEW` | Counts of what `REMOVE` would take out. Nothing changed. |
| `CLEAN` | Everything targeted is gone. |
| `CLEAN-REBOOT-REQUIRED` | Gone, but an uninstaller asked for a reboot. |
| `LEFTOVERS (n)` | Each leftover is listed on a `LEFTOVER:` line. Reboot and run `REMOVE` again (usually locked files in a leftover folder). |
| `REFUSED` / `ERROR` | Mode not set, or not elevated. Nothing done. |

**Exit codes:** `0` = the script ran (read the `RESULT:` line), `2` = refused or not elevated. Logs go to `C:\ProgramData\DellCleanup`.

After removal, open Dell Command | Update and run a check. If it complains about missing components, reinstall just Command | Update from Dell.

## Trace-RbfSpawner.ps1

Finds what is repeatedly creating `Config.Msi\*.rbf` files. Run it elevated and leave it running until the file reappears.

```powershell
.\Trace-RbfSpawner.ps1 -Minutes 120
```

What it records:

- MsiInstaller history for the last few days (self-repair events 1001/1004, transactions, the most frequent products).
- Every `msiexec.exe` launch, with its command line and full parent process chain.
- Each `.rbf` creation, plus the file removed or moved just before it (the original file the AV is really reacting to).
- Live MsiInstaller events, including the client process behind each transaction.
- Verbose MSI logging while it runs. The script turns this back off at the end, then searches those logs for the `.rbf` names.
- Microsoft Defender detections during the trace.

Output goes to `C:\RbfTrace`. If the script is killed instead of stopped with Ctrl+C, turn verbose MSI logging back off with:

```powershell
Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name Logging
```
