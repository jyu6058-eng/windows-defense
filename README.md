# Windows Defense

## Run the read-only audit

1. Sign in to GitHub with access to this private repository and download **[WindowsDefense-Audit.cmd](https://github.com/jyu6058-eng/windows-defense/releases/download/v1.1.0/WindowsDefense-Audit.cmd)**.
2. On a 64-bit Windows 10 or 11 PC, double-click the downloaded file in File Explorer using your usual account. The audit uses the built-in Windows PowerShell 5.1. It works offline after download, runs without administrator privileges and needs no installation or other files.
3. Read the findings. Review each **Fail**, investigate **Unknown**, and follow the guidance on **Manual** items. Press a key when you are ready to close the window.

The launcher reads local configuration, prints results to the console and saves no report. Windows may log the process or provider activity. If your browser, application control, SmartScreen or organizational policy blocks the unsigned download or its execution, stop and consult the computer owner.

Both audits check the firewall, antivirus, SMB, RDP, local security, logging and update settings described below. The launcher always checks client antivirus registration and omits the full tool's platform, role and change-eligibility inventory. It shows an overall exit code. The full script also shows counts by state. A blocked provider or unreadable setting can produce Unknown. A failed PowerShell section produces a section-level Unknown. An unavailable native PowerShell executable returns 6.

For automation, set the environment variable `WINDOWSDEFENSE_NOPAUSE` to `1` in the calling process and run `.\WindowsDefense-Audit.cmd`. Read the final result and the process exit code. Leave the variable unset for the usual pause.

## Full package and integrity

The [full ZIP](https://github.com/jyu6058-eng/windows-defense/releases/download/v1.1.0/WindowsDefense-Full-1.1.0.zip) contains the launcher, full PowerShell audit with two optional administrator operations, tests and this guide. Extract the ZIP to use the full package. The [release](https://github.com/jyu6058-eng/windows-defense/releases/tag/v1.1.0) includes [SHA-256 checksums](https://github.com/jyu6058-eng/windows-defense/releases/download/v1.1.0/SHA256SUMS.txt). To check a download from PowerShell in its folder, run `Get-FileHash .\WindowsDefense-Audit.cmd -Algorithm SHA256` and compare the entire hash.

## Full PowerShell tool

Use a clean **native 64-bit Windows PowerShell 5.1** session. Verify the supplied ZIP hash via a trusted channel. Inspect the files and stage them in a local directory writable only by administrators and SYSTEM before elevating. The downloaded scripts are unsigned. Follow your signing and execution policies. Stop if policy blocks execution. Do not unblock unreviewed code or weaken policy.

From a trusted PowerShell prompt in that directory, run the following. Keep the console private. The first run can be unelevated.

```powershell
$ps = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\powershell.exe')
& $ps -NoProfile -File .\WindowsDefense.ps1
$LASTEXITCODE
```

No arguments and `-Audit` are equivalent. A fresh process avoids inherited functions and profiles. The script disables module autoloading in script scope and uses .NET and local Windows providers directly. Never elevate from a writable download folder, share or untrusted shell.

| Result | Interpretation |
|---|---|
| Pass | The stated, narrowly scoped check passed. |
| Fail | A specific baseline expectation was missed. Validate exceptions with the owner. |
| Unknown | Evidence missing, inaccessible, malformed or ambiguous. Recheck privileges and provider health. |
| Manual | A human must validate applicability, policy, defaults or business need. |

The audit exit code is a bit mask. **0** means no Fail or Unknown, **1** at least one Fail, **2** at least one Unknown, **3** both. Manual items still need review. For changes **0** means verified, already compliant or successfully previewed, **4** means blocked or cancelled, **5** means a persistence, mutation or verification failure. **6** indicates an unsupported host or execution failure. Invalid arguments, policy and parser failures can exit through PowerShell itself, often with 1. Require the expected summary or verification message too.

## What to investigate

- **Firewall** checks all three ActiveStore profiles, unmatched inbound default, drop logging and MpsSvc. Inspect applicable rules, interfaces, VPNs, outbound exceptions, log capacity and retention separately.
- **Antivirus** checks active Defender engine, real-time status and signature age. Two days is a local investigation threshold. Passive Defender needs primary AV verification. Client Security Center registration alone cannot establish protection. Vendor, tamper and exclusion reviews remain manual.
- **SMB and RDP** check SMB server protocol and signing, SMB1 client feature state, and RDP denial and NLA settings with policy values preferred. Missing feature rows are Unknown. Verify actual listeners, network reachability, authentication and business requirements. A disabled RDP listener does not remove the benefit of NLA if re-enabled.
- **Local security** checks UAC, AutoPlay, machine installer elevation, WDigest configuration and Credential Guard runtime. Absent explicit defaults often need review. Check hardware, build and effective runtime independently.
- **Logging and servicing** check channel enablement, computer script block logging policy, update service start mode and NoAutoUpdate. Confirm real ingestion, privacy safeguards, pending restarts, current patches, support entitlement and deployment rings in approved tools. The audit never requests updates or reads event contents.



## Two optional local changes

Use only on an approved **unmanaged, general-purpose standalone workstation** with console access and a tested recovery image. Both apply and restore require an elevated interactive administrator, explicit attestation, a supported client build (19045, 22631, 26100 or 26200), ProductType 1, DomainRole 0 and PartOfDomain false. Confirm servicing eligibility separately. No changes on servers, DCs or domain members.

`-VerifiedStandalone` attests that you independently verified no domain, organizational management, local policy ownership, sensitive workload, simultaneous editor or conflicting configuration. It cannot override a detected barrier. The guard checks local policy files, GP registrations, cloud join, management enrollment, selected policy keys and role/agent services including IIS, SQL, Hyper-V, clustering and directory services. Stale markers can block changes. Offline checks cannot prove absence of arbitrary management software or identify all roles. Never use the switch on uncertain systems. Do not remove evidence to pass the guard.

Both values live under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies` in the 64-bit view. Each parent key must already exist.

| Name | Value and destination | Eligible starting states | Operational check |
|---|---|---|---|
| `SecureDesktop` | `System\PromptOnSecureDesktop` DWORD 1 | Absent or DWORD 0, with EnableLUA 1 and admin prompt mode 1 through 5 | Test the next UAC prompt locally and check accessibility or support tool interaction. |
| `BlockAutoPlay` | `Explorer\NoDriveTypeAutoRun` DWORD 255 | Absent or DWORD 0, 128, 145 or 181 | All drive types. Sign out and back in, then test approved media, peripheral workflows and HotStart buttons. |

An existing goal is a no-op. Other types and unsupported masks are refused. Absent means choosing an explicit baseline instead of relying on defaults. No automatic sign-out or reboot. A fresh read confirms the live machine DWORD or absence. It cannot establish behavior of every session, shell, policy client or pending reboot.

Use one name at a time. In a private, elevated PowerShell console with the same `$ps` definition, preview, review the exact change and run only the approved operation. High-impact confirmation is required. Declining leaves the machine unchanged. Suppressing confirmation is rejected.

```powershell
& $ps -NoProfile -File .\WindowsDefense.ps1 -Apply BlockAutoPlay -VerifiedStandalone -WhatIf
& $ps -NoProfile -File .\WindowsDefense.ps1 -Apply BlockAutoPlay -VerifiedStandalone -Confirm
```

To undo that operation, use the same local administrator profile, computer and build. Restore can return to a weaker state. Review that risk before approving.

```powershell
& $ps -NoProfile -File .\WindowsDefense.ps1 -Restore BlockAutoPlay -VerifiedStandalone -WhatIf
& $ps -NoProfile -File .\WindowsDefense.ps1 -Restore BlockAutoPlay -VerifiedStandalone -Confirm
```

## Recovery and rollout

- One binary record per control under `HKLM\SOFTWARE\CodexWindowsDefense.Rollback.v1`. A protected ACL limits access to Administrators and SYSTEM. Nested user and machine DPAPI protection binds the original state to the control and build. No arbitrary path, script, data or external backup input. The script flushes and verifies the record before the target write. Restore requires the exact hardened DWORD, reads back the prior DWORD or absence and retires only the matching record. The empty protected key may remain.
- A named lock serializes these operations. External writers are outside the lock. Registry operations are not a transaction. Drift checks cannot detect a value changed and then changed back. A compromised administrator, OS or profile is outside the trust model.
- On interruption or failure, stop. Preserve the record and run the audit. Compare the live setting with the approved baseline in a trusted console. If the goal remains and all guards still hold, preview restore. For a stale record, profile loss, build change, drift or changed management, involve the owner and recover from your independent image if needed. Never edit or delete records to force a retry.
- Pilot in disposable VMs, then one approved client, then small batches. Record approval, access checks and outcomes privately. Audit again after sign-in and after policy refresh. Stop rollout on lost functionality, unexpected drift, new Unknown results or a failed restore.

## Reproduce and validate

Run `$ps` as above without elevation for `& $ps -NoProfile -NonInteractive -File .\Tests.ps1`. Expect a sample WhatIf line, **140 assertions** and exit 0. The suite parses both scripts, loads the package functions without invoking the entry point, uses in-memory machine and backup doubles, and exercises real Windows DPAPI on synthetic bytes, in-memory ACLs and native WhatIf. Test fixtures replace live machine and backup operations.

Before deployment, perform these separate tests on disposable snapshots only.

1. Audit a non-English client, Server 2022 standalone, domain member and test DC, with normal and elevated tokens. Verify profile state against ActiveStore, AV mode against vendor status and RDP against the listener. Check missing providers produce Unknown. Verify no settings, output files or rollback key are created by audit.
2. Verify each ineligible VM, policy-managed client, sensitive-role client, non-admin and unsupported build refuses preview and changes. Check malformed names, null results and inaccessible keys. Do not weaken safeguards to make a VM eligible.
3. On an eligible client with a known starting value, record original type and presence. Preview and decline a change. Verify no record. Apply with approval, inspect the protected record and ACL, check actual behavior, apply again and confirm no overwrite. Restore and verify exact prior type or absence. Repeat on independent fixtures for both controls.
4. On clones, test an altered record, other administrator, unexpected type, policy arrival, changed live value, denied write and interrupted restore. Require refusal or explicit failure and no guessed recovery. Revert snapshots. Check native ACL behavior and recovery before any production pilot.
