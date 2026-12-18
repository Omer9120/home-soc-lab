# Incident report: XWorm installer on a personal Windows 11 laptop

| Field | Value |
|---|---|
| Detected | 18 December 2026, 12:38 (UTC+2) |
| Installed | 29 October 2026, 16:39:31 (50 days earlier) |
| Detected by | Microsoft Defender, full scan |
| Detection name | `Trojan:PowerShell/XWorm.AS!MTB` |
| Host | Personal Windows 11 laptop (not part of the lab) |
| Verdict | **True positive**: the malicious package was installed successfully |
| Probable source | Fake download page, reached while looking for Python |
| Status | Malware quarantined, follow-up scans clean, Windows reset under consideration |

## Summary

A full scan, started after an unrelated Defender alert, found an XWorm installer in the Windows
Installer cache. XWorm is a remote access trojan (RAT): it can typically steal browser data, log
keys and run commands.

The Windows event log showed that the package was installed successfully, so the laptop was treated
as compromised. Browser history pointed to a fake download page visited at about the same minute.
There is no evidence that data was stolen, but it cannot be ruled out.

## Timeline

All times are local.

**29 October 2026**

| Time | Event | Source |
|---|---|---|
| 16:38 | A course guide for installing Python is opened | Browser history |
| 16:39:31 | Installation of `S707.msi` starts from the user's `Temp` folder | MsiInstaller log |
| 16:39:32 | Installation finishes with status 0 (success) | MsiInstaller log |
| 16:40 | `sccl.datadevfuture[.]buzz`, page title "Please wait..." | Browser history |
| 16:50 | The official `python.org` site is opened | Browser history |
| 16:54 | The genuine Python installer is downloaded | File creation time |

**18 December 2026**

| Time | Event |
|---|---|
| Morning | Defender flags `ngrok.exe`. Investigated and closed as a false positive |
| 12:38 | The full scan result: XWorm found and quarantined |
| Afternoon | Offline Defender scan: nothing new |
| 14:08–17:40 | Microsoft Safety Scanner, full scan: nothing detected |

## Investigation

1. **First alert.** Defender flagged `ngrok.exe`. PowerShell history and the ngrok sign-up email
   showed that I had installed it myself for a project. False positive.
2. **Full scan.** It found `C:\Windows\Installer\35133db0.msi`. The package was unsigned, had a
   random product name (`qYMSYn5BGd X6E4A4rK`) and had been installed from `AppData\Local\Temp`.
   The scan also found `Trojan:JS/Jadaneck.A` in the browser cache. No link between the two was
   established.
3. **Did it run?** Defender reported `DidThreatExecute: False`. The MsiInstaller log showed a
   successful installation, so I did not rely on that field.
4. **Persistence.** Startup items, scheduled tasks, services and local users were checked. Nothing
   malicious was found. Two Defender exclusions for `eclipse.exe` were removed as a precaution.
5. **Source.** Installers in the Downloads folder were checked for digital signatures and download
   origin. The ones downloaded that day were signed by the expected vendors, and Eclipse came from
   an official mirror.
6. **Browser history.** The suspicious page was the only unexpected site around the installation.
7. **Course guide.** The PDF was opened just before the infection, so it was analysed without
   following anything in it. It has no links, scripts or attachments, and names only the official
   sites. It was ruled out.

## Assessment

| Finding | Confidence |
|---|---|
| The malicious package was installed on 29 October | High, two independent records |
| The malware ran for some time | Probable, not proven |
| The fake download page was the source | Probable, based on timing only |
| Data was stolen | Unknown |

The page appears in the history about 30 seconds **after** the installation began. It may have been
loaded more than once, but this was not confirmed. How it was reached (mistyped address, advert or
link) is also unknown.

## Indicators

| Type | Value |
|---|---|
| Domain (probable) | `sccl.datadevfuture[.]buzz` |
| Original file name | `S707.msi` |
| Cached file | `C:\Windows\Installer\35133db0.msi` |
| Product name | `qYMSYn5BGd X6E4A4rK` |
| Manufacturer | `C2uq6ZifhJXm` |
| Product version and language | 1.1.5790, 1049 (Russian) |

The language code is only file metadata and says nothing reliable about who was behind it.

## MITRE ATT&CK

| Technique | Basis |
|---|---|
| T1218.007 System Binary Proxy Execution: Msiexec | Observed: malicious MSI installed by Windows Installer |
| T1204.002 User Execution: Malicious File | Probable |

## Response

- Disconnected the laptop from Wi-Fi and continued from a phone.
- Quarantined the detected files and ran two more scans with different methods.
- Changed passwords, and reviewed two-factor authentication and signed-in devices.
- Removed the saved payment card, and cleared browser cookies and cache.
- Enabled blocking of potentially unwanted apps in Defender.

A Windows reset is still recommended. Clean scans lower the risk but do not prove that nothing was
left behind.

## Lessons learned

- **A false positive can lead to a real finding.** The alert that started this was harmless, and the
  full scan that followed was not.
- **Do not rely on one field.** Defender said the threat had not executed, while the event log showed
  a successful installation.
- **Rule out before blaming.** The course guide looked suspicious because of its timing, and the
  analysis cleared it.
- **Keep evidence before cleaning.** The browser history gave the best lead.
- **Type the official address and check it** before downloading any software.

## Detection idea for the lab

Alert when Windows Installer starts a package from a user's `Temp` folder (MsiInstaller, event 1040).
Some legitimate installers do this too, so the rule would need tuning. It is not written or tested yet,
and is planned for the Windows machine.

## How this was done

The investigation was carried out on my own laptop with guidance from an AI assistant (Claude), which
also helped write this report.
