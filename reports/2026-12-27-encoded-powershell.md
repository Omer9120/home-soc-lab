# Exercise report — encoded PowerShell, and a lesson in rule precedence

| Field | Value |
|---|---|
| Date | 27 December 2026 |
| Detected by | Built-in rule 92057, "Powershell.exe spawned a powershell process which executed a base64 encoded command" (level 12) |
| Severity | Level 12 |
| Affected host | win-victim (192.168.56.104), Windows 11 + Sysmon |
| Technique | Base64-encoded PowerShell (`-EncodedCommand`) |
| MITRE ATT&CK | T1059.001 PowerShell, T1027 Obfuscated Files or Information |

## Summary

I simulated an attacker hiding a command with Base64 encoding — a very common real-world
technique — and set out to detect it with a custom Sysmon rule (100400). The detection *worked*,
but not the way I planned: my custom rule never fired, while Wazuh's **built-in** rule 92057 caught
the exact same thing. Getting to that answer meant debugging a detection pipeline end to end,
which turned out to be the most valuable part of the exercise.

## The attack

On win-victim, in PowerShell:

```powershell
$cmd = "Write-Output 'SOC lab test'; whoami; hostname"
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -EncodedCommand $b64
```

A normal command becomes a long Base64 blob (`VwByAGkAdABl...`). Decoding it back, the way an
analyst would, reveals the real intent:

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))
# -> Write-Output 'SOC lab test'; whoami; hostname
```

## What went wrong, and how I debugged it

My custom rule 100400 produced **no alert**. Instead of assuming the rule was broken, I worked the
pipeline one link at a time:

| Check | Tool | Result |
|---|---|---|
| Is the rule loaded on the manager? | Dashboard → Rules, search `100400` | Yes, level 12, in local_rules.xml |
| Is Sysmon running? | `Get-Service Sysmon*` | Running (sysmon64) |
| Does Sysmon log process creation? | `Get-WinEvent ... \| Group Id` | 31× Event ID 1 present |
| Is the agent configured for the Sysmon channel? | `Select-String ossec.conf` | localfile block present and well-formed |
| Is the agent actually shipping events? | `ossec.log`, `Test-NetConnection :1514` | **Found it** |

The agent log held the real clue:

```
ERROR: (1216): Unable to connect to '[192.168.56.10]:1514/tcp'
```

While the lab was paused the agent had **lost its connection to the manager**, so events were being
read locally but never shipped. Restarting the Wazuh agent service fixed it — the log then showed
`(4102): Connected to the server`, and `Test-NetConnection 192.168.56.10 -Port 1514` returned
`TcpTestSucceeded : True`.

## The real finding

Once events were flowing again, a broad search (`data.win.eventdata.image:*powershell*`) returned
plenty of hits — but the encoded command showed up under **rule 92057**, a built-in Wazuh rule, not
my 100400. They detect the same behaviour at the same level (12).

The reason only one appears: **Wazuh emits a single alert per event**. When two rules match the same
event at the same level, the one that wins the rule-tree evaluation produces the alert and the other
never surfaces. The built-in 92057 won every time, so my custom rule was invisible — and redundant.

## Decision

I removed the custom rule 100400 and made **92057 the detection of record** for encoded PowerShell.
Writing a rule that duplicates the shipped ruleset adds noise and maintenance for no coverage gain.
If I later want custom value here, the right move is a *more specific* rule the built-in doesn't
provide — e.g. encoded PowerShell whose parent process is `WINWORD.EXE` or `wscript.exe` (a macro
dropper), rather than a second generic one.

## Other alerts seen

The same window also surfaced built-in rules 92205 ("PowerShell created an executable in the Windows
root folder", level 9) and 92213 ("Executable dropped in a folder commonly used by malware", level
15). These are worth a tuning pass later to separate lab noise from real signal.

## Lessons learned

- **Check the built-in ruleset before writing your own.** Wazuh already covers a lot; 92057 is a good
  example. Custom rules should fill gaps, not duplicate.
- **Understand rule precedence.** One alert per event means a custom rule can be silently shadowed by
  a built-in one at the same level. "No alert" does not always mean "no detection".
- **Debug a detection pipeline link by link:** rule loaded → sensor running → event generated → agent
  configured → agent connected → event indexed. The failure here (a dropped agent→manager connection,
  error 1216) was invisible from the dashboard alone.
- A detection that depends on an agent that cannot reach its manager is no detection at all —
  connectivity and health monitoring are part of detection engineering.

## How this was done

Carried out on my home SOC lab (Wazuh server, Windows 11 endpoint with Sysmon, Kali attacker) with
guidance from an AI assistant (Claude), which also helped write this report.
