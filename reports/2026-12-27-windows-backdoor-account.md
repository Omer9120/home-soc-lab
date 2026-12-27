# Exercise report — backdoor admin account on Windows

| Field | Value |
|---|---|
| Date detected | 27 December 2026 (~03:13 agent time) |
| Detected by | Custom correlation rule 100310, "new account created and made administrator within 10 minutes (backdoor account)" (level 13) |
| Severity | Level 13 (critical). 1 alert at level 12+ |
| Affected host | win-victim (192.168.56.104), Windows 11 Enterprise Evaluation |
| Attacker action | Created local user `support_svc`, added it to Administrators |
| MITRE ATT&CK | T1136.001 Create Account: Local Account → T1098 Account Manipulation |

## Summary

Simulating an attacker who already holds admin on the host, I created a local user and immediately
promoted it to Administrators — a classic persistence move that leaves a quiet way back in. Wazuh
caught the creation on its own, and then a correlation rule tied the creation and the promotion
together into a single critical "backdoor account" alert. I then removed the account and confirmed
the deletion was logged too.

## Attack

On win-victim, in an elevated PowerShell:

```powershell
net user support_svc P@ssw0rd123! /add
net localgroup Administrators support_svc /add
```

The account name is deliberately boring — `support_svc` reads like a legitimate service account, so
it is easy to miss in a user list. That camouflage is the whole point of the technique.

## Timeline

| Time (agent) | Event | Windows Event ID | Wazuh rule |
|---|---|---|---|
| 03:13:21 | Local user `support_svc` created | 4720 | 100300 (level 8) |
| 03:13:31 | `support_svc` added to Administrators | 4732 | 100301 → **100310 (level 13)** |
| after review | `support_svc` deleted (cleanup) | 4726 | — |

Only ~10 seconds separated creation and promotion — exactly the pattern the correlation rule looks
for.

## Investigation

In Threat Hunting I filtered `rule.id:(100300 OR 100301 OR 100310)` and saw **two** alerts:

| Rule | Level | Meaning |
|---|---|---|
| 100300 | 8 | New local user account created: `support_svc` |
| 100310 | **13** | New account created and made administrator within 10 minutes (backdoor account) |

Rule 100301 (the "added to Administrators" step, level 12) did not appear as a separate alert — and
that is correct behaviour, not a miss. In Wazuh, when a rule is built on another with `if_sid`, only
the **last rule in the chain** raises the alert. The group-change event matched 100301 and
immediately escalated to 100310, so the single event surfaces as one level 13 alert instead of a 12
and a 13. The analyst sees the most meaningful alert, not a duplicate.

MITRE mapping on the alerts: **Local Account** (T1136.001) for the creation and **Account
Manipulation** (T1098) for the promotion.

## Detection

- My correlation rule 100310 fired at level 13. It uses `if_sid 100301` (added to Administrators)
  combined with `if_matched_sid 100300` (a user was created) inside a 600-second window.
- Rule 100301 matches the Administrators group by its **SID** `S-1-5-32-544`, not by name — because
  the group name is localized (e.g. different on a Hebrew Windows), while the SID is constant on
  every Windows system. Matching by SID makes the rule language-independent and harder to evade.
- No false positives.

## Response & cleanup

```powershell
net user support_svc /delete
```

The deletion returned success and itself generates **Event ID 4726** (user account deleted), so the
full lifecycle — create, promote, remove — is on the record. In a real incident the response would
go further: disable rather than delete first (to preserve evidence), review what the account did
while it existed, and check for other accounts added around the same time.

## Lessons learned

- Persistence often hides in plain sight: a single new "service" account is low-noise, which is why
  **correlation** matters — the creation alone is only level 8; creation *plus* instant admin is
  level 13.
- Matching on SIDs instead of localized names is a small decision that makes a detection rule far
  more robust and portable.
- Understanding Wazuh's rule hierarchy (`if_sid` chains surfacing only the final rule) stops an
  analyst from thinking an alert is "missing" when it has actually escalated.
- Other account-abuse events worth monitoring: 4722 (account enabled), 4724 (password reset),
  4728/4756 (added to domain groups), and 1102 (Security log cleared).

## How this was done

Carried out on my home SOC lab (Wazuh server, Windows 11 endpoint with Sysmon, Kali attacker) with
guidance from an AI assistant (Claude), which also helped write this report.
