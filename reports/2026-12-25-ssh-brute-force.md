# Exercise report — SSH brute force (failed)

| Field | Value |
|---|---|
| Date / time detected | 25 December 2026, ~12:17 (UTC+2) |
| Detected by | Wazuh built-in sshd rules, incl. "multiple authentication failures" (level 10) |
| Severity | Level 5 (single failure) and level 10 (brute force). No level 12+ |
| Affected host | ubuntu-victim (192.168.56.20) |
| Source IP / account | 192.168.56.40 (Kali) → user `labuser` |
| MITRE ATT&CK | T1110.001 Password Guessing |

## Summary

I ran a password-guessing attack from Kali against the SSH service on ubuntu-victim, using a
wordlist that did **not** contain the real password. All ten attempts failed. Wazuh detected the
activity, raised 16 alerts, and correlated the repeated failures into a brute-force alert. Because
no login succeeded, no critical (level 12+) alert was raised — which is the correct outcome.

## Timeline

| Time | Event | Evidence |
|---|---|---|
| 12:17 | Hydra runs 10 SSH login attempts for `labuser` from Kali | `hydra -l labuser -P wrong.txt` → `0 valid password found` |
| 12:17 | Each attempt is logged on the victim | `Failed password for labuser from 192.168.56.40` |
| 12:17 | Wazuh raises single-failure alerts (level 5) and a brute-force alert (level 10) | Threat Hunting dashboard |

## Investigation

**1. Raw log on the victim.** I counted failures per source IP:

```bash
sudo grep "Failed password" /var/log/auth.log | grep -oE "192\.168\.56\.[0-9]+" | sort | uniq -c
#   10 192.168.56.40
```

Ten failures from a single IP in a few seconds is the classic brute-force pattern.

**2. Wazuh.** Filtering `data.srcip:192.168.56.40` in Threat Hunting showed:

- **16 total alerts**, all "authentication failure", **0 "authentication success"**.
- Two severity levels: **5** (single failed login) and **10** (multiple authentication failures /
  brute force). The level 10 rule is what matters — it correlates the individual failures into one
  "this is an attack" alert.
- MITRE mapping: Password Guessing, SSH, Brute Force.

## Detection

- A built-in single-failure rule fired for each attempt (level 5).
- A built-in brute-force rule correlated them (level 10).
- No level 12+ alert — correct, because the attack did not succeed.
- No false positives.

## Response & recommendations

If this were real, the response would be: block the source IP, and harden SSH so guessing is not
feasible — key-based authentication only, `fail2ban`, and no direct password login for sensitive
accounts.

## Lessons learned

- A **failed** attack still deserves an alert. The value is in the correlation: 16 single events
  became one meaningful "brute force" alert at a higher severity.
- Severity tells the analyst what to touch first. A failed brute force (level 10) is worth noting; a
  brute force **followed by a success** (level 13) is an emergency — that is the next exercise.
- The lab mirrors a real SOC: the log is recorded on the endpoint, the agent ships it, the server
  checks it against rules, and the dashboard shows the correlated alert.

## How this was done

Carried out on my home SOC lab (Wazuh server, Ubuntu endpoint, Kali attacker) with guidance from an
AI assistant (Claude), which also helped write this report.
