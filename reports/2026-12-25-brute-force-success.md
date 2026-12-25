# Exercise report — SSH brute force that succeeds, with response

| Field | Value |
|---|---|
| Date / time detected | 25 December 2026, ~12:51 (UTC+2) |
| Detected by | Custom rule 100200, "successful login after brute force" (level 13) |
| Severity | Level 13 (critical). 2 alerts at level 12+ |
| Affected host | ubuntu-victim (192.168.56.20) |
| Source IP / account | 192.168.56.40 (Kali) → user `labuser` |
| MITRE ATT&CK | T1110.001 Password Guessing → T1078 Valid Accounts |

## Summary

I ran a password-guessing attack from Kali against SSH on ubuntu-victim, this time with the real
password at the end of the wordlist. The attack succeeded, and the attacker logged in. Wazuh
correlated the failures with the later success from the same IP and raised a level 13 alert. I then
contained the incident: locked the account, killed its sessions, and blocked the attacker's IP.

## Timeline

| Time | Event | Evidence |
|---|---|---|
| 12:51 | Hydra guesses the password | `hydra -l labuser -P list.txt` → `password: Summer2026` |
| 12:52 | "Attacker" logs in over SSH and runs recon | `whoami`, `id`, `cat /etc/passwd` |
| 12:52 | Wazuh raises a level 13 alert correlating failures + success | Threat Hunting dashboard |
| 13:00 | Response: account locked, sessions killed, IP blocked | commands below |
| 13:02 | Verified: a new SSH attempt from Kali hangs (blocked) | `ssh` times out |

## Investigation

Filtering `data.srcip:192.168.56.40` in Threat Hunting, compared to the failed attack earlier:

| | Failed attack | Successful attack |
|---|---|---|
| Level 12+ alerts | 0 | **2** |
| Authentication success | 0 | **2** |
| Alert levels seen | 5, 10 | 5, 10, **13** |
| MITRE | Password Guessing, SSH, Brute Force | + **Valid Accounts** (T1078) |

The key signal is the jump to level 13 and the new "Valid Accounts" mapping: once the login
succeeds, the attacker is inside with a real account and no longer looks like a failed guess.

## Detection

- My custom rule 100200 fired at level 13: it correlates repeated failures with a success from the
  same source IP.
- The built-in single-failure (5) and brute-force (10) rules also fired.
- No false positives.

## Response & recommendations

```bash
sudo passwd -l labuser                               # lock the compromised account
sudo pkill -KILL -u labuser                          # kill its live sessions
sudo iptables -I INPUT -s 192.168.56.40 -j DROP      # block the attacker IP
```

Verification: a fresh SSH attempt from Kali hung with no response — the firewall drops its packets
silently. Hardening so it cannot recur: SSH key auth only, no password login for real accounts,
`fail2ban`, and strong passwords.

## Lessons learned

- The SOC question is not "was there an attack?" but **"did it succeed?"**. The failed attack was
  level 10; the successful one was level 13.
- After a successful guess, the attacker uses a **valid account** — detection has to shift from
  "failed logins" to "this legitimate account is behaving like an intruder".
- Containment has a clear order: stop the access (lock + kill), then cut the route (block the IP),
  then verify the block actually works.

## How this was done

Carried out on my home SOC lab (Wazuh server, Ubuntu endpoint, Kali attacker) with guidance from an
AI assistant (Claude), which also helped write this report.
