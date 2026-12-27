# Home SOC Lab — Detection Engineering with Wazuh

A virtual Security Operations Center at home. Running today: a **Wazuh 4.14 SIEM** that monitors
an Ubuntu server through the Wazuh agent, with **12 custom detection rules** mapped to MITRE
ATT&CK. Planned next: a Windows workstation with **Sysmon**, a **Kali Linux** machine and the 7
exercises below.

The lab also integrates my own tools: alerts from my [Mini IDS](https://github.com/Omer9120/mini-ids) feed the
SIEM, and my [Windows audit](https://github.com/Omer9120/windows-security-audit) and [firewall analyzer](https://github.com/Omer9120/firewall-analyzer)
measure the machines before and after hardening.

## Status

- [x] Lab design, network plan and setup guides
- [x] 12 custom Wazuh rules, with offline tests for the XML and the regular expressions
- [x] 7 exercises and an incident report template
- [x] Wazuh 4.14.11 server (manager, indexer, dashboard) on Ubuntu Server 24.04
- [x] Ubuntu endpoint connected with the Wazuh agent
- [x] All 12 rules loaded on the server without errors; rule 100210 tested with `wazuh-logtest`
- [x] First investigation: a false positive found, fixed and documented
- [ ] Test the other rules on the server
- [ ] Add the Windows and Kali machines
- [ ] Run the exercises and publish screenshots and incident reports

## Screenshots

**The Ubuntu endpoint, active in the Wazuh dashboard**

<img src="screenshots/agent-active.png" width="480" alt="Wazuh dashboard showing the agent ubuntu-victim as active">

**My rule 100210 matching a sample root login line in `wazuh-logtest`**

<img src="screenshots/rule-100210-logtest.png" width="640" alt="wazuh-logtest output: rule 100210, level 10">

## Investigations

- [Rule 100210 fired on `sudo`](reports/2026-12-16-rule-100210-false-positive.md): a false positive
  in my own rule, traced to the original log, fixed and tested again.
- [SSH brute force (failed)](reports/2026-12-25-ssh-brute-force.md): a password-guessing attack from
  Kali, detected and correlated by Wazuh — no success, so no critical alert.
- [SSH brute force that succeeds, with response](reports/2026-12-25-brute-force-success.md): the same
  attack with the real password, a level 13 alert, and containment (lock account, kill sessions,
  block IP).
- [Backdoor admin account on Windows](reports/2026-12-27-windows-backdoor-account.md): an attacker
  creates a local user and makes it an administrator; a Wazuh correlation rule ties the two steps
  into one level 13 "backdoor account" alert.
- [Encoded PowerShell, and a lesson in rule precedence](reports/2026-12-27-encoded-powershell.md):
  debugging why a custom rule never fired — a dropped agent→manager connection, and discovering the
  built-in rule 92057 already covered the detection.

## Architecture

The full design. The Wazuh server and the Ubuntu machine are built; Windows and Kali are planned.

```
            Host-only network 192.168.56.0/24  (isolated from the internet and home LAN)
 ┌─────────────────┐   ┌──────────────────┐   ┌──────────────────┐   ┌─────────────────┐
 │  Wazuh server   │   │  Ubuntu victim   │   │ Windows victim   │   │   Kali Linux    │
 │  192.168.56.10  │◄──│  192.168.56.20   │   │  192.168.56.30   │   │  192.168.56.40  │
 │  SIEM+dashboard │◄──│  wazuh-agent     │   │  wazuh-agent     │   │  attacker       │
 │                 │   │  sshd, Mini IDS  │   │  Sysmon, RDP     │   │  nmap, hydra    │
 └─────────────────┘   └──────────────────┘   └──────────────────┘   └─────────────────┘
          ▲                                             │
          └─────────────────────────────────────────────┘
```

| VM | OS | RAM | Role |
|---|---|---|---|
| wazuh | Ubuntu Server 24.04 | 4 GB+ | Wazuh manager, indexer, dashboard |
| ubuntu-victim | Ubuntu Server 24.04 | 1–2 GB | SSH server, Wazuh agent, Mini IDS |
| win-victim | Windows 10/11 (evaluation) | 4 GB | Wazuh agent + Sysmon |
| kali | Kali Linux | 2 GB | Attacker |

Not enough RAM for all four? Run only the VMs an exercise needs (Wazuh + one victim + Kali).

## Setup

1. [VirtualBox and the lab network](docs/01-virtualbox-network.md)
2. [Wazuh server](docs/02-wazuh-server.md)
3. [Agents: Ubuntu, Windows + Sysmon](docs/03-agents.md)
4. [Install the custom rules](docs/04-custom-rules.md) — [`wazuh/local_rules.xml`](wazuh/local_rules.xml)
5. Background: [Firewall, SIEM, EDR and XDR](docs/05-siem-edr-xdr.md)

## Exercises

| # | Exercise | Attack | Detection | MITRE |
|---|---|---|---|---|
| 1 | [Port scan → Mini IDS → SIEM](exercises/01-port-scan.md) | nmap / my port scanner | Mini IDS JSON alerts ingested by Wazuh, custom rule | T1046 |
| 2 | [SSH brute force](exercises/02-ssh-brute-force.md) | hydra | Wazuh sshd rules + my Log Analyzer | T1110.001 |
| 3 | [Brute force that succeeds](exercises/03-brute-force-success.md) | hydra with the real password in the list | Custom correlation rule: failures → success | T1078 |
| 4 | [Backdoor admin account (Windows)](exercises/04-windows-backdoor-account.md) | `net user` + `net localgroup` | Custom rules on events 4720 / 4732 | T1136.001, T1098 |
| 5 | [Encoded PowerShell (Sysmon)](exercises/05-encoded-powershell.md) | `powershell -EncodedCommand` | Custom Sysmon Event 1 rule | T1059.001, T1027 |
| 6 | [ARP spoofing (MITM)](exercises/06-arp-spoofing.md) | arpspoof / bettercap | Mini IDS `arp_spoof` → Wazuh | T1557.002 |
| 7 | [Hardening: before & after](exercises/07-hardening.md) | — | Windows audit + firewall analyzer, fix, re-attack | — |

Each exercise has: goal, attack steps, what to look for in Wazuh, questions to answer, and a
**report template** — the same structure as an incident write-up in a real SOC.

## Custom detection rules

[`wazuh/local_rules.xml`](wazuh/local_rules.xml) — IDs 100100–100599:

| ID | Level | Detects |
|---|---|---|
| 100100–100104 | 8–12 | Mini IDS alerts (port scan, SYN flood, ARP spoofing, DNS tunneling) |
| 100200 | 13 | Successful login from an IP that Wazuh just flagged for brute force |
| 100210 | 10 | Successful SSH login directly as root |
| 100300 | 8 | Windows: new local user created (4720) |
| 100301 | 12 | Windows: user added to the local Administrators group (4732, by SID) |
| 100310 | 13 | Windows: a user created and made admin within 10 minutes |
| 100400 | 12 | Sysmon: PowerShell with an encoded command |
| 100401 | 12 | Sysmon: PowerShell download cradle (DownloadString / Invoke-WebRequest + IEX) |

### Test the rules offline

```bash
python -m unittest discover tests -v
```

Standard library only. The tests check the XML, the rule IDs and the PowerShell and Windows
patterns against sample events, including normal commands that must **not** raise an alert.

## Safety

- All attacks run **only** inside the host-only network against my own VMs.
- Never point these tools at networks or machines you do not own.
- Victim VMs use weak passwords on purpose: never bridge them to your home network.
