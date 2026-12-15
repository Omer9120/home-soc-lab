# Home SOC Lab — Detection Engineering with Wazuh

A virtual Security Operations Center built at home: a **Wazuh SIEM** collects logs from a Linux
server and a Windows workstation (with **Sysmon**), I attack them from **Kali Linux**, write
**custom detection rules** mapped to MITRE ATT&CK, and document every investigation.

The lab also integrates my own tools: alerts from my [Mini IDS](https://github.com/Omer9120/mini-ids) are shipped into the
SIEM, and my [Windows audit](https://github.com/Omer9120/windows-security-audit) and [firewall analyzer](https://github.com/Omer9120/firewall-analyzer)
are used to harden the machines before and after the attacks.

> **Status:** in progress — setting up the lab environment. Screenshots and incident reports
> will be added to `screenshots/` and `exercises/` as each exercise is completed.

## Architecture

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

## Safety

- All attacks run **only** inside the host-only network against my own VMs.
- Never point these tools at networks or machines you do not own.
- Victim VMs use weak passwords on purpose: never bridge them to your home network.
