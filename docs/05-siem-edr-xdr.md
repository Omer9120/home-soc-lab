# 5. Firewall, SIEM, EDR and XDR — where each one fits

| Tool | What it sees | What it does | In this lab |
|---|---|---|---|
| **Firewall** | Network connections | Allows or blocks traffic by rule | iptables, Windows Defender Firewall |
| **SIEM** | Logs from many sources | Collects, normalizes, correlates, alerts, keeps history | Wazuh |
| **EDR** | Activity on one endpoint: processes, files, registry, connections | Detects suspicious behaviour and responds on the endpoint (isolate, kill a process) | Not a full EDR: Sysmon + Wazuh agent give similar visibility |
| **XDR** | Endpoints plus network, identity, email, cloud | Joins the signals into one incident and responds across them | Wazuh also describes itself as an XDR; here it covers endpoints and Mini IDS alerts |

**In one line each:** a firewall *blocks*, a SIEM *collects and correlates*, an EDR *watches and
responds on the endpoint*, and an XDR *extends that across several layers*.

## The same attack through each tool

An attacker guesses an SSH password, logs in and runs a tool:

1. **Firewall** — should SSH be reachable from that address at all? If not, the attack stops here.
2. **SIEM** — many failed logins and then a success from the same IP (rule `100200`).
3. **EDR** — the login session starts an unusual process; isolate the machine.
4. **XDR** — links the login, the process and the network connection into one incident.

## Sysmon is not an EDR

Sysmon only **records** events. It does not decide what is malicious and, apart from a few
optional file-blocking rules, it does not respond. Detection here comes from the Wazuh rules.
