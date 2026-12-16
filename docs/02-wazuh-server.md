# 2. Wazuh server

[Wazuh](https://wazuh.com) is a free, open-source SIEM/XDR used by many companies. One
installation includes three parts:

| Component | Role |
|---|---|
| **Manager** | Receives events from agents, decodes them, runs the rules, creates alerts |
| **Indexer** | Stores and searches alerts (based on OpenSearch) |
| **Dashboard** | The web UI analysts work in |

## Install (all-in-one)

On the `wazuh` VM (Ubuntu Server, 4 GB RAM or more, 2 CPUs):

```bash
sudo apt update && sudo apt -y upgrade
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a

# Stay on 4.14: do not upgrade by accident
sudo apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard
```

**Why 4.14 and not 5.0?** The custom rules in this lab use the Wazuh 4 XML format. Wazuh 5 rules
are written in Sigma format, so these rules would have to be rewritten first.

The installer prints the **admin password** at the end — save it.
(Later: `sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt`.)

Open `https://192.168.56.10` from your Windows host, accept the self-signed certificate warning,
log in as `admin`.

## Check

```bash
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard
```
All three must be `active (running)`.

## Troubleshooting

| Problem | Fix |
|---|---|
| Dashboard does not load | Wait 2–3 minutes after boot; check `wazuh-indexer` is running |
| Installer fails on RAM | Give the VM at least 4 GB |
| Cannot reach 192.168.56.10 | Check adapter 2 is host-only and the netplan IP is applied |

## Useful files

| Path | What |
|---|---|
| `/var/ossec/etc/ossec.conf` | Manager configuration |
| `/var/ossec/etc/rules/local_rules.xml` | **Your custom rules** |
| `/var/ossec/logs/alerts/alerts.json` | Every alert, one JSON per line |
| `/var/ossec/bin/wazuh-logtest` | Test how a log line is decoded and which rule fires |
