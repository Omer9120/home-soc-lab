# Exercise 1 — Port scan → Mini IDS → SIEM

**Goal:** detect reconnaissance with my own IDS and ship its alerts into Wazuh, the way
network sensors (Suricata, Zeek) feed a SIEM in a real SOC.
**MITRE:** T1046 Network Service Discovery
**VMs:** wazuh, ubuntu-victim, kali

## 1. Run Mini IDS on the victim

```bash
sudo apt install -y git python3
sudo git clone https://github.com/Omer9120/mini-ids /opt/mini-ids
sudo cp mini-ids.service /etc/systemd/system/          # from this repo: wazuh/mini-ids.service
sudo systemctl daemon-reload && sudo systemctl enable --now mini-ids
sudo systemctl status mini-ids
```

## 2. Ship the alerts to Wazuh

On the victim, add inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/mini-ids/alerts.jsonl</location>
</localfile>
```
```bash
sudo systemctl restart wazuh-agent
```

Make sure the custom rules (100100–100104) are installed on the server — see
[docs/04-custom-rules.md](../docs/04-custom-rules.md).

## 3. Attack (from Kali)

```bash
nmap -sS -p 1-1000 192.168.56.20         # SYN scan
nmap -sT -p 1-1000 192.168.56.20         # full-connect scan (like my Python scanner)
python3 port_scanner.py 192.168.56.20 -p 1-500     # my own scanner (adjust to its real arguments)
```

## 4. Detect

- On the victim: `tail -f /var/log/mini-ids/alerts.jsonl`
- In Wazuh: *Threat Hunting* → filter `rule.id: 100101`
- Open the alert and look at `data.source`, `data.message`, `rule.mitre.id`

## 5. Questions

1. How many seconds passed between the first SYN and the alert? Why?
2. Run `nmap -sS -T1 -p 1-50 192.168.56.20` (very slow). Was it detected? Why not, and what would you
   change in the detector (window / threshold) — and what is the cost of that change?
3. What is the difference between `-sS` and `-sT` in the packets the victim receives?
   (Hint: capture with `sudo tcpdump -i enp0s8 port 22` and compare.)
4. Why does the alert show only one IP even though hundreds of packets were sent?

## 6. Write the report
Copy [REPORT_TEMPLATE.md](REPORT_TEMPLATE.md), fill it in, add a screenshot of the Wazuh alert to `screenshots/`.
