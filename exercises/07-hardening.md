# Exercise 7 — Hardening: before & after

**Goal:** close the doors the earlier exercises used, prove it with my own audit tools, and
re-run the attacks to confirm they now fail. This is the "improve and harden security systems"
part of SecOps work.
**VMs:** all

## 1. Measure — before

**Windows VM** (admin PowerShell):
```powershell
.\Invoke-SecurityAudit.ps1 -Json -OutputPath C:\lab\before
.\tools\Export-FirewallRules.ps1 -OutFile C:\lab\before\firewall.json     # from firewall-analyzer
python -m fw_analyzer C:\lab\before\firewall.json --markdown C:\lab\before\firewall.md
```

**Ubuntu victim:**
```bash
sudo iptables-save > before-iptables.txt
python3 -m fw_analyzer before-iptables.txt
```

Save the scores.

## 2. Harden

**Ubuntu**
```bash
# SSH: keys only, no root, few attempts
sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/; s/^#\?PermitRootLogin.*/PermitRootLogin no/; s/^#\?MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
sudo systemctl restart ssh            # set up an SSH key for your own user FIRST

# Firewall: default deny, SSH only from the host
sudo iptables -A INPUT -i lo -j ACCEPT
sudo iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo iptables -A INPUT -s 192.168.56.1 -p tcp --dport 22 -j ACCEPT
sudo iptables -A INPUT -s 192.168.56.10 -j ACCEPT          # Wazuh server
sudo iptables -P INPUT DROP

sudo apt install -y fail2ban
```

**Windows** — fix the FAIL/WARN items from the audit report, for example:
```powershell
net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
```
and enable PowerShell Script Block Logging (Group Policy).

## 3. Measure — after

Run the same commands into an `after` folder and compare the scores and findings.

## 4. Re-attack

Repeat exercises 2 and 3 from Kali. Expected: hydra gets `connection refused`/timeouts, or
the account locks. Did any detection rule fire on the *blocked* attempts? Should it?

## 5. Deliverable

A short table for the README:

| Check | Before | After |
|---|---|---|
| Windows audit score | | |
| Firewall risk score (Ubuntu) | | |
| SSH brute force (exercise 2) | succeeded / detected | blocked |
| ... | | |

> Snapshot tip: take a VirtualBox snapshot named `hardened` — and roll back to `clean`
> whenever you want to run the attacks again.
