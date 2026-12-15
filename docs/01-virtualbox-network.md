# 1. VirtualBox and the lab network

## Requirements

- Windows PC with virtualization enabled in BIOS (Intel VT-x / AMD-V)
- 16 GB RAM recommended (8 GB works if you run 2–3 VMs at a time)
- ~120 GB free disk
- [VirtualBox](https://www.virtualbox.org/wiki/Downloads)

## Downloads

| VM | Image |
|---|---|
| Wazuh server, Ubuntu victim | Ubuntu Server 24.04 LTS ISO — ubuntu.com/download/server |
| Windows victim | Windows 10/11 Enterprise **evaluation** (free, 90 days) — Microsoft Evaluation Center |
| Kali | Kali Linux **VirtualBox image** (pre-built `.vbox`) — kali.org/get-kali |

## Network design

Every VM gets **two network adapters**:

| Adapter | Type | Purpose |
|---|---|---|
| 1 | NAT | Internet access for installing packages (can be disabled after setup) |
| 2 | Host-only (`192.168.56.0/24`) | Isolated lab network: agents ↔ Wazuh, attacks |

Create the host-only network: VirtualBox → *File → Tools → Network Manager → Host-only Networks*
→ Create. Set IPv4 `192.168.56.1/24` and **disable** its DHCP server (we use static IPs).

> Never use "Bridged" for the victims: they have weak passwords on purpose and would be
> reachable from your home network.

## Static IPs

| VM | IP (adapter 2) |
|---|---|
| wazuh | 192.168.56.10 |
| ubuntu-victim | 192.168.56.20 |
| win-victim | 192.168.56.30 |
| kali | 192.168.56.40 |

**Ubuntu** — `/etc/netplan/60-lab.yaml` (the host-only interface is usually `enp0s8`; check with `ip a`):

```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      addresses: [192.168.56.20/24]
```
```bash
sudo chmod 600 /etc/netplan/60-lab.yaml
sudo netplan apply
ip a show enp0s8
```

**Windows** — Settings → Network → the second Ethernet adapter → IP: `192.168.56.30`,
mask `255.255.255.0`, no gateway (the NAT adapter provides internet).

**Kali** — `sudo nmcli con mod "Wired connection 2" ipv4.method manual ipv4.addresses 192.168.56.40/24 && sudo nmcli con up "Wired connection 2"`
(check the connection name with `nmcli con show`).

## Check

From Kali: `ping -c 2 192.168.56.20` and `ping -c 2 192.168.56.10` should answer.
Windows blocks ping by default — that is fine.

## Snapshots

After each VM is installed and working, take a snapshot (*Machine → Take Snapshot*,
name it `clean`). After an exercise you can roll back in seconds — exactly how analysts
reset malware-analysis machines.
