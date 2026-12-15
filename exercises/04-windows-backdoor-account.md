# Exercise 4 — Backdoor admin account on Windows

**Goal:** detect a classic persistence technique — the attacker creates a local user and adds
it to Administrators so they can come back later.
**MITRE:** T1136.001 Create Account: Local Account, T1098 Account Manipulation
**VMs:** wazuh, win-victim

## Prerequisite

Account-management auditing enabled on the Windows VM (see [docs/03-agents.md](../docs/03-agents.md)).
Check: `auditpol /get /subcategory:"{0CCE9235-69AE-11D9-BED3-505054503030}"`

## Attack (on the Windows VM, admin terminal — simulating an attacker who already has admin)

```powershell
net user support_svc P@ssw0rd123! /add
net localgroup Administrators support_svc /add
```
(On a Hebrew Windows the group is named differently. Language-independent version:)
```powershell
$admins = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
net localgroup $admins support_svc /add
```

## Detect

- Event Viewer → Windows Logs → Security: find **4720** and **4732**. Read the fields:
  who did it (Subject), which account (Target / Member), which group.
- Wazuh: `rule.id: 100300`, `100301`, and the correlation rule `100310`.
- Run my [Windows audit](https://github.com/Omer9120/windows-security-audit): the
  "Local Administrators group" check should now warn.

## Clean up

```powershell
net user support_svc /delete
```
Is there an event for the deletion? (4726)

## Questions

1. Why does rule 100301 match the group by **SID** (`S-1-5-32-544`) and not by name?
2. The attacker named the account `support_svc`. Why choose a name like that?
3. What other Event IDs would you monitor for account abuse? (4722 enabled, 4724 password reset,
   4728/4756 domain groups)
4. If the attacker cleared the Security log afterwards, which event would show it? (1102)
