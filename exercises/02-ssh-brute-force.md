# Exercise 2 — SSH brute force

**Goal:** see how a password-guessing attack looks in the logs, in Wazuh's built-in rules and in
my own Log Analyzer — and compare them.
**MITRE:** T1110.001 Password Guessing
**VMs:** wazuh, ubuntu-victim, kali

## Attack (from Kali)

A small wordlist that does **not** contain the real password:

```bash
printf "123456\npassword\nqwerty\nadmin\nletmein\nwelcome\nmonkey\ndragon\nfootball\niloveyou\n" > wrong.txt
hydra -l labuser -P wrong.txt -t 4 ssh://192.168.56.20
hydra -L /usr/share/wordlists/metasploit/unix_users.txt -p 123456 -t 4 ssh://192.168.56.20   # many users
```

## Detect

**1. Raw log on the victim**
```bash
sudo grep "Failed password" /var/log/auth.log | tail
sudo grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
```
(The second command counts failures per source IP — a classic one-liner.)

**2. Wazuh** — *Threat Hunting*, filter `rule.groups: authentication_failed` and then
`rule.groups: authentication_failures`. Find the single-failure rule and the
"multiple failures" (brute force) rule. Note their IDs and levels.

**3. My Log Analyzer**
```bash
sudo cp /var/log/auth.log /tmp/auth.log && sudo chmod 644 /tmp/auth.log
python3 -m log_analyzer /tmp/auth.log
```

## Questions

1. How many failures did it take before Wazuh's brute-force rule fired? Where is that number
   defined? (Hint: search the rule in *Management → Rules*.)
2. Compare Wazuh and my Log Analyzer: which one detected the "many users" attack as password
   spraying? Why?
3. Which `invalid user` names did hydra try? Why do real bots try these names?
4. Name three ways to stop this attack (configuration, not detection).
   Try one: install `fail2ban` on the victim and run the attack again.
