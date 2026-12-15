# Exercise 3 — A brute force that succeeds

**Goal:** the most important SOC question is not "was there an attack?" but **"did it work?"**.
Correlate failures with a later success from the same IP.
**MITRE:** T1110.001 → T1078 Valid Accounts
**VMs:** wazuh, ubuntu-victim, kali

## Attack (from Kali)

Put the real password (`Summer2026`) at the end of the list:

```bash
printf "123456\npassword\nqwerty\nadmin\nletmein\nwelcome\nmonkey\ndragon\nfootball\nSummer2026\n" > list.txt
hydra -l labuser -P list.txt -t 1 ssh://192.168.56.20
ssh labuser@192.168.56.20            # "the attacker" logs in
whoami; id; sudo -l; cat /etc/passwd | tail -5      # typical first commands after access
```

## Detect

- Wazuh: filter `rule.id: 100200` (my custom rule) — level 13.
- Wazuh also ships a built-in rule with similar logic; search the alerts for
  *"followed by a success"* and compare the two.
- On the victim: `last -i | head` and `sudo grep "Accepted" /var/log/auth.log`.
- My Log Analyzer: the finding `success_after_failures` should be **CRITICAL**.

## Respond (practice it)

```bash
sudo passwd -l labuser                      # lock the account
sudo pkill -KILL -u labuser                 # kill its sessions
sudo iptables -I INPUT -s 192.168.56.40 -j DROP    # block the attacker IP
```
Then check: does the attacker's SSH session die? Can it reconnect?
(Remove the block afterwards: `sudo iptables -D INPUT -s 192.168.56.40 -j DROP`, `sudo passwd -u labuser`.)

## Questions

1. Why is "failures followed by success" more urgent than the brute force itself?
2. The rule uses `same_source_ip`. How could an attacker evade it? (Hint: guess from one IP, log in from another.)
   How would you detect that?
3. What would you check on the victim after confirming the login was the attacker? (persistence:
   `~/.ssh/authorized_keys`, `crontab -l`, new users, `/tmp`)
4. Write the incident report — this is the best one to show in an interview.
