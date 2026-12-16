# Investigation — rule 100210 fired on `sudo`

| Field | Value |
|---|---|
| Date | 16 December 2026, 19:16 (UTC+2) |
| Detected by | Custom rule 100210, "Successful login directly as root" |
| Severity | 10 |
| Host | ubuntu-victim (192.168.56.20) |
| Verdict | **False positive**: normal `sudo` use by `omer` |
| Action | Rule corrected and tested |

## Summary

While looking for an SSH login in Wazuh, two level 10 alerts appeared for a direct root login.
Nobody had logged in as root. The original log showed a `sudo` session, opened while the Wazuh
agent was being installed. The rule was too broad.

## Investigation

1. Searched the events with `agent.name: "ubuntu-victim" and rule.groups: "sshd"`: three results,
   one normal SSH login and two alerts from rule 100210.
2. Opened one of the alerts. `data.srcip` was missing, and the description ended at "from".
3. Read `full_log`:

   ```
   sudo[3236]: pam_unix(sudo:session): session opened for user root(uid=0) by omer(uid=1000)
   ```

   The program is `sudo`, not `sshd`, and the user behind it is `omer`.
4. Both alerts have the same time, which matches the agent installation.

![The false positive in Wazuh](../screenshots/fp-100210-sudo-event.png)

## Cause

The rule used `<if_group>authentication_success</if_group>`. That group also contains the built-in
rule 5501 (PAM session opened), so every `sudo` command that opened a root session matched.

## Fix

```diff
-    <if_group>authentication_success</if_group>
+    <if_sid>5715</if_sid>
```

Rule 5715 is the built-in rule for a successful SSH login.

## Tests with `wazuh-logtest`

| Log line | Before | After |
|---|---|---|
| `sudo` session for root | 100210, level 10 | 5501, level 3 |
| SSH login as root (sample line) | 100210, level 10 | 100210, level 10 |

The noise is gone and the detection still works.

<img src="../screenshots/fp-100210-after-sudo.png" width="480" alt="After the fix: sudo matches rule 5501, level 3">
<img src="../screenshots/fp-100210-after-ssh.png" width="480" alt="After the fix: SSH root login matches rule 100210, level 10">

## Lessons learned

- Test a rule with events that must **not** match, not only with the one that should.
- A missing source IP on a "remote login" alert is a sign to read the original log.
- The log was in UTC and the dashboard in local time, a two-hour difference to keep in mind.
