# 4. Installing and testing the custom rules

## Install

On the Wazuh server, copy the rules into `local_rules.xml`:

```bash
sudo cp local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t        # syntax check: no output = OK
sudo systemctl restart wazuh-manager
```

If `wazuh-analysisd -t` reports an error, read the line number it gives, fix the XML and
test again. **Never restart the manager with a broken rules file** — it will not start.

## Test a rule without attacking: `wazuh-logtest`

`wazuh-logtest` shows how a log line is decoded (phase 2) and which rule fires (phase 3):

```bash
sudo /var/ossec/bin/wazuh-logtest
```
Paste a line, for example:
```
Dec 14 22:35:25 ubuntu-victim sshd[2311]: Accepted password for labuser from 192.168.56.40 port 51234 ssh2
```
You will see the decoder (`sshd`), the extracted fields (`srcip`, `dstuser`) and the rule
that matched. This is how detection engineers test rules before deploying them.

## Rule anatomy

```xml
<rule id="100301" level="12">                 <!-- 100000-120000 is reserved for custom rules -->
  <if_group>windows</if_group>                <!-- only look at events already classified as Windows -->
  <field name="win.system.eventID">^4732$</field>      <!-- regex on a decoded field -->
  <field name="win.eventdata.targetSid">^S-1-5-32-544$</field>
  <description>User added to local Administrators: $(win.eventdata.memberSid)</description>
  <mitre><id>T1098</id></mitre>
  <group>persistence,privilege_escalation,</group>
</rule>
```

| Element | Meaning |
|---|---|
| `level` | 0–15. 0 = ignore, 3–7 = informational, 8–11 = suspicious, 12–15 = high priority |
| `if_sid` / `if_group` | Parent: this rule is checked only after the parent matched |
| `field` | Regex on a decoded field (JSON and Windows events are decoded automatically) |
| `frequency` + `timeframe` | Correlation: fire when the condition repeats N times in T seconds |
| `if_matched_group` | Correlation with *earlier* events of a group (used for "failures, then success") |
| `same_source_ip` | All correlated events must share the source IP |

> If a field name does not match in your Wazuh version, run the event through `wazuh-logtest`
> and copy the exact field name it shows. Field names are the most common reason a custom
> rule does not fire.
