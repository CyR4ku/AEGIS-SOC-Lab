# AEGIS | Home SOC lab

I built AEGIS in VMware Workstation to practice investigating events across a firewall, a Windows domain and a Linux web server. My first end-to-end test was simple enough to check by hand. I requested five missing pages on Nginx and followed the evidence all the way to Telegram.

![OPNsense connecting LAN, DMZ, SOC and TESTING with Wazuh and n8n](docs/network.png)

[Read the 15-page walkthrough](docs/walkthrough.pdf) · [View the web rules](wazuh/etc/rules/aegis_web_rules.xml) · [Inspect the integration](integration/custom-aegis-n8n)

## The test that made me check the archive

At 14:08:20 UTC, all five requests appeared in the Wazuh archive under rule `100740`. I was waiting for a notification, but at that stage the integration only forwarded `100741`. Checking the rule ID narrowed the problem down to correlation before I changed anything in n8n.

I repeated the test with a two-second pause. This time I found four earlier records in `previous_output` and the fifth in `full_log`. I could verify the result by counting the requests. The cause of the earlier burst behavior remains open.

![Level 11 Telegram notification from synthetic manager validation, rule 100799](docs/alert.png)

The screenshot records the final synthetic manager validation with rule 100799 at level 11. The notification policy forwards Wazuh levels 11–15. Rule 100741 remains level 7 and is available in Wazuh and the dashboard.

## Lab layout

| Zone | Machines | What I collected |
| --- | --- | --- |
| LAN | DC01 and CLIENT01 | Windows Security and Sysmon events |
| DMZ | WEB01 | Nginx access logs |
| SOC | SIEM01 | Wazuh 4.14.12, firewall syslog and n8n |
| TESTING | TEST01 | Controlled traffic for isolated tests |

OPNsense routes traffic between zones. Three agents report over TCP 1514. The firewall sends filterlog and Suricata EVE over TCP 514. I used a local webhook on SIEM01 and reached the n8n editor through an SSH tunnel.

## Detection results

| Rules | Coverage | Evidence |
| --- | --- | --- |
| 100700 | Suricata EVE alerts | Live |
| 100701, 100702 | Suricata severity 1 and 2 | Synthetic |
| 100710 | Blocked workstation-to-DMZ HTTP | Live |
| 100721 | Repeated failed Windows logons | Synthetic logic test. One live failure matched 60122. |
| 100722 | Domain Admins membership change | Synthetic SID check. Live membership test used an ordinary group. |
| 100730 | PowerShell telemetry marker | Live |
| 100740, 100741 | Individual and repeated Nginx 404s | Live, including Telegram delivery |
| 100750 | Firewall source IP on a lab IOC list | Synthetic positive and negative controls |

![Saved search with five firewall records, one process marker and one web alert](docs/dashboard.png)

## Repeating the web check in a lab

My web agent collected `/var/log/nginx/access.log`. Run this on the Nginx host with the web rules loaded and a site that returns 404 for unknown paths.

```bash
test_id=$(date +%s)
for n in 1 2 3 4 5; do
  curl -sS -o /dev/null -w 'HTTP %{http_code}\n' \
    "http://127.0.0.1/aegis-n8n-spaced-$test_id-$n"
  sleep 2
done
```

Look for the unique paths in `wazuh-archives-*` and search `wazuh-alerts-*` for `rule.id:"100741"`. For my dashboard I used this DQL query.

```text
rule.id:"100710" OR rule.id:"100730" OR rule.id:"100741"
```

## Notification policy

The manager integration uses `<level>11</level>`. The Python script validates levels 11–15 and posts the host, rule ID, description, level, timestamp and selected IP/user fields to the local authenticated webhook. The n8n workflow follows `Webhook → If → Code in JavaScript → Telegram`.

The If node compares `Number($json.body?.rule?.level ?? 0)` with 11 using **is greater than or equal to**. Its true branch formats the message. The false branch ends processing. Levels 11–12 use the High title and 13–15 use Critical. These titles are presentation choices for this workflow. Times are shown in Asia/Baku.

I checked the boundary through the webhook and the integration script, then injected two synthetic JSON events into the manager analysis queue using temporary rules. Wazuh recorded rule 100798 at level 10 and rule 100799 at level 11. Telegram delivery for 100799 was confirmed at 23:04:21 UTC on 25 December 2026, displayed as 03:04:21 Baku on 26 December. The temporary rules are excluded from this repository. Their removal was instructed after validation and is a final local cleanup check.

All ten permanent custom lab rules have levels 5–10. Their alerts remain available in Wazuh. Future built-in or custom alerts at level 11 or above follow the notification policy. The Nginx loop above validates detection and dashboard collection under the final settings.

## Reusing the files

- **Wazuh** — The [rules](wazuh/etc/rules), [decoder](wazuh/etc/decoders) and [IOC list](wazuh/etc/lists) follow the paths under /var/ossec. Check rule ID collisions and adjust the host names and IPs. Register `etc/lists/aegis-ioc-ip` in the manager ruleset. Rule 100722 contains a sample SID. Use the RID 512 lookup on page 8 to substitute your own domain’s group SID. Validate with `wazuh-analysisd -t` before applying changes.
- **Sysmon** — The [XML](sysmon/aegis-sysmon.xml) is the DC01 export. Compare the active configuration on each endpoint before reusing it.
- **n8n** — The [workflow](integration/workflow.json) is an inactive template. Set the Telegram chat ID, attach your own Telegram and Header Auth credentials, then publish. The header name is `X-AEGIS-Webhook-Key`.
- **Manager integration** — The [XML block](integration/wazuh-n8n-integration.xml) belongs inside ossec.conf. The script runs as `/var/ossec/integrations/custom-aegis-n8n` with owner root:wazuh and mode 750. Supply your shared key locally at `/var/ossec/etc/aegis-n8n.key` with owner root:wazuh and mode 640. The loopback URL assumes both services share the host network. Validate with `wazuh-integratord -t`.

The public template still needs an import test in a fresh environment. The screenshots document the original lab.

Raul Mahmud · December 2026
