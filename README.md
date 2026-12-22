# Splunk BOTS v3 Investigations

Threat-hunting and incident investigations on Splunk's **Boss of the SOC v3 (BOTS v3)** dataset: about 1.9 million events from a simulated breach of **Frothly**, a fictional brewing company, across Windows endpoints, network traffic, AWS and Office 365.

Each investigation starts from raw logs, works out what happened with SPL, maps the activity to MITRE ATT&CK, and ends with an incident write-up in NIST SP 800-61 format.

## Environment

| Component | Detail |
|---|---|
| SIEM | Splunk Enterprise 10.6 (Free license) on an Azure Linux VM |
| Dataset | [BOTS v3](https://github.com/splunk/botsv3) pre-indexed data: 1,944,092 events, 107 sourcetypes |
| Add-ons | Splunk Add-ons for Microsoft Windows, Sysmon, AWS, Microsoft Office 365, Stream Wire Data |
| Other tools | CyberChef (payload decoding) |

Splunk Free cannot install apps from Splunkbase inside Splunk (no authentication feature), so the add-ons were downloaded from Splunkbase, copied to the server with `scp` and unpacked into `$SPLUNK_HOME/etc/apps`.

## Investigations

| # | Investigation | Key techniques | Severity |
|---|---|---|---|
| 01 | [Phishing to PowerShell Empire intrusion](investigations/01-empire-phishing-intrusion.md) | T1566.002, T1059.001, T1027, T1562, T1071.001, T1548.002, T1136.001, T1098 | High |

## Investigation 01 at a glance

A look-alike IT email (`it@frothly.com`, subject "Quarentined email") sent from the attacker's own server led two users to launch a PowerShell Empire stager from the Edge browser. The stager disabled Script Block Logging and AMSI, beaconed to a C2 server over HTTPS, and on one host escalated to SYSTEM with a `fodhelper` UAC bypass before creating a backdoor administrator account.

**Indicators of compromise**

| Type | Value |
|---|---|
| C2 / phishing server | `45.77.53.176` (ports 443, 3333) |
| Sender domain | `frothly.com` (look-alike of `froth.ly`) |
| Empire staging URI | `/admin/get.php` |
| User-Agent | `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko` |
| Backdoor account | `svcvnc` (added to local Administrators) |
| Compromised hosts | `ABUNGST-L`, `FYODOR-L` |

## Repository layout

```
investigations/   one write-up per investigation
screenshots/      numbered evidence screenshots
```

## Data source

The dataset is Splunk's public BOTS v3 release. All hosts, users, credentials and IP addresses in it are part of the simulated scenario.
