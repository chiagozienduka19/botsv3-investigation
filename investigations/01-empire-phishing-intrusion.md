# Investigation 01: Phishing to PowerShell Empire Intrusion

> **Dataset:** Splunk BOTS v3 (simulated breach of the fictional company Frothly). Times are as displayed in Splunk on 2018-08-20. The report follows the incident handling lifecycle in NIST SP 800-61.

| Field | Value |
|---|---|
| Report ID | IR-2026-002 |
| Analyst | Chiagozie Nduka |
| Severity | High (two hosts compromised, one escalated to SYSTEM) |
| Status | Investigation complete |
| Compromised hosts | `ABUNGST-L` (user AlBungstein), `FYODOR-L` (user FyodorMalteskesko) |
| Initial access | Phishing email with a link, opened in Microsoft Edge |
| Attacker infrastructure | `45.77.53.176` (phishing sender and C2 server) |
| Tooling | PowerShell Empire |

---

## 1. Executive summary

At 09:48 an attacker sent 8 phishing emails from the look-alike address `it@frothly.com` with the subject "Quarentined email". Office 365 delivered all of them. Two users opened the lure in Microsoft Edge, which launched an encoded PowerShell Empire stager. The stager disabled PowerShell Script Block Logging and AMSI, then beaconed to the attacker's server `45.77.53.176` over HTTPS.

On `FYODOR-L` the attacker bypassed User Account Control with `fodhelper.exe`, gained a SYSTEM-level implant, and created a backdoor local administrator account named `svcvnc`. Three other recipients received the email but show no C2 activity.

---

## 2. Preparation

- **Data:** BOTS v3 pre-indexed dataset (1,944,092 events, 107 sourcetypes) loaded into Splunk.
- **Parsing:** Splunk Add-ons for Microsoft Windows, Sysmon, AWS, Office 365 and Stream Wire Data, so fields such as `Image`, `ParentImage`, `CommandLine` and `DestinationIp` are extracted.
- **Note:** the Sysmon add-on renames the dataset's Sysmon sourcetype to `XmlWinEventLog`, so Sysmon searches use that name.

![Dataset loaded](../screenshots/01-botsv3-sourcetypes.png)
![Sysmon fields parsed](../screenshots/02-sysmon-fields-parsed.png)

---

## 3. Detection and analysis

### 3.1 Starting point: hunting for discovery commands

A hunt for built-in Windows discovery tools (`netstat`, `wmic`, `whoami`, `net`, `ipconfig` and others) returned **575 process-creation events**. Most were noise: `NT AUTHORITY\SYSTEM` running `wmic os get LocalDateTime /value` and `netstat -nao | findstr LISTENING` across 8 to 9 hosts, consistent with a fleet monitoring script.

```spl
index=botsv3 sourcetype=XmlWinEventLog EventCode=1
  (Image="*netstat.exe" OR Image="*WMIC.exe" OR Image="*findstr.exe" OR Image="*whoami.exe" OR Image="*ipconfig.exe" OR Image="*net.exe" OR Image="*systeminfo.exe" OR Image="*tasklist.exe")
| table _time, host, User, ParentImage, Image, CommandLine
| sort _time
```

![575 raw discovery events](../screenshots/03-discovery-raw-575-events.png)

Grouping by user and command line and sorting by count (rarity analysis) reduced the 575 events to 12 unique commands and put the attacker's activity at the top.

```spl
index=botsv3 sourcetype=XmlWinEventLog EventCode=1
  (Image="*netstat.exe" OR Image="*WMIC.exe" OR Image="*findstr.exe" OR Image="*whoami.exe" OR Image="*ipconfig.exe" OR Image="*net.exe" OR Image="*systeminfo.exe" OR Image="*tasklist.exe")
| stats count, values(host) as hosts, min(_time) as first_seen by User, CommandLine
| convert ctime(first_seen)
| sort count
```

![Rarity analysis](../screenshots/04-discovery-rarity.png)

Rare commands from `AzureAD\FyodorMalteskesko` on `FYODOR-L` included `whoami /groups`, `net user /add svcvnc <password>` and `net localgroup administrators svcvnc /add`.

### 3.2 Process timeline on FYODOR-L

```spl
index=botsv3 sourcetype=XmlWinEventLog EventCode=1 host=FYODOR-L earliest="08/20/2018:09:45:00" latest="08/20/2018:10:45:00"
| table _time, User, ParentImage, Image, CommandLine
| sort _time
```

![FYODOR-L process timeline](../screenshots/05-fyodor-process-timeline.png)

The parent-child chain shows the browser launching PowerShell, which normal browsing never does:

```
browser_broker.exe  ->  powershell.exe -noP -sta -w 1 -enc <Base64>
```

![Encoded PowerShell launcher](../screenshots/06-encoded-powershell-launcher.png)

| Flag | Meaning |
|---|---|
| `-noP` | Skip the PowerShell profile |
| `-sta` | Single-threaded apartment |
| `-w 1` | Hidden window |
| `-enc` | Base64-encoded command |

This flag combination is the default PowerShell Empire launcher.

### 3.3 Payload analysis

The Base64 payload (5,312 characters) was extracted with `rex` and decoded in CyberChef with **From Base64** followed by **Decode text (UTF-16LE)**.

```spl
index=botsv3 sourcetype=XmlWinEventLog EventCode=1 host=FYODOR-L ParentImage="*browser_broker.exe" Image="*powershell.exe"
| rex field=CommandLine "-enc\s+(?<b64>\S+)"
| eval b64_length=len(b64)
| table b64_length, b64
```

![CyberChef recipe](../screenshots/07-cyberchef-decoded-payload.png)
![Decoded Empire stager](../screenshots/08-empire-stager-decoded.png)

| Stager behaviour | Evidence in the decoded script | MITRE |
|---|---|---|
| Disables Script Block Logging | `cachedGroupPolicySettings`, `EnableScriptBlockLogging = 0` | T1562.002 |
| Disables AMSI | `AmsiUtils`, `amsiInitFailed` set to `$true` | T1562.001 |
| Obfuscation | Random capitalisation (`PSVeRsiONTAbLE`, `ASseMBly`) | T1027 |
| Blends in as IE11 | Default Empire User-Agent string | T1071.001 |
| Downloads and runs stage 2 in memory | `DownloadData($ser + '/admin/get.php')`, RC4 decrypt, `IEX` | T1105, T1059.001 |

### 3.4 Command and control

```spl
index=botsv3 sourcetype=XmlWinEventLog EventCode=3 host=FYODOR-L Image="*powershell.exe"
| stats count, min(_time) as first_seen by DestinationIp, DestinationPort
| convert ctime(first_seen)
| sort first_seen
```

![C2 connections](../screenshots/09-c2-connections.png)

| Destination | Port | Connections | First seen | Interpretation |
|---|---|---|---|---|
| 45.77.53.176 | 443 | 3,849 | 10:01:46 | Empire C2 beaconing, 5 seconds after the launcher |
| 192.168.9.30 | 8080 | 1 | 10:45:17 | Internal connection from PowerShell |
| 45.77.53.176 | 3333 | 1 | 10:47:06 | Second connection to the attacker on a non-standard port |
| 192.168.9.30 | 80 | 1 | 11:44:38 | Internal connection from PowerShell |

### 3.5 Initial access: phishing email

A search for the C2 IP across all data showed it first appears in Office 365 message trace logs at 09:48.

```spl
index=botsv3 "45.77.53.176"
| stats count, min(_time) as first_seen, max(_time) as last_seen by host, sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort first_seen
```

![Scope across all data](../screenshots/10-scope-all-hosts.png)

```spl
index=botsv3 sourcetype="ms:o365:reporting:messagetrace" "45.77.53.176"
| table _time, SenderAddress, RecipientAddress, Subject, FromIP, Status
| sort _time
```

![Phishing email trace](../screenshots/11-phishing-email-trace.png)

| Field | Value |
|---|---|
| Time | 09:48:17 to 09:48:18 |
| Sender | `it@frothly.com` (look-alike of the real domain `froth.ly`) |
| Subject | "Quarentined email" |
| Sending IP | `45.77.53.176` (the same server as the C2) |
| Status | Delivered (8 of 8) |
| Recipients | `fyodor@froth.ly`, `bgist@froth.ly`, `bstoll@froth.ly`, `ghoppy@froth.ly`, and 4 copies to `ubuntu@ec2-52-38-112-145.us-west-2.compute.amazonaws.com` |

### 3.6 Scope: which hosts were infected

```spl
index=botsv3 sourcetype=XmlWinEventLog EventCode=3 DestinationIp="45.77.53.176"
| stats count, min(_time) as first_beacon by host, User
| convert ctime(first_beacon)
| sort first_beacon
```

![Infected hosts](../screenshots/12-infected-hosts.png)

| Host | User | Beacons | First beacon |
|---|---|---|---|
| ABUNGST-L | AzureAD\AlBungstein | 1,070 | 10:01:04 |
| FYODOR-L | AzureAD\FyodorMalteskesko | 1,839 | 10:01:46 |
| FYODOR-L | NT AUTHORITY\SYSTEM | 2,011 | 10:11:03 |

Bgist, Bstoll and Ghoppy received the email but show no C2 connections.

### 3.7 Full timeline

| Time | Host | Event | MITRE |
|---|---|---|---|
| 09:48:17 | Office 365 | 8 phishing emails delivered from `it@frothly.com` | T1566.002 |
| 10:01:04 | ABUNGST-L | First C2 beacon to 45.77.53.176:443 | T1071.001 |
| 10:01:41 | FYODOR-L | Edge (`browser_broker.exe`) launches encoded Empire stager | T1204.001, T1059.001, T1027 |
| 10:01:46 | FYODOR-L | First C2 beacon to 45.77.53.176:443 | T1071.001 |
| 10:07:03 | FYODOR-L | `whoami /groups` (privilege check) | T1033 |
| 10:07:04 | FYODOR-L | `fodhelper.exe` UAC bypass launches elevated encoded PowerShell | T1548.002 |
| 10:08:17 | FYODOR-L | `net user /add svcvnc` creates a local account | T1136.001 |
| 10:08:35 | FYODOR-L | `svcvnc` added to local Administrators | T1098 |
| 10:11:03 | FYODOR-L | SYSTEM-level implant begins beaconing | T1071.001 |
| 10:40:57 | FYODOR-L | `NETSTAT -an` (network discovery) | T1049 |
| 10:45:17 | FYODOR-L | PowerShell connects to internal host 192.168.9.30:8080 | (under review) |
| 10:47:06 | FYODOR-L | PowerShell connects to 45.77.53.176:3333 | T1071 |

---

## 4. Containment, eradication and recovery

The dataset is historical, so these are the recommended actions.

**Containment**
1. Isolate `ABUNGST-L` and `FYODOR-L` from the network, using EDR network isolation where available.
2. Block `45.77.53.176` and the domain `frothly.com` at the firewall, web proxy and email gateway.
3. Purge the "Quarentined email" messages from all mailboxes.

**Eradication**
1. Disable and then delete the `svcvnc` account on `FYODOR-L` after preserving evidence.
2. Reset passwords for AlBungstein and FyodorMalteskesko and revoke their Azure AD sessions.
3. Reimage `FYODOR-L`. The attacker had SYSTEM access, so the host cannot be trusted after cleanup.

**Recovery**
1. Re-enable and enforce Script Block Logging through Group Policy.
2. Monitor both hosts and accounts for renewed C2 traffic before returning them to service.

---

## 5. Post-incident activity

### What worked
- Sysmon process and network logging recorded the full chain from browser to backdoor account.
- Rarity analysis reduced 575 discovery events to 12 commands, with the attacker's at the top.

### Gaps
- The phishing email from a look-alike domain was delivered to every recipient.
- Encoded PowerShell launched from a browser ran without being blocked.
- Logging could be disabled from inside the attacker's PowerShell session.

### Recommendations

| Priority | Recommendation |
|---|---|
| High | Flag or quarantine email from look-alike domains such as `frothly.com` |
| High | Alert on `powershell.exe` with `-enc` or `-EncodedCommand` launched by a browser or Office process |
| High | Alert on `fodhelper.exe` spawning a child process (UAC bypass) |
| Medium | Alert on Windows events 4720 and 4732 for local account creation and admin group changes |
| Medium | Enable PowerShell Constrained Language Mode and AMSI protections through policy |

### Open questions
- `AlBungstein` was infected first but is not among the 8 recipients found by the C2 IP search. The delivery route to that user needs further review.
- The purpose of the internal connections from `FYODOR-L` to `192.168.9.30` (ports 8080 and 80) is not yet known.
- The single connection to `45.77.53.176:3333` may be a second listener or tool.
- Four copies of the email went to an AWS EC2 address, which may link to cloud activity elsewhere in the dataset.

---

## 6. Indicators of compromise

| Type | Value |
|---|---|
| IP address | `45.77.53.176` |
| Ports | 443, 3333 |
| Sender | `it@frothly.com` |
| Subject | "Quarentined email" |
| URI | `/admin/get.php` |
| User-Agent | `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko` |
| Account | `svcvnc` |
| Process chain | `browser_broker.exe` -> `powershell.exe -noP -sta -w 1 -enc` |
| Process chain | `powershell.exe` -> `fodhelper.exe` -> `powershell.exe` |
