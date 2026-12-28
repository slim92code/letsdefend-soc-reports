# SOC272 - DNS Tunneling / RDP Brute Force + Exfiltration - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC272 · **EventID:** 246 · **Date:** 2024-04-04

| Field | Value |
|---|---|
| Rule | Possible DNS Tunneling Detected |
| Severity | High → Critical (reassessed) |
| Host | Shirley · 172.16.20.191 · Windows 10 |
| Source IP (brute force) | 185.107.56[.]136 |
| Dest IP (DNS exfil) | 60.216.3[.]126 |
| Protocol | DNS (port 53) |
| EDR Action | N/A - network (DNS) alert |
| **Verdict** | **True Positive - confirmed compromise; DNS exfiltration script run with hard-coded data, file exfiltration not observed** |

---

## 1. Alert summary

~20 DNS queries from Shirley (172.16.20.191) to 60.216.3[.]126:53 within 2 minutes. The L1 note flagged a brute-force attempt against the same host minutes earlier. The DNS traffic is the last step of an RDP brute-force → initial access → defense evasion → exfiltration chain.

---

## 2. Triage questions

1. How many DNS queries, to what destination, and in what time window?
2. Is 60.216.3[.]126 a legitimate DNS server or a known-bad IP?
3. What was the brute-force source and did it succeed?
4. What commands did the attacker run after gaining access?
5. What data was being exfiltrated, and how?

---

## 3. Investigation

**3.1 DNS traffic volume**

Firewall logs: 172.16.20.191 → 60.216.3[.]126:53 (UDP), 20 connections in the 10:03-10:04 window, all outbound (Company Network → Internet), each from a different source port.

**3.2 Threat intelligence on 60.216.3[.]126**

- AbuseIPDB: 3,554 reports from 329 distinct sources, 100% confidence of abuse. Recent report categories: Brute-Force, SSH (reporter comments reference sshd and SMTP - postfix/submission, nginx-mua - activity). ISP: Shandong WanDeFu (China Unicom), Jinan, China.
- VirusTotal: 10/90 engines flagged (Abusix=Malicious, BitDefender=Phishing, CyRadar=Malicious, Fortinet=Malware, CriminalIP=Malicious, SOCRadar=Malicious).

Not a legitimate DNS server.

**3.3 RDP brute force - initial access**

OS logs (Windows Security events, dest port 3389) from 185.107.56[.]136 to 172.16.20.191, starting 09:54 AM:

- 09:54 AM: EventID 4625 - logon failure, error `0xC000006A` ("user name is correct but the password is wrong"), username: `LetsDefend`.
- Repeated attempts 09:54-09:58 AM.
- 09:58 AM: EventID 4624 - successful logon, Logon Type 10 (RemoteInteractive/RDP), username: `LetsDefend`, source: 185.107.56[.]136.

Brute force succeeded.

**3.4 Post-compromise terminal history (09:58-10:04 AM)**

Endpoint Security terminal history for Shirley (16 entries), in order:

| Time | Command | Purpose |
|---|---|---|
| 09:58:56 | `whoami` | Logged-on user |
| 09:59:02 | `whoami /groups` | Group membership |
| 09:59:28 | `cd C:\Windows\System32\config` | SAM/SYSTEM hive folder |
| 09:59:44 | `Get-Content .\SavedConfigHash.txt` | Read hash file |
| 09:59:59 | `cd C:\Users\LetsDefend\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\` | PowerShell history folder |
| 10:00:14 | `Get-Content .\ConsoleHost_history.txt` | Read PowerShell history |
| 10:00:32 | `cd C:\Users\LetsDefend\AppData\Local\Google\` | Chrome profile data |
| 10:00:42 | `cd .\Chrome\` | Chrome application data |
| 10:00:47 | `cd '.\User Data\'` | Chrome user profile folder |
| after 10:00:47 | `New-Item -Path "...\Downloads\test.txt" -ItemType file` | Create staging file |
| after 10:00:47 | `cd C:\Users\LETSDE~1\Downloads` | Staging dir |
| after 10:00:47 | `Set-MpPreference -DisableRealtimeMonitoring $true; Set-MpPreference -DisableScriptScanning 1; netsh firewall set opmode disable; netsh Advfirewall set allprofiles state off` | Disable Defender real-time + script scanning + Windows Firewall |
| ~10:03 | `.\test.py` | Run DNS exfiltration script |

The last four commands have no timestamps. The `.\test.py` time is inferred from the start of the DNS traffic (10:03 AM).

**3.5 The exfiltration script (test.py)**

Python script found in `C:\Users\LETSDE~1\Downloads\`:
- Opens a standard UDP socket (`SOCK_DGRAM`) for each packet
- Breaks data into 62-byte chunks
- Builds a DNS query with a fixed `www[.]example[.]com` A/IN question and appends each length-prefixed chunk after the question section
- Sends to `60.216.3[.]126:53`; the whole text is sent 10 times, with `time.sleep(0.1)` between packets

The data in the script is a hard-coded text string, not file content. Exfiltration of the files read in 3.4 was not observed. A Wireshark capture of `test.py` re-run in the lab (source 172.31.20.215) shows 138-byte DNS packets with a shorter 92-byte final chunk every tenth packet, plaintext visible in the hex dump.

One pass of the text is 10 packets, so the script as written sends about 100 packets (10 passes). The firewall logged 20 connections. The logs do not explain the difference.

---

## 4. IOCs

| Type | Value |
|---|---|
| IPv4 (brute force / RDP) | 185.107.56[.]136 |
| IPv4 (DNS exfil destination) | 60.216.3[.]126 |
| Host | Shirley / 172.16.20.191 |
| Compromised account | LetsDefend |
| File | C:\Users\LETSDE~1\Downloads\test.py |
| File | C:\Users\LETSDE~1\Downloads\test.txt |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Initial Access | T1133 - External Remote Services | RDP (3389) exposed to internet |
| Initial Access | T1078.003 - Valid Accounts: Local Accounts | Account `LetsDefend` brute-forced; not a built-in default account *(PDF lists T1078.001 - corrected)* |
| Credential Access | T1110.001 - Brute Force: Password Guessing | ~4 mins of EID 4625 (0xC000006A, same username) before success |
| Collection | T1005 - Data from Local System | SAM hive path, PowerShell history, Chrome AppData browsed *(not in PDF - added)* |
| Discovery | T1033 - System Owner/User Discovery | `whoami` *(not in PDF - added)* |
| Discovery | T1069.001 - Permission Groups Discovery: Local Groups | `whoami /groups` *(not in PDF - added)* |
| Execution | T1059.001 - Command and Scripting Interpreter: PowerShell | Defender disable commands |
| Execution | T1059.006 - Command and Scripting Interpreter: Python | `test.py` DNS exfil script |
| Defense Evasion | T1562.001 - Impair Defenses: Disable or Modify Tools | `Set-MpPreference -DisableRealtimeMonitoring $true` *(PDF lists T1562.002 - corrected)* |
| Defense Evasion | T1562.004 - Impair Defenses: Disable or Modify System Firewall | `netsh Advfirewall set allprofiles state off` |
| Exfiltration | T1048.003 - Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | UDP/DNS packets to 60.216.3[.]126:53 |

---

## 6. Timeline

| Time | Event |
|---|---|
| 2024-04-04 09:54 AM | RDP brute force begins, 185.107.56[.]136 → Shirley:3389 |
| 09:54-09:57 AM | Multiple EID 4625 failures (valid username, wrong password) |
| 09:58 AM | EID 4624 - successful RDP logon, user `LetsDefend` |
| 09:58-10:00 AM | Attacker enumerates groups, reads `SavedConfigHash.txt` in `System32\config` and the PowerShell history, browses to the Chrome User Data folder |
| after 10:00:47 AM | test.txt created in Downloads, then Defender + firewall disabled via PowerShell (no timestamps) |
| ~10:03 AM | test.py run from Downloads (delivery not observed) |
| 10:03-10:04 AM | DNS exfiltration: 20 queries to 60.216.3[.]126:53 in 2 minutes |
| 10:04 AM | SOC272 alert fires |

---

## 7. Verdict

**True Positive - confirmed full-chain attack.**

RDP brute force → valid account compromised → data collection → defense evasion → DNS exfiltration script run, all within 10 minutes. The script sent a hard-coded text string; exfiltration of the files the attacker read was not observed.

Severity raised from High to Critical: successful RDP brute force on an internet-exposed port, Defender and firewall disabled, exfiltration channel used.

Two attacker IPs were used: 185.107.56[.]136 for RDP, 60.216.3[.]126 for DNS exfil.

---

## 8. Containment & escalation

**Immediate L1 actions:**
- Host Shirley (172.16.20.191) isolated via endpoint containment.

**Escalate to L2 with:**
- `test.py` preserved for analysis
- Confirm what data was in scope (files in the LetsDefend user profile, Chrome saved passwords, PS history contents)
- Scope of the `LetsDefend` account - what other systems can it authenticate to?
- Check for other hosts that communicated with 185.107.56[.]136 or 60.216.3[.]126
- Full disk image of Shirley before remediation

**Remediation:**
- Disable or firewall-restrict RDP (3389) from the internet
- Enforce account lockout policy
- Force password reset for `LetsDefend` account and audit all accounts on the host
- Remove `test.py` and `test.txt`; re-enable Defender and firewall before bringing the host back online
- Block 185.107.56[.]136 and 60.216.3[.]126 at the perimeter

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
