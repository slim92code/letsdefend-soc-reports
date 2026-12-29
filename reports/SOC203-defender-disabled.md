# SOC203 - Microsoft Defender Real-Time Protection Disabled - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC203 · **EventID:** 154 · **Date:** 2023-05-31

| Field | Value |
|---|---|
| Alert name | SOC203 - Microsoft Defender Real-time protection was disabled (Possible Malware Activity) |
| Severity | High → **Critical** (reassessed) |
| Host | Richard · 172.16.17.89 · Windows 10 · Domain: LetsDefend |
| EDR action | Disabled |
| Alert time | 2023-05-31 09:14 AM |
| Alert trigger | EventID 5001 - Defender real-time protection scanning was disabled |
| **Verdict** | **True Positive - endpoint compromised; credential harvester executed, its output files not observed** |

---

## 1. Alert summary

Defender real-time protection was disabled on the Windows 10 host Richard at 09:14 AM, two minutes after a successful RDP brute-force login from 146.70.45[.]86. The attacker then downloaded LaZagne and ran it against all local password stores, with output set to the Desktop.

---

## 2. Triage questions

**Is this a false positive?** No. RDP brute force → successful login → Defender disabled → credential harvester downloaded and executed, seen in OS logs, proxy logs and Sysmon EID 1.

**Who disabled Defender?** EventID 5001 records `Username: SYSTEM`, because the Defender service logs its own state changes as SYSTEM. It happened during the attacker's RDP session as Richard.

**Did the credential harvest succeed?** `laZagne.exe all -oA -output C:\Users\Richard\Desktop` was executed at 09:17:24 AM (Sysmon EID 1). Output files not observed; harvest inferred from the command.

**Did the malware spread to other hosts?** No. The LaZagne SHA256 was found only on Richard (172.16.17.89) in Endpoint Security.

**Is 146.70.45[.]86 a known malicious IP?** Not confirmed. VT 0/87, AbuseIPDB 1 report (Web App Attack, one month prior), ISP M247 Europe SRL (Miami, FL - data center/hosting provider).

---

## 3. Investigation

**3.1 Initial access - RDP brute force**

OS logs show repeated RDP authentication failures from 146.70.45[.]86 to 172.16.17.89 (port 3389), all with error code `0xC000006A` (valid username, wrong password). Log Management lists five RDP events from this IP, all at 09:11-09:12 AM, the last one a successful logon. At 09:12 AM, EID 4624 with Logon Type 10 (RemoteInteractive / RDP) was recorded for user `Richard`, source IP 146.70.45[.]86.

**3.2 Defense evasion - Defender disabled**

At 09:14 AM, EventID 5001 was written to `Applications and Services → Microsoft → Windows → Windows Defender → Operational`:

```
Username: SYSTEM
Product: Microsoft Defender Antivirus
EventID: 5001
Event Name: Microsoft Defender Antivirus Real-time Protection scanning for malware and other potentially unwanted software was disabled
```

This event triggered the SOC203 alert.

**3.3 Tool delivery - LaZagne via browser**

At 09:15:46 AM, Endpoint Security recorded `chrome.exe` with referrer `hxxps://github[.]com/AlessandroZ/LaZagne/releases` and target file `C:\Users\Richard\Downloads\LaZagne.exe` (user Richard). The proxy log shows a request to the same page at 09:16:43 AM (destination 140.82.121[.]3:443).

**LaZagne.exe SHA256:** `3CC5EE93A9BA1FC57389705283B760C8BD61F35E9398BBFA3210E2BECF6D4B05`
VirusTotal: 46/70 malicious (threat label `hacktool.lazagne/python`; categories: hacktool, trojan, pua).

**3.4 Execution and credential harvest**

At 09:16:23 AM, `cmd.exe` was opened (`C:\Windows\System32\cmd.exe`, user: Richard).

At 09:17:24 AM, Sysmon EID 1 recorded LaZagne (image `C:\Users\Richard\Downloads\LaZagne.exe`, user `Richard`) with the command:

```
laZagne.exe all -oA -output C:\Users\Richard\Desktop
```

- `all` - every supported application module
- `-oA` - output in all formats
- `-output C:\Users\Richard\Desktop` - output directory

Output files not observed.

---

## 4. IOCs

| Indicator | Type | Notes |
|---|---|---|
| 146.70.45[.]86 | IPv4 | Attacker - RDP brute force; VT 0/87; AbuseIPDB 1 report (Web App Attack), data center IP |
| 172.16.17.89 | IPv4 | Victim - Richard (Windows 10) |
| `3CC5EE93A9BA1FC57389705283B760C8BD61F35E9398BBFA3210E2BECF6D4B05` | SHA256 | LaZagne.exe - 46/70 VT malicious |
| hxxps://github[.]com/AlessandroZ/LaZagne/releases | URL | LaZagne download source |
| C:\Users\Richard\Downloads\LaZagne.exe | File path | LaZagne executable |
| C:\Users\Richard\Desktop\ | Path | LaZagne output directory |
| Richard | Account | Brute-forced RDP account |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Initial Access | T1133 - External Remote Services | RDP exposed to internet |
| Credential Access | T1110.001 - Brute Force: Password Guessing | EID 4625, error 0xC000006A *(PDF lists T1110)* |
| Defense Evasion | T1562.001 - Impair Defenses: Disable or Modify Tools | EventID 5001 *(not in PDF - added)* |
| Execution | T1059.003 - Command and Scripting Interpreter: Windows Command Shell | cmd.exe used to run LaZagne *(PDF lists T1059)* |
| Credential Access | T1555 - Credentials from Password Stores | `laZagne.exe all` |

---

## 6. Timeline

| Time | Event |
|---|---|
| 09:11 AM | RDP brute force begins from 146.70.45[.]86 - EID 4625 failures, error 0xC000006A |
| 09:12 AM | RDP login success - EID 4624 Logon Type 10 (RemoteInteractive), user Richard |
| 09:14 AM | Defender real-time protection disabled - EventID 5001; SOC203 alert fires |
| 09:15:46 AM | Chrome downloads LaZagne from GitHub (Endpoint Security, referrer: GitHub LaZagne releases) |
| 09:16:23 AM | cmd.exe opened under user Richard |
| 09:16:43 AM | Proxy log: request to the GitHub LaZagne releases page (140.82.121[.]3:443) |
| 09:17:24 AM | LaZagne.exe executed: `all -oA -output C:\Users\Richard\Desktop` |

First brute-force attempt to LaZagne execution: approximately 6 minutes.

---

## 7. Verdict

**True Positive - Confirmed endpoint compromise; credential harvester executed (output files not observed).**

Severity raised from High to Critical. The attacker brute-forced RDP, disabled Defender and ran a credential harvester against every password store on the host. Credentials stored in browsers, email clients and other applications on Richard are treated as compromised. The host is domain-joined, so cached domain credentials may be included.

---

## 8. Containment & escalation

**Immediate:**
- Isolate Richard (172.16.17.89) via Endpoint Security containment.
- Block 146.70.45[.]86 at perimeter firewall and search other endpoints for inbound connections from this IP.
- Reset the `Richard` domain account and invalidate active sessions. Notify owners of services whose credentials were stored on the host.
- Recover the LaZagne output files from `C:\Users\Richard\Desktop\` before reimaging.

**Escalation:** Escalate to Tier 2 / IR. Scope of impacted accounts is unknown until the output files are reviewed. Domain credentials in the dump are a lateral movement path.

**Eradication:**
- Reimage Richard after forensic collection. Preserve Sysmon logs and the LaZagne output files.
- Re-enable Defender and audit all endpoints for EventID 5001 in the Windows Defender Operational log over the past 30 days.

**Hardening:**
- Do not expose RDP to the internet. Put it behind a VPN or restrict to known management IPs. Add account lockout for RDP (≥5 failures → lockout).
- Enforce MFA on all remote access paths.
- Enable Tamper Protection and enforce Defender settings via Intune or Group Policy.
- Treat EventID 5001 as a high-priority alert.

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
