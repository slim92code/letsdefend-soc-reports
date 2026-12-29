# SOC188 - Pass the Hash Attack Detected - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC188 · **EventID:** 138 · **Date:** 2023-04-18

| Field | Value |
|---|---|
| Alert name | SOC188 - Pass the Hash Attack Detected |
| Severity | Critical |
| Host | London-Server · 172.16.20.10 · Windows Server 2019 |
| Affected user | LetsDefend |
| File flagged | C:\Users\LetsDefend\Downloads\mimikatz_trunk\x64\Mimikatz.exe |
| EDR action | Detected |
| Alert time | 2023-04-18 10:36 AM |
| **Verdict** | **True Positive - active compromise; lateral movement attempted toward the Domain Controller, outcome unknown** |

---

## 1. Alert summary

The EDR fired on Mimikatz.exe executing on London-Server. The chain: brute-force initial access, Mimikatz download and execution, Pass-the-Hash (PtH) injection for a privileged account (Jack-Admin), and a PsExec lateral movement attempt toward the Domain Controller, within 30 minutes of the first brute-force attempt.

---

## 2. Triage questions

**Is this a false positive?** No. Mimikatz.exe, SHA256 `61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1`, scored 61/70 on VirusTotal. A Logon Type 9 (NewCredentials) event with a Network Account Name different from the session user was logged at the same second Mimikatz spawned `cmd.exe` in that new logon session.

**How did the attacker get in?** Logon brute force from 77.73.134[.]24 (VT 18/87 malicious; AbuseIPDB: Hacking category, Vienna, Austria). Five `User Login Failure` events from 10:07-10:20 AM, then `User Login Successful` at 10:25 AM for user `LetsDefend`.

**Which credential was stolen?** Jack-Admin, a privileged account. The EID 4624 at 10:34:42 shows `LetsDefend` as the interactive user and `Jack-Admin` as the Network Account Name.

**Did lateral movement succeed?** Unknown. PsExec was launched toward `\\Domain_Controller` at 10:36:26; no DC logs.

---

## 3. Investigation

**3.1 Initial access - brute force**

Log Management (OS logs) for London-Server shows five `User Login Failure` events for user `LetsDefend` from 77.73.134[.]24 at 10:07, 10:08, 10:09, 10:15 and 10:20 AM, then `User Login Successful` for the same user and source in the 10:25 AM entry (raw log dated 10:10 AM). Protocol and port not in logs; likely RDP given the interactive activity that follows (Chrome download, PowerShell). The account was not locked out.

**3.2 Malware delivery - Mimikatz via browser**

At 10:31 AM the proxy log recorded a connection from London-Server to hxxps://github[.]com/gentilkiwi/mimikatz/releases, destination 140.82.121[.]3:443. Sysmon EID 15 at 10:31:51 recorded creation of `mimikatz_trunk.zip:Zone.Identifier` (Chrome download). The archive was extracted to `C:\Users\LetsDefend\Downloads\mimikatz_trunk\`.

**3.3 Execution and credential dumping**

At 10:32:30, Sysmon EID 1 recorded Mimikatz.exe executing under user `EC2AMAZ-ILGVOIN\LetsDefend` (Product: mimikatz, Company: gentilkiwi, version 2.2.0.0, PID 6208). Mimikatz commands and LSASS access (Sysmon EID 10) are not in logs; the credential dump is inferred from the `Jack-Admin` logon two minutes later.

At 10:34:42, Sysmon EID 1 recorded `cmd.exe` spawning with parent `mimikatz.exe`, followed at 10:34:47 by `whoami.exe` (parent: `cmd.exe`). Both run in logon session `0x405E74`.

**3.4 Pass-the-Hash confirmation**

At 10:34:42 AM, EID 4624 logged a logon for user `LetsDefend` with Logon Type 9 (NewCredentials). The Network Account Name is `Jack-Admin` (Network Account Domain: `EC2AMAZ-ILGVOIN`, the server's own computer name). The logon session created by this event, `0x405E74`, is the one in which Mimikatz spawned `cmd.exe` at the same second. This matches Mimikatz `sekurlsa::pth`.

**3.5 Lateral movement attempt**

At 10:36:26, Sysmon EID 1 recorded PsExec.exe executing:

```
"C:\Users\LetsDefend\Downloads\PSTools\PsExec.exe" \\Domain_Controller cmd
```

Parent process: `powershell.exe`. This PsExec runs in logon session `0x3901E` (the original `LetsDefend` session), not the Type 9 session `0x405E74`, and has no `-u` switch, so use of the injected credentials is not shown. The alert fired at 10:36 AM.

---

## 4. IOCs

| Indicator | Type | Notes |
|---|---|---|
| 77.73.134[.]24 | IPv4 | Attacker - brute force origin; VT 18/87 malicious |
| 172.16.20.10 | IPv4 | Victim - London-Server |
| 140.82.121[.]3 | IPv4 | GitHub (github[.]com) - Mimikatz download destination; legitimate service |
| `61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1` | SHA256 | Mimikatz.exe - 61/70 VT malicious |
| hxxps://github[.]com/gentilkiwi/mimikatz/releases | URL | Mimikatz download source |
| LetsDefend | Account | Brute-forced; used to execute Mimikatz |
| Jack-Admin | Account | PtH target - Type 9 logon |
| C:\Users\LetsDefend\Downloads\mimikatz_trunk\x64\Mimikatz.exe | File path | Mimikatz executable |
| C:\Users\LetsDefend\Downloads\PSTools\PsExec.exe | File path | PsExec used for lateral movement attempt |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Initial Access | T1078.003 - Valid Accounts: Local Accounts | Brute-forced LetsDefend account *(PDF lists T1078)* |
| Credential Access | T1110.001 - Brute Force: Password Guessing | Five `User Login Failure` events 10:07-10:20 AM, one account *(PDF lists T1110)* |
| Credential Access | T1003.001 - OS Credential Dumping: LSASS Memory | Mimikatz run before the PtH logon; inferred *(PDF lists T1003)* |
| Lateral Movement | T1550.002 - Use Alternate Authentication Material: Pass the Hash | EID 4624 Logon Type 9, Network Account Name: Jack-Admin *(not in PDF - added)* |
| Lateral Movement | T1021.002 - Remote Services: SMB/Windows Admin Shares | PsExec to `\\Domain_Controller`; attempted, outcome unknown *(not in PDF - added)* |
| Execution | T1059.003 - Command and Scripting Interpreter: Windows Command Shell | cmd.exe spawned by Mimikatz *(PDF lists T1059)* |
| Execution | T1569.002 - System Services: Service Execution | PsExec service (PSEXESVC.exe) on the DC; attempted, outcome unknown *(not in PDF - added)* |

---

## 6. Timeline

| Time (UTC) | Event |
|---|---|
| 10:07 AM | Brute force begins from 77.73.134[.]24 - first `User Login Failure` for LetsDefend |
| 10:20 AM | Last of five logon failures (10:07, 10:08, 10:09, 10:15, 10:20) |
| 10:25 AM | `User Login Successful` - user LetsDefend, same source IP |
| 10:31 AM | Mimikatz downloaded from GitHub via Chrome - proxy log + EID 15 (Zone.Identifier) |
| 10:32:30 AM | Mimikatz.exe executed - Sysmon EID 1 |
| 10:34:42 AM | cmd.exe spawned by Mimikatz - Sysmon EID 1 |
| 10:34:42 AM | EID 4624 Logon Type 9 for Jack-Admin - Pass-the-Hash |
| 10:34:47 AM | whoami.exe executed (parent: cmd.exe) |
| 10:36:26 AM | `PsExec.exe \\Domain_Controller cmd` - lateral movement attempt |
| 10:36 AM | EDR alert fires - SOC188 triggered |

First brute-force attempt to lateral movement attempt: ~29 minutes.

---

## 7. Verdict

**True Positive - Active compromise with lateral movement attempt.**

The attacker brute-forced the `LetsDefend` account, downloaded and ran Mimikatz, injected the Jack-Admin hash (EID 4624 Logon Type 9), and within two minutes ran PsExec against the Domain Controller.

**Severity confirmed: Critical.** The Domain Controller was the lateral movement target. Whether the PsExec connection succeeded is unknown.

---

## 8. Containment & escalation

**Immediate (within the hour):**
- Isolate London-Server from the network.
- Determine whether the PsExec command at 10:36:26 succeeded: check Domain Controller logs for EID 4624 Logon Type 3 from 172.16.20.10 after 10:36 AM and for PSEXESVC.exe service creation.
- Disable and reset the `LetsDefend` and `Jack-Admin` accounts. Invalidate active sessions and Kerberos tickets.
- Block 77.73.134[.]24 at the perimeter firewall and check other hosts for inbound connections from this IP.

**Escalation:** Escalate to Tier 2 / IR immediately.

**Eradication:**
- Forensic copy of London-Server disk before reimaging.
- Credential rotation for all domain accounts.
- Restrict remote logon to the server: IP allowlisting or VPN for RDP and other remote-access services, account lockout policy (≥5 failures → 30-minute lockout), MFA where possible.
- Deploy Credential Guard on domain-joined servers.

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
