# SOC262 - ScreenConnect Auth Bypass (CVE-2024-1709) - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC262 · **EventID:** 229 · **Date:** 2024-02-22

| Field | Value |
|---|---|
| Rule | ScreenConnect Authentication Bypass Exploitation Detected (CVE-2024-1709) |
| Severity | High |
| Host | ScreenConnect Server 23.9.7 · 172.16.17.65 · Windows Server 2019 |
| Source IP | 118.69.65[.]60 |
| EDR Action | Allowed |
| **Verdict** | **True Positive - confirmed exploitation, rogue admin account created** |

---

## 1. Alert summary

HTTP GET to `172.16.17.65:8040/SetupWizard.aspx/` from external IP `118.69.65[.]60`, matching the CVE-2024-1709 exploitation pattern. In ScreenConnect ≤ 23.9.7 a trailing path segment after `SetupWizard.aspx` lets an unauthenticated user re-run the setup wizard and create an admin account.

---

## 2. Triage questions

1. Did the request actually succeed, or was it blocked/reset?
2. Was a new admin account created in `User.xml`?
3. Is there any post-exploitation process activity on the server?
4. Is `118.69.65[.]60` known-malicious or a pentest IP?
5. Is this a planned test?

---

## 3. Investigation

**3.1 Traffic analysis**

Firewall logs show four connections from `118.69.65[.]60` to `172.16.17.65:8040` between 13:28-13:39 on 2024-02-22. Raw log for the triggering request:

```
Request URL:           172.16.17.65:8040/SetupWizard.aspx/
User-Agent:            python-requests/2.28.1
Request Method:        GET
Device Action:         Permitted
HTTP Response Status:  200
```

The request was permitted and returned HTTP 200. User-Agent `python-requests/2.28.1` points to a script. Direction: Internet → Company Network.

**3.2 Threat intelligence**

`118.69.65[.]60` was flagged by 8 VirusTotal engines and is listed in LetsDefend threat feeds. No planned-test email found for this date.

**3.3 Endpoint - rogue account created**

The Windows Security log on the server (Event ID 4663) shows `ScreenConnect.Service.exe` deleting an `.xml` file in `C:\Windows\Temp\ScreenConnect\23.9.7.8804\` at 13:40:17 (Access: DELETE). Huntress lists this event as a detection method for CVE-2024-1709.

`C:\Program Files (x86)\ScreenConnect\App_Data\User.xml` was then modified, adding:

```
Username:  VdEPyNT
Email:     VdEPyNT[@]gmail[.]com
Role:      Control Administrator
Created:   2024-02-22T13:40:18.7513699Z
```

`Control Administrator` is the highest ScreenConnect role.

**3.4 Process chain**

At 13:28:20, `csc.exe` (`C:\Program Files (x86)\ScreenConnect\Bin\roslyn\csc.exe`, PID 4620, SYSTEM) was spawned by `ScreenConnect.Service.exe` with a `Temporary ASP.NET Files\...cmdline` argument. This is ASP.NET page compilation at the time of the first two requests, not evidence of a payload.

**3.5 Was the attack successful?**

Yes. HTTP 200 and a new `Control Administrator` account in `User.xml`.

---

## 4. IOCs

| Type | Value |
|---|---|
| IPv4 | 118.69.65[.]60 |
| URI | 172.16.17.65:8040/SetupWizard.aspx/ |
| Username | VdEPyNT |
| Email | VdEPyNT[@]gmail[.]com |
| File | C:\Program Files (x86)\ScreenConnect\App_Data\User.xml |
| File | C:\Windows\Temp\ScreenConnect\23.9.7.8804\7c2ab463-b95c-43c0-82fe-5f323f69b948.xml |
| CVE | CVE-2024-1709 |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Initial Access | T1190 - Exploit Public-Facing Application | CVE-2024-1709 against ScreenConnect 23.9.7 |
| Persistence | T1136.001 - Create Account: Local Account | "VdEPyNT" in User.xml *(PDF lists T1136)* |
| Privilege Escalation | T1068 - Exploitation for Privilege Escalation | Control Administrator without credentials |

*Not mapped from PDF: T1562 - Impair Defenses. The temp `.xml` is deleted by ScreenConnect.Service.exe itself as part of the setup flow, so the EID 4663 event is an artifact of the exploit and a detection point, not attacker defense evasion.*

---

## 6. Timeline

| Time (UTC) | Event |
|---|---|
| 2024-02-22 13:28 | First two firewall hits: 118.69.65[.]60 → 172.16.17.65:8040 |
| 2024-02-22 13:28:20 | csc.exe (ASP.NET page compilation) spawned by ScreenConnect.Service.exe |
| 2024-02-22 13:31 | Third firewall hit |
| 2024-02-22 13:39 | Alert trigger - GET /SetupWizard.aspx/, HTTP 200, Device Permitted |
| 2024-02-22 13:40:17 | EID 4663 - temp .xml deleted by ScreenConnect.Service.exe |
| 2024-02-22 13:40:18 | Rogue admin VdEPyNT created in User.xml |

---

## 7. Verdict

**True Positive - confirmed exploitation.** HTTP 200 returned and a rogue `Control Administrator` account was created. The attacker can connect to any endpoint managed by this ScreenConnect instance.

Severity stays High.

---

## 8. Containment & escalation

**Immediate L1 actions:**
- Host ScreenConnect Server 23.9.7 (172.16.17.65) isolated via EDR containment.
- Delete rogue account VdEPyNT from `User.xml` before bringing the server back online.

**Escalate to L2 with:**
- List of all endpoints managed by this ScreenConnect instance
- `User.xml` preserved for forensics
- Check ScreenConnect audit logs for remote sessions initiated by VdEPyNT

**Remediation:**
- Patch ScreenConnect to version ≥ 23.9.8
- Block 118.69.65[.]60 at perimeter firewall
- Audit managed endpoints for lateral movement from the ScreenConnect server from 13:40 until isolation
- Enforce MFA on all ScreenConnect admin accounts
- Restrict `/SetupWizard.aspx` access to localhost at the web server level

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
