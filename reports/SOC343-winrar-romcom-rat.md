# SOC343 - WinRAR CVE-2025-8088 Path Traversal / RomCom RAT - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC343 · **EventID:** 321 · **Date:** 2025-08-15

| Field | Value |
|---|---|
| Rule | WinRAR Zero-Day Path Traversal Vulnerability (CVE-2025-8088) |
| Severity | High |
| Category | Malware |
| Platform | LetsDefend |
| Threat Actor | UAC-0180 (RomCom) |
| CVE | CVE-2025-8088 |
| **Verdict** | **True Positive - Malware (RomCom RAT); persistence established; no lateral movement** |

---

## 1. Alert summary

A spearphishing email delivered a malicious archive exploiting CVE-2025-8088, a path traversal vulnerability in WinRAR. The archive wrote a malicious DLL (`msedges.dll`) to the Windows Startup folder and to `%TEMP%`; persistence comes from a COM hijack that points to the DLL. The malware is attributed to RomCom RAT, operated by Russian-nexus APT group UAC-0180. The attack was contained with no lateral movement or data exfiltration.

---

## 2. Triage questions

1. Was this a targeted spearphishing email or a broad campaign?
2. Did WinRAR extract `msedges.dll` to the Startup folder, or was the path traversal blocked?
3. Was the COM Hijack registry key actually created?
4. Is there evidence of C2 beacon activity?
5. Did the attacker achieve lateral movement?

---

## 3. Investigation

**3.1 Initial delivery - spearphishing lure**

The phishing email delivered a crafted archive presented as a job application CV, lure name `Eli_Rosenfeld_CV.pdf`. CV lures match public reporting on the RomCom CVE-2025-8088 campaign.

**3.2 CVE-2025-8088 exploitation**

CVE-2025-8088 is a path traversal vulnerability in WinRAR for Windows (7.12 and earlier; fixed in 7.13). A crafted archive uses traversal sequences (`..\..\`) in file paths to write files outside the extraction directory. In publicly analysed RomCom archives the extra entries are hidden in NTFS alternate data streams, so the user sees a single document.

**3.3 Malicious DLL extraction**

WinRAR extracted `msedges.dll` to two locations:

1. `C:\Users\<victim>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\`
2. `C:\Users\<victim>\AppData\Local\Temp\`

The Startup folder copy does not run at login: Windows opens Startup items through their file association, and a `.dll` file has none. Persistence comes from the COM hijack in 3.4. In ESET's analysis of the RomCom archives, the file written to the Startup folder is an LNK, and in the chain that uses `msedge.dll` the DLL is written to `%TEMP%`. The name `msedges.dll` imitates the legitimate Edge library `msedge.dll`.

**3.4 COM Hijacking - persistence**

The malware wrote the following registry key:

```
HKCU\SOFTWARE\Classes\CLSID\{<GUID>}\InprocServer32
Value: C:\Users\<victim>\AppData\...\msedges.dll
```

When an application activates the hijacked CLSID, Windows loads `msedges.dll`. The key is under `HKCU`, so no administrator privileges are needed.

**3.5 C2 activity**

RomCom RAT is active once `msedges.dll` is loaded. C2 beaconing is inferred; no C2 address identified, so no network IOC or Command and Control technique is mapped. RomCom / Buggie / Marte is a RAT family associated with UAC-0180, with remote command execution, credential theft, and data staging.

**3.6 Scope assessment**

No evidence of lateral movement or data exfiltration from the compromised host. Other hosts should be swept for `msedges.dll` and the hijacked CLSID `InprocServer32` key before the incident is closed.

---

## 4. IOCs

| Type | Value | Notes |
|---|---|---|
| Filename | Eli_Rosenfeld_CV.pdf | Phishing lure - fake CV |
| Filename | msedges.dll | RomCom RAT payload - masquerading as Edge library |
| Registry Key | `HKCU\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32` | COM Hijack persistence key |
| Drop Path | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\` | Written via path traversal; a DLL here does not run at login |
| Drop Path | `%LOCALAPPDATA%\Temp\` | Secondary drop location |
| Malware Family | RomCom / Buggie / Marte | APT UAC-0180 (Russian-nexus) |
| CVE | CVE-2025-8088 | WinRAR path traversal vulnerability |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Initial Access | T1566.001 - Phishing: Spearphishing Attachment | Archive with `Eli_Rosenfeld_CV.pdf` lure via email |
| Execution | T1203 - Exploitation for Client Execution | CVE-2025-8088 triggered during WinRAR extraction |
| Execution | T1204.002 - User Execution: Malicious File | User opened the archive |
| Persistence | T1546.015 - Event Triggered Execution: Component Object Model Hijacking | `HKCU\SOFTWARE\Classes\CLSID\{GUID}\InprocServer32` set to msedges.dll |
| Defense Evasion | T1036.005 - Masquerading: Match Legitimate Resource Name or Location | msedges.dll imitates Edge library |

*No LetsDefend PDF was available for this alert, so this mapping is the analyst's own and has no platform comparison.*

---

## 6. Timeline

| Event | Detail |
|---|---|
| Phishing email delivered | Crafted archive with the Eli_Rosenfeld_CV.pdf CV lure |
| User opens archive in WinRAR | CVE-2025-8088 path traversal triggers on extraction |
| msedges.dll extracted to Startup folder | `%APPDATA%\...\Startup\msedges.dll` |
| msedges.dll extracted to Temp | `%LOCALAPPDATA%\Temp\msedges.dll` |
| COM Hijack registry key written | `HKCU\...\CLSID\{GUID}\InprocServer32` → msedges.dll |
| Next activation of the hijacked CLSID | msedges.dll loaded - RomCom RAT active, C2 beaconing inferred (address not identified) |

---

## 7. Verdict

**True Positive - Malware (RomCom RAT)**

CVE-2025-8088 was exploited via spearphishing. Persistence was established through COM Hijacking (T1546.015). No evidence of lateral movement or data exfiltration was found. Attributed to APT group UAC-0180 with high confidence based on malware family and TTPs.

---

## 8. Containment & escalation

**Immediate containment:**
- Isolate affected endpoint from network
- Identify the C2 destination from the proxy, DNS and firewall logs for the host and block it at the perimeter firewall
- Invalidate user session tokens

**Eradication:**

```cmd
:: Remove malicious DLL from both drop locations
del /f "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\msedges.dll"
del /f "%LOCALAPPDATA%\Temp\msedges.dll"

:: Remove COM Hijack registry key
reg delete "HKCU\SOFTWARE\Classes\CLSID\{<GUID>}" /f
```

**Verification:**
- Confirm registry key deleted: `reg query HKCU\SOFTWARE\Classes\CLSID\{GUID}`
- Confirm DLL removed from both paths
- Sweep the other endpoints for `msedges.dll` and the hijacked CLSID `InprocServer32` key
- Full AV/EDR scan on affected host

**Recovery:**
1. Patch WinRAR to version 7.13 or later
2. Reset user credentials (assume compromised)
3. Review email gateway - consider blocking `.rar` attachments from external senders
4. Re-enable endpoint in network after clean scan

**Detection hardening:**

| Source | Signal |
|---|---|
| Sysmon EID 11 | File created in `%STARTUP%` by WinRAR process |
| Sysmon EID 13 | Registry write to `HKCU\...\CLSID\{GUID}\InprocServer32` |
| Sysmon EID 1 | `winrar.exe` spawning unexpected child processes |
| Email Gateway | Archive attachment containing DLL in path with `..\..\` traversal |
| AV/EDR | Hash match - `msedges.dll` (romcom/buggie/marte family) |

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
