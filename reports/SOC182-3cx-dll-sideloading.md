# SOC182 - 3CX DLL-Sideloading Attack Detected - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC182 · **EventID:** 132 · **Date:** 2023-04-03

| Field | Value |
|---|---|
| Rule | 3CX DLL-Sideloading Attack Detected |
| Severity | High → **Critical** (reassessed) |
| Host | Adriana · 172.16.17.96 · Windows 10 |
| Malicious file | ffmpeg.dll (trojanized via supply chain) |
| EDR Action | Allowed |
| Alert time | 2023-04-03 13:26 |
| **Verdict** | **True Positive - supply-chain compromise; DPRK / Lazarus Group; escalate immediately** |

---

## 1. Alert summary

The EDR flagged a malicious `ffmpeg.dll` in the 3CX desktop application directory (trigger reason: "Compromised 3CX application IOC detected"). This is the 2023 3CX supply chain attack (SmoothOperator), attributed to UNC4736, a North Korean cluster under the Lazarus Group umbrella. The host auto-updated to the clean version 18.12.422 four minutes after the trojanized installer ran. The DLL load is not logged; execution is assumed.

---

## 2. Triage questions

1. Is the flagged ffmpeg.dll the known-malicious hash from the 3CX supply chain attack?
2. When did the malicious installer run, and how long before the auto-update?
3. Has the host attempted any C2 communications?
4. Is this a known planned test or a real infection?
5. How many other hosts have the 3CX application installed?

---

## 3. Investigation

**3.1 Malicious installer execution**

Process telemetry at 2023-04-03 13:26:37:

```
Process:   cmd.exe (PID 6816)
Parent:    explorer.exe
Command:   "C:\Windows\system32\cmd.exe" msiexec /i C:/Users/LetsDefend/Downloads/3cxdesktopapp-18.12.416.msi
User:      EC2AMAZ-ILGVOIN\LetsDefend
```

3CX installer version 18.12.416 was run from the Downloads folder. This is the trojanized version named in Mandiant, CrowdStrike and SentinelOne reporting.

**3.2 Malicious DLL confirmed by hash**

The flagged `ffmpeg.dll` was in `C:/Users/LetsDefend/AppData/Local/Programs/3CXDesktopApp/app-18.12.416/`.

- **ffmpeg.dll SHA256:** `7986bbaee8940da11ce089383521ab420c443ab7b15ed42aed91fd31ce833896`
- **VirusTotal:** 51/70 malicious - Trojan.SupplyChainAgent.E (BitDefender, Arcabit), Win32:SamScissors-A [Drp] (Avast, AVG), Trojan:Win64/DllHijack (Alibaba), W32.APT3CXDLL1.Trojan (Bkav Pro).

- **3CX MSI installer SHA256:** `59e1edf4d82fae4978e97512b0331b7eb21dd4b838b850ba46794d9c7a2c0983`
- Still present in the user's Downloads folder. No VirusTotal lookup for the MSI.

**3.3 Auto-update window**

`Squirrel-Update.txt` shows the application auto-updating to version 18.12.422 (clean) between 13:30:25 and 13:31:00. The new version is written to `app-18.12.422` and the old version folder is removed, so `app-18.12.416/ffmpeg.dll` is no longer on disk. The window between the installer run (13:26:37) and the update is about 4 minutes. The DLL load by `3CXDesktopApp.exe` is not logged. The updater call at 13:30:25 references the `18.12.416` update feed, so the 18.12.416 application is assumed to have run.

**3.4 DLL side-loading mechanism**

3CX loads `ffmpeg.dll` from its application directory at startup. The trojanized `ffmpeg.dll`:
1. Reads RC4-encrypted shellcode appended to `d3dcompiler_47.dll` in the same directory
2. Decrypts the shellcode and runs it in memory, where it reflectively loads an embedded DLL
3. After a delay of 7 days or more, downloads `.ico` files from GitHub whose appended data holds the encrypted C2 URLs, then contacts C2 for the next stage

The application keeps working normally for the user.

**3.5 Network telemetry**

No proxy, firewall or network records for Adriana (172.16.17.96) in the 13:26-13:31 window. None is expected there: public SmoothOperator reporting (CrowdStrike, SentinelOne, Volexity) documents HTTPS C2 for this payload only after a delay of 7 days or more, and the update removed the trojanized DLL at 13:30. C2 is therefore not mapped.

**3.6 Attribution**

Mandiant attributes the 3CX supply-chain attack (March-April 2023) to UNC4736, and CrowdStrike to a North Korean actor as well. MITRE ATT&CK tracks UNC4736 as AppleJeus (also Citrine Sleet), under the wider Lazarus Group umbrella. UNC4736 first compromised the X_TRADER software package to reach a 3CX employee's development machine, then trojanized the 3CX installer.

---

## 4. IOCs

| Type | Value | Notes |
|---|---|---|
| SHA256 | 7986bbaee8940da11ce089383521ab420c443ab7b15ed42aed91fd31ce833896 | ffmpeg.dll - trojanized; VT 51/70 |
| SHA256 | 59e1edf4d82fae4978e97512b0331b7eb21dd4b838b850ba46794d9c7a2c0983 | 3CX MSI installer 18.12.416 - malicious |
| File | ffmpeg.dll | Malicious DLL in 3CX application directory |
| File | 3cxdesktopapp-18.12.416.msi | Trojanized installer |
| Host | Adriana / 172.16.17.96 | Infected host |
| Threat Actor | UNC4736 (AppleJeus, Citrine Sleet), under Lazarus Group | DPRK-attributed APT |
| CVE | N/A | Supply chain attack, not a software CVE |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Initial Access | T1195.002 - Supply Chain Compromise: Compromise Software Supply Chain | Trojanized 3CX installer *(PDF lists T1195)* |
| Execution | T1204.002 - User Execution: Malicious File | Trojanized MSI run via msiexec *(PDF lists T1204)* |
| Defense Evasion | T1574.001 - Hijack Execution Flow: DLL | ffmpeg.dll side-loaded by 3CX application *(PDF lists T1574)* |
| Defense Evasion | T1553.002 - Subvert Trust Controls: Code Signing | Installer signed with 3CX's valid certificate *(not in PDF - added)* |
| Defense Evasion | T1620 - Reflective Code Loading | Shellcode decrypted and run inside the 3CX process; assumed with the DLL load *(not in PDF - added)* |

---

## 6. Timeline

| Time | Event |
|---|---|
| 2023-04-03 13:26:37 | `cmd.exe` (PID 6816, parent: explorer.exe) runs `msiexec /i ...3cxdesktopapp-18.12.416.msi` from the Downloads folder |
| 13:26 | EDR alert fires (SOC182) on the trojanized `app-18.12.416/ffmpeg.dll` |
| 13:26:37-13:30:25 | Trojanized version on disk, assumed running; DLL load not logged, no network telemetry |
| 13:30:25-13:31:00 | Squirrel auto-update installs clean version 18.12.422 into `app-18.12.422`; old version folder with the malicious DLL removed |

---

## 7. Verdict

**True Positive - supply chain compromise, DPRK-attributed.**

The trojanized 3CX installer (18.12.416) ran on Adriana. The malicious `ffmpeg.dll` was confirmed by hash (VT 51/70) and is the known SmoothOperator payload. The 4-minute window before the auto-update was enough for the DLL to load and run its shellcode, but not for the first C2 contact, which comes 7 days or more later. Treat the host as compromised until forensics rule out a second stage.

**Severity reassessed: Critical.** The PDF rates this High. A DPRK APT implant on an endpoint is Critical regardless of the auto-update.

---

## 8. Containment & escalation

**Immediate:**
- Isolate Adriana (172.16.17.96).
- Find all other hosts with 3CX version 18.12.416 installed. Check Endpoint Security for `3cxdesktopapp-18.12.416.msi` process history across all endpoints.

**Escalate to L2 / IR immediately:**
- Full host forensics on Adriana.
- Review network logs from 13:26 onward, not only the infection window, for connections from Adriana to the GitHub `IconStorages` repository and to known SmoothOperator C2 infrastructure (IOC lists from Mandiant, CrowdStrike, SentinelOne).
- Check for PSEXESVC.exe, scheduled tasks, new services or registry run keys created in the infection window.

**Eradication:**
- Reimage Adriana after forensic collection.
- Uninstall 3CX from all endpoints until the version in use is confirmed clean.

**Hardening:**
- Review code-signing validation policies for third-party applications.
- Deploy application allowlisting to restrict DLL loading paths.

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
