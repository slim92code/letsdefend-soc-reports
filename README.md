# letsdefend-soc-reports

10 closed-case incident reports from the [LetsDefend](https://letsdefend.io) SOC analyst platform.

**Analyst:** Stevan Mrkšić - [LetsDefend profile](https://app.letsdefend.io/user/stevaprogramiranje)

MITRE mappings use ATT&CK Enterprise v18.1. Newer versions split Defense Evasion into Stealth and Defense Impairment and renumber some techniques, for example T1562.001 is now T1685. Each row is compared with the technique list in the LetsDefend case PDF:

- *(PDF lists Txxx)* - the PDF names the parent technique; the report uses a sub-technique.
- *(PDF lists Txxx - corrected)* - the PDF names a technique that does not fit the evidence; the report uses another one.
- *(not in PDF - added)* - added by the analyst from the case data.
- *Not mapped from PDF* (note under a table) - a PDF technique left out because it does not fit the evidence.

Rows without a note match the PDF. Techniques that only public reporting describes, with no trace in the case data (for example later C2 traffic or cookie theft), are discussed in the text and not added. SOC343 has no platform PDF, so its mapping is the analyst's own.

---

## Case Index

| # | Alert | Initial Access | Category | Severity | MITRE Note |
|---|---|---|---|---|---|
| [SOC182](reports/SOC182-3cx-dll-sideloading.md) | 3CX DLL Side-Loading | Supply chain (trojanized installer) | Malware / APT | Critical | T1195, T1204, T1574 refined to T1195.002, T1204.002, T1574.001; T1553.002, T1620 added |
| [SOC188](reports/SOC188-pass-the-hash.md) | Pass the Hash | Brute force of a local account | Credential theft / Lateral movement | Critical | T1078, T1110, T1003, T1059 refined to sub-techniques; T1550.002, T1021.002, T1569.002 added |
| [SOC193](reports/SOC193-ssh-backdoor.md) | SSH Backdoor | SSH brute force | Malware / Persistence | High | T1098, T1059 refined to T1098.004, T1059.004; T1133, T1078.003 and four discovery techniques added |
| [SOC203](reports/SOC203-defender-disabled.md) | Defender Disabled | RDP brute force | Defense evasion / Credential theft | Critical | T1110, T1059 refined to T1110.001, T1059.003; T1562.001 added |
| [SOC262](reports/SOC262-screenconnect-auth-bypass.md) | ScreenConnect CVE-2024-1709 | Exploit public-facing app (CVE-2024-1709) | Web exploit | High | T1136 refined to T1136.001; PDF's T1562 not mapped |
| [SOC272](reports/SOC272-dns-tunneling-rdp-bruteforce.md) | DNS Tunneling + RDP BF | RDP brute force | Network / Exfiltration | Critical | T1078.001, T1562.002 corrected to T1078.003, T1562.001; T1005, T1033, T1069.001 added |
| [SOC314](reports/SOC314-ntds-exfiltration.md) | NTDS.dit Exfiltration | Not determined | Credential dumping | Critical | T1059, T1003 refined to T1059.001, T1003.003; T1041 corrected to T1048.002 |
| [SOC325](reports/SOC325-unauthorized-cloud-region.md) | Unauthorized Cloud Region | None - login attempts with a leaked account, all blocked | Cloud / IAM | Low | T1586.002, T1078.003 corrected to T1589.001, T1078.004; T1110.004 added (inferred); PDF's T1133, T1535 not mapped |
| [SOC338](reports/SOC338-lumma-stealer-clickfix.md) | Lumma Stealer ClickFix | Phishing link + clipboard injection | Infostealer / ClickFix | Critical | T1566, T1204, T1059, T1087 refined to sub-techniques; T1218.005, T1071.001 added |
| [SOC343](reports/SOC343-winrar-romcom-rat.md) | WinRAR CVE-2025-8088 / RomCom | Spearphishing archive (CVE-2025-8088) | Malware / APT | High | No platform PDF; analyst's own mapping |

---

## Related work

Active Directory lab and purple-team detection exercises: [github.com/slim92code/purple-team-lab](https://github.com/slim92code/purple-team-lab)

---

*Analyst notes based on LetsDefend case data. Platform PDFs are not included. Profile: [app.letsdefend.io/user/stevaprogramiranje](https://app.letsdefend.io/user/stevaprogramiranje)*
