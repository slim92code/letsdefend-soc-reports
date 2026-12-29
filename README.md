# Ten SOC incident reports

I took ten alerts from [LetsDefend](https://letsdefend.io), a training platform for SOC analysts, and followed each one from the
first signal to a verdict and next steps.

I am Stevan Mrkšić, from Belgrade, looking for my first SOC analyst role, in Belgrade or remote.

[LinkedIn](https://www.linkedin.com/in/stevan92mrksic/) ·
[Purple Team Home Lab](https://github.com/slim92code/purple-team-lab)

## Start with these three

| Report | Why this one |
| ------ | ------------ |
| [Pass the hash](reports/SOC188-pass-the-hash.md) | A whole attack in 29 minutes, step by step, and what the logs do not prove |
| [A fake Windows 11 upgrade](reports/SOC338-lumma-stealer-clickfix.md) | A phishing email that talked the user into running the attack |
| [Logins from a forbidden region](reports/SOC325-unauthorized-cloud-region.md) | An attack that failed, and why isolating the host would have been the wrong move |

## All ten

| Alert | What happened | Severity |
| ----- | ------------- | -------- |
| [SOC182](reports/SOC182-3cx-dll-sideloading.md) 3CX supply chain | A trojanized 3CX installer ran. Four minutes later the app updated itself to a clean version, which does not make the host clean | Critical, raised from High |
| [SOC188](reports/SOC188-pass-the-hash.md) Pass the hash | A guessed password, the stolen hash of a privileged account, and an attempt on the domain controller | Critical |
| [SOC193](reports/SOC193-ssh-backdoor.md) SSH backdoor | A guessed SSH password. The attacker planted a key and came back with it in under four minutes | High |
| [SOC203](reports/SOC203-defender-disabled.md) Defender disabled | A guessed RDP password, Defender switched off, and a password harvester run | Critical, raised from High |
| [SOC262](reports/SOC262-screenconnect-auth-bypass.md) ScreenConnect | An outsider ran the setup page again and made an administrator (CVE-2024-1709) | High |
| [SOC272](reports/SOC272-dns-tunneling-rdp-bruteforce.md) DNS tunneling | A guessed RDP password, Defender and the firewall switched off, and a script that sends data out in DNS queries | Critical, raised from High |
| [SOC314](reports/SOC314-ntds-exfiltration.md) NTDS.dit theft | A copy of the domain's password database was uploaded from a workstation | Critical, raised from High |
| [SOC325](reports/SOC325-unauthorized-cloud-region.md) Cloud region | Logins with a leaked account from a restricted region. Every one was blocked | Low |
| [SOC338](reports/SOC338-lumma-stealer-clickfix.md) Lumma Stealer | A fake Windows 11 upgrade page made the user run the malware | Critical |
| [SOC343](reports/SOC343-winrar-romcom-rat.md) WinRAR and RomCom | An archive used a WinRAR flaw to plant a remote access trojan that starts by itself (CVE-2025-8088) | High |

All ten turned out to be real attacks. Where the evidence does not prove something, the report says so.

## What is in each report

The verdict at the top, the questions I asked, the evidence, the indicators, a timeline, the MITRE ATT&CK mapping, and what has to
be done next. Addresses and links are defanged, so nothing here can be clicked by mistake.

How the mapping was made, and where it differs from the one LetsDefend gives, is in [MITRE-NOTES.md](MITRE-NOTES.md).

---

*Analyst notes based on LetsDefend case data. Platform PDFs are not included. Profile: [app.letsdefend.io/user/stevaprogramiranje](https://app.letsdefend.io/user/stevaprogramiranje)*
