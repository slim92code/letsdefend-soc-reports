# SOC325 - Unauthorized Cloud Region Access Attempt - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC325 · **EventID:** 303 · **Date:** 2024-09-24

| Field | Value |
|---|---|
| Rule | Unauthorized Cloud Region Access Attempt Detected |
| Severity | Low |
| Alert time | 2024-09-24 08:21 AM |
| Source IP | 134.209.145[.]73 (DigitalOcean, Bengaluru, India) |
| Target IP | 52.15.206[.]21 (AWS · host `AWS_Services` · Ubuntu 20.04.02) |
| Request | `POST /accounts/login` on app[.]letsdefend[.]io |
| Compromised account | test[@]letsdefend[.]io |
| Restricted region | Asia Pacific (Mumbai) `ap-south-1` - on the unused-regions list; source IP is in India |
| All request results | Blocked - firewall `access_denied`, proxy HTTP 403 |
| **Verdict** | **True Positive - login attempts with a leaked account from a restricted region; no breach; host NOT isolated** |

---

## 1. Alert summary

Repeated `POST /accounts/login` requests to app[.]letsdefend[.]io (52.15.206[.]21) with the account `test[@]letsdefend[.]io` from 134.209.145[.]73, a DigitalOcean address in India with a 100% AbuseIPDB score. Asia Pacific (Mumbai) `ap-south-1` is a restricted region, so the firewall denied the connections and the proxy returned HTTP 403. No login succeeded. A CTI email two days earlier reported this account's password as leaked. The host was not isolated.

---

## 2. Triage questions

1. Did any request succeed, or were all blocked?
2. Is the source IP known-malicious?
3. How were the credentials obtained?
4. Is the source region one the organization permits?
5. Does isolating the target host add anything if all requests were blocked?

---

## 3. Investigation

**3.1 Threat intelligence on source IP**

- 134.209.145[.]73 - AbuseIPDB: 8,079 reports from 1,105 distinct sources, 100% confidence of abuse, first reported 2024-03-04. ISP DigitalOcean LLC, usage type Data Center/Web Hosting/Transit, location Bengaluru, Karnataka, India. Visible reports are all Brute-Force / SSH (sshd authentication failures).
- VirusTotal: 11/94 engines flag the IP (Malicious and Phishing); AS14061 DIGITALOCEAN-ASN, country IN.

Email Security has no mail mentioning this IP (no Red Team notice).

**3.2 Credential compromise intelligence**

Email Security holds a CTI notification: subject "Compromised Account Alert from CTI", sender no-reply[@]socradar[.]io, recipient soc[@]letsdefend[.]io, received 2024-09-22 08:19 AM. It reports the password of `test[@]letsdefend[.]io` as leaked (masked in the email), status "Action Waiting". The record carries Creation Date 2023-09-22 and Expiration Date 2024-09-22. Leak source unknown.

Consistent with credential stuffing. Submitted passwords are not logged, so use of the leaked password is unconfirmed.

**3.3 Access attempt analysis**

The alert's request is `POST /accounts/login HTTP/1.1 403 512`, device action Blocked. Trigger reason: too many access attempts with the same user in a short period of time from an unauthorized ("unused" or "unsupported") cloud region.

Log Management (source address 134.209.145[.]73, raw log contains `login`) returns 50 events, firewall and proxy. 52.15.206[.]21 is the only destination:

| Log source | Evidence |
|---|---|
| Firewall | `reason: access_denied`, `policyid: 1`, `domain: app[.]letsdefend[.]io`, `url: /accounts/login`, `method: POST`, `user: test[@]letsdefend[.]io`, `msg: Suspicious activity from unused cloud region detected, connection blocked` |
| Proxy (dest port 443) | `response_code: 403`, `response_size: 512`, `user_agent: Mozilla/5.0`, `warning_message: Suspicious request from unused cloud region (134.209.145[.]73)` |

On 2022-07-19 the cloud team (cloud[@]letsdefend[.]io) sent the security team the email "Unused AWS Regions". Asia Pacific (Mumbai) `ap-south-1` is on the list.

No request was allowed and no successful login is recorded. The region restriction is the only control seen blocking the attempts; MFA on the account was not observed.

**3.4 Target host assessment**

Endpoint Security lists 52.15.206[.]21 (host `AWS_Services`) as Ubuntu 20.04.02. All requests were blocked at the firewall and proxy, so there was no interaction with the host's OS or services. It is the only destination in the attacker IP's logs.

---

## 4. IOCs

| Type | Value | Notes |
|---|---|---|
| IPv4 | 134.209.145[.]73 | Attacker - DigitalOcean LLC (AS14061), Bengaluru, India; AbuseIPDB 8,079 reports / 100%; VT 11/94 |
| IPv4 | 52.15.206[.]21 | Target - host `AWS_Services`, Ubuntu 20.04.02; context only |
| Account | test[@]letsdefend[.]io | Password leaked - CTI email 2024-09-22 |
| Request | `POST /accounts/login` on app[.]letsdefend[.]io | Login endpoint; all attempts blocked (HTTP 403) |
| Cloud region | Asia Pacific (Mumbai) `ap-south-1` | On the unused-regions list (email of 2022-07-19) |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Reconnaissance | T1589.001 - Gather Victim Identity Information: Credentials | Password of test[@]letsdefend[.]io leaked per CTI email; leak source unknown *(PDF lists T1586.002 - corrected)* |
| Initial Access | T1078.004 - Valid Accounts: Cloud Accounts | Leaked account used against the AWS-hosted service; all blocked *(PDF lists T1078.003 - corrected)* |
| Credential Access | T1110.004 - Brute Force: Credential Stuffing | Repeated logins with a leaked account; inferred, passwords not logged *(not in PDF - added)* |

*Not mapped from PDF: T1133 - External Remote Services, because the target is a web application login, not a remote access service such as VPN or RDP; and T1535 - Unused/Unsupported Cloud Regions, which covers an adversary creating cloud resources in regions the victim does not use, while here only the attacker's source IP is in such a region.*

---

## 6. Timeline

| Time | Event |
|---|---|
| 2022-07-19 11:45 AM | Cloud team emails the "Unused AWS Regions" list - includes Asia Pacific (Mumbai) `ap-south-1` |
| 2024-09-22 08:19 AM | CTI email "Compromised Account Alert from CTI" reports the leaked password of test[@]letsdefend[.]io |
| 2024-09-24 (proxy entry at 07:43 AM) | Repeated `POST /accounts/login` requests from 134.209.145[.]73 to 52.15.206[.]21:443 with the leaked account - firewall `access_denied`, proxy HTTP 403 |
| 2024-09-24 08:21 AM | SOC325 alert fires (EventID 303), device action Blocked |

---

## 7. Verdict

**True Positive - login attempts with a leaked account from a restricted region; the region restriction blocked all access.**

A leaked account was used in repeated login attempts from a known-malicious IP in a restricted region, with no Red Team notice. The firewall and proxy blocked every request and no login succeeded.

**Host NOT isolated.** All requests were blocked at the firewall and proxy and the logs show no other affected system, so isolation would only disrupt the service.

Follow-up is credential remediation.

---

## 8. Containment & escalation

**Priority action - credential remediation:**
- Reset the password of `test[@]letsdefend[.]io`.
- Disable the account if it is not needed.
- Review authentication logs for successful logins with this account from other source IPs, back to 2023-09-22 (leak record date). The same password from a permitted region would not have been blocked.

**Perimeter controls:**
- Block 134.209.145[.]73 at the firewall / WAF.
- Enforce MFA on the internet-facing login service.

**Preventive hardening:**
- Keep the region restriction and review the list of permitted regions.
- Act on CTI compromised-account notifications when they arrive. This one came two days before the attack.
- Correlate authentication events in the SIEM with leaked-credential notifications.

**No escalation required.** Document and close.

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
