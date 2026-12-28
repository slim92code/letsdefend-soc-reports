# SOC193 - Possible SSH Backdoor Detected - Incident Report

**Analyst:** Stevan Mrkšić · **Platform:** LetsDefend · **Alert:** SOC193 · **EventID:** 143 · **Date:** 2023-05-09

| Field | Value |
|---|---|
| Rule | Possible SSH Backdoor Detected |
| Severity | High |
| Host | vmserver · 172.16.17.146 · Linux |
| Alert time | 2023-05-09 11:17 AM (logged attacker activity: 2023-05-05, 06:36-06:48 AM) |
| Compromised account | `vmserver` (local user) |
| Attacker IP | 149.34.244[.]182 |
| Other malicious IPs in auth.log | 211.222.180[.]69, 183.104.247[.]190, 121.185.213[.]65 - no successful login |
| EDR Action | Allowed |
| **Verdict** | **True Positive - SSH backdoor injected and successfully used** |

---

## 1. Alert summary

A new SSH public key with the comment `kali@kali` was written to `/home/vmserver/.ssh/authorized_keys` on vmserver (trigger reason: "NEW value added to SSH authorized_keys"). It followed a successful SSH password brute-force of the local `vmserver` account from 149.34.244[.]182. Less than four minutes after the injection the same IP logged in with the planted key.

---

## 2. Triage questions

1. Did the brute force succeed, or is the backdoor key the initial access?
2. When was the key injected?
3. Has the backdoor key been used to log in?
4. What commands did the attacker run after gaining access?
5. Which of the malicious IPs in auth.log actually authenticated?

---

## 3. Investigation

**3.1 Threat intelligence**

- 149.34.244[.]182: AbuseIPDB 76 reports, Brute Force / Port Scan categories. ISP: Datacamp Limited, Amsterdam, Netherlands.
- 211.222.180[.]69: VirusTotal 5/87. ISP: Korea Telecom (AS4766), Republic of Korea. Connected at 06:36:09 AM, no `Accepted` entry in auth.log.
- 183.104.247[.]190, 121.185.213[.]65: malicious IPs in auth.log, no `Accepted` entry.

`grep Accepted auth.log` returns three entries, all for user `vmserver` from 149.34.244[.]182.

**3.2 Brute-force initial access**

From the EDR Network Connections tab and `/var/log/auth.log`:

- 06:36:09 AM: connection from 211.222.180[.]69 - never authenticated.
- 06:39:43 AM: first connection from 149.34.244[.]182. From 06:39:49 AM auth.log records `Invalid user user`, `Invalid user kali` and matching `Failed password for invalid user ...` entries from this IP, one attempt per connection, rotating usernames.
- 06:40:36 AM: `Accepted password for vmserver from 149.34.244[.]182 port 1247 ssh2`. Local account `vmserver` compromised.
- 06:43:37 AM: `Accepted password for vmserver from 149.34.244[.]182 port 2644 ssh2`.

The server accepts password logins and `/etc/ssh/sshd_config` sets `MaxAuthTries 60` (default is 6). No lockout or rate limit observed.

**3.3 Post-access reconnaissance**

`/home/vmserver/.bash_history` (same sequence in the EDR Command History and Process List):

```
whoami                  # confirm the logged-in user
groups vmserver         # group membership of the compromised account
uname -a                # kernel version and OS
cat /etc/passwd         # list all local accounts
ls -la                  # list the home directory
mkdir .ssh
cd .ssh
echo "ssh-rsa AAAAB3NzaC1yc2E...kali@kali" >> authorized_keys
cd ..
chmod 700 .ssh/
cd .ssh/
chmod 600 authorized_keys
```

Only the `echo` has a reliable timestamp (06:44:49.233, EDR Process List and Command History). The Command History stamps the seven commands before it 14:32:04-14:34:49 on the same date, which does not match auth.log, so only their order is used.

**3.4 Backdoor injection**

At 06:44:49 AM, from the new `.ssh` directory in `/home/vmserver`, the attacker ran:

```bash
echo "ssh-rsa AAAAB3NzaC1yc2E...kali@kali" >> authorized_keys
```

followed by `chmod 700 .ssh/` and `chmod 600 authorized_keys`. The resulting `/home/vmserver/.ssh/authorized_keys` (owner `vmserver`, mode 600, 563 bytes, file timestamp May 5 06:46) contains only this key. `kali@kali` is the default `ssh-keygen` comment on Kali Linux. `sshd_config` has `PubkeyAuthentication yes`.

**3.5 Backdoor exploitation confirmed**

At 06:48:33 AM, auth.log records:

```
May  5 06:48:33 ip-172-31-30-83 sshd[2941]: Accepted publickey for vmserver from 149.34.244[.]182 port 28131 ssh2: RSA SHA256:J7+CrAJTK52ceEpm2oDsXYhI7AqpwcQxhrzel770rDc
```

The SHA256 fingerprint matches the injected `kali@kali` key. The attacker's access now survives a password change.

---

## 4. IOCs

| Type | Value | Notes |
|---|---|---|
| IPv4 | 149.34.244[.]182 | Brute force, both password logins and the key login; AbuseIPDB 76 reports; Datacamp Amsterdam |
| IPv4 | 211.222.180[.]69 | Connected 06:36:09 AM; VT 5/87; Korea Telecom; no successful login |
| IPv4 | 183.104.247[.]190 | In auth.log; no successful login |
| IPv4 | 121.185.213[.]65 | In auth.log; no successful login |
| SSH Public Key | `ssh-rsa AAAAB3NzaC1yc2E...kali@kali` | Backdoor key in /home/vmserver/.ssh/authorized_keys |
| SSH key fingerprint | `SHA256:J7+CrAJTK52ceEpm2oDsXYhI7AqpwcQxhrzel770rDc` | Logged by sshd at the 06:48:33 key login |
| File path | /home/vmserver/.ssh/authorized_keys | Created by the attacker - contains only the backdoor key |
| Account | vmserver | Password brute-forced; account backdoored |

---

## 5. MITRE ATT&CK

| Tactic | Technique | Notes |
|---|---|---|
| Initial Access | T1133 - External Remote Services | Internet-exposed SSH *(not in PDF - added)* |
| Initial Access | T1078.003 - Valid Accounts: Local Accounts | `vmserver` logins at 06:40:36 and 06:43:37 *(not in PDF - added)* |
| Credential Access | T1110 - Brute Force | Failed logins with rotating usernames from 149.34.244[.]182; passwords not logged, so the sub-technique cannot be determined |
| Persistence | T1098.004 - Account Manipulation: SSH Authorized Keys | `echo "ssh-rsa...kali@kali" >> authorized_keys` *(PDF lists T1098)* |
| Discovery | T1087.001 - Account Discovery: Local Account | `cat /etc/passwd` *(not in PDF - added)* |
| Discovery | T1082 - System Information Discovery | `uname -a` *(not in PDF - added)* |
| Discovery | T1033 - System Owner/User Discovery | `whoami` *(not in PDF - added)* |
| Discovery | T1069.001 - Permission Groups Discovery: Local Groups | `groups vmserver` *(not in PDF - added)* |
| Execution | T1059.004 - Command and Scripting Interpreter: Unix Shell | Interactive bash session *(PDF lists T1059)* |

---

## 6. Timeline

| Time | Event |
|---|---|
| 2023-05-05 06:36:09 AM | Connection from 211.222.180[.]69 - never authenticated |
| 06:39:43 AM | First connection from 149.34.244[.]182 |
| 06:39:49 AM | Brute force in auth.log - `Invalid user user`, `Invalid user kali`, `Failed password for invalid user ...` |
| 06:40:36 AM | `Accepted password for vmserver` from 149.34.244[.]182 |
| 06:40:36-06:44:49 AM | Attacker runs (order from .bash_history): whoami, groups vmserver, uname -a, cat /etc/passwd, ls -la, mkdir .ssh, cd .ssh |
| 06:43:37 AM | Second `Accepted password for vmserver` from 149.34.244[.]182 |
| 06:44:49 AM | Backdoor key injected - `echo "ssh-rsa...kali@kali" >> authorized_keys`, then chmod 700 .ssh/ and chmod 600 authorized_keys |
| 06:48:33 AM | `Accepted publickey for vmserver` from 149.34.244[.]182 - backdoor used |
| 2023-05-09 11:17 AM | SOC193 alert (EventID 143) - "NEW value added to SSH authorized_keys" |

First brute-force connection (06:39:43) to backdoor login (06:48:33): under 9 minutes.

---

## 7. Verdict

**True Positive - SSH backdoor injected and successfully exploited.**

Brute-force access to the local `vmserver` account (06:40:36), recon, key injection into `/home/vmserver/.ssh/authorized_keys` (06:44:49), and a key login from the same IP (06:48:33) with a matching fingerprint. All three successful logins came from 149.34.244[.]182. The other IPs (211.222.180[.]69, 183.104.247[.]190, 121.185.213[.]65) never authenticated.

---

## 8. Containment & escalation

**Immediate:**
- Isolate vmserver (172.16.17.146) from the network.
- Remove the malicious key from `/home/vmserver/.ssh/authorized_keys`:
  ```bash
  # Confirm the kali@kali entry is the only line in the file
  cat /home/vmserver/.ssh/authorized_keys
  # Delete the attacker's key (any legitimate key would be kept)
  sed -i '/kali@kali/d' /home/vmserver/.ssh/authorized_keys
  ```
- Block 149.34.244[.]182 and the three other brute-force IPs at the perimeter firewall. Search other Linux hosts for logins from these IPs and for the key fingerprint.

**Escalate to L2 with:**
- Full auth.log - what the 06:43:37 and 06:48:33 sessions did (session end times, any `sudo` or `su` entries)
- `vmserver` privileges: the sudo hint on `su vmserver` suggests the account is in the `sudo`/`admin` group, and the attacker knows its password
- Review `~/.ssh/authorized_keys` of every account on vmserver and on other servers for unknown keys

**Eradication:**
- Reset the `vmserver` password.
- Audit all accounts on vmserver for unauthorized additions or privilege escalation.
- Add `auditd` watches on `.ssh` directories:
  ```
  -w /home/vmserver/.ssh/ -p wa -k ssh_backdoor
  -w /root/.ssh/ -p wa -k ssh_backdoor
  ```

**Hardening:**
- Disable SSH password authentication (`PasswordAuthentication no`)
- Lower `MaxAuthTries` (currently 60, default 6)
- Set `PermitRootLogin no` in `/etc/ssh/sshd_config` (currently the commented default `prohibit-password`)
- Restrict SSH to known management IPs via firewall (`AllowUsers` and `AllowGroups` as secondary controls)
- Deploy `fail2ban` or equivalent

---

*Report part of LetsDefend SOC Analyst L2 portfolio. Analyst: Stevan Mrkšić | GitHub: slim92code*
