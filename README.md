# SOC Day 03 — Brute Force Detection (SSH)

Hydra brute-force attack against SSH — authentication log analysis and 
compromise detection documented using Kali Linux

## Lab Overview

| Field | Details |
|---|---|
| Attack Type | Brute Force — SSH Password Guessing |
| Attack Tool | Hydra v9.6 |
| Detection Method | systemd journal (journalctl -u ssh) |
| Target | SSH service on local Kali host (127.0.0.1:22) |
| Target Account | testuser (created specifically for this lab) |
| Attack Source | Kali Linux running Hydra |
| Outcome | 4 password attempts made in parallel — 3 failed, 1 succeeded |

## What Happened

SSH was enabled on a Kali Linux VM and a disposable test account 
(`testuser`) was created with a known weak password. A small wordlist 
containing 4 candidate passwords — including the real one — was built, 
then Hydra was run against the local SSH service to attempt all 4 in 
parallel. The attack succeeded in under 5 seconds, confirming the 
account's password was crackable via a basic wordlist attack.

The point of this lab was not to prove brute force works — it's a 
well-documented attack. The point was to see exactly what the attempt 
looks like in the actual authentication logs, and to be able to read 
that evidence the way a SOC analyst would.

## Commands Used

```bash
# Enable and start SSH
sudo systemctl enable ssh
sudo systemctl start ssh

# Create disposable test account
sudo useradd -m testuser
sudo passwd testuser

# Confirm own IP (target for the attack)
ip a

# Build wordlist including the real password
echo -e "123456\npassword123\nadmin\nletmein" > /home/kali/wordlist.txt

# Run Hydra against local SSH
hydra -l testuser -P /home/kali/wordlist.txt ssh://127.0.0.1

# Read the evidence
sudo journalctl -u ssh --since "yesterday"
```

## Hydra Output

```
[DATA] max 4 tasks per 1 server, overall 4 tasks, 4 login tries (l:1/p:4), ~1 try per task
[DATA] attacking ssh://127.0.0.1:22/
[22][ssh] host: 127.0.0.1   login: testuser   password: password123
1 of 1 target successfully completed, 1 valid password found
```

Hydra tested 1 username against 4 passwords (4 total attempts), running 
them in parallel for speed. It confirmed `password123` as the valid 
password for `testuser` in under 5 seconds.

## Authentication Log Evidence (journalctl)

```
Nov 29 10:56:09 kali sshd-session[239103]: pam_unix(sshd:auth): authentication failure
Nov 29 10:56:09 kali sshd-session[239102]: Accepted password for testuser from 127.0.0.1 port 46438 ssh2
Nov 29 10:56:09 kali sshd-session[239102]: pam_unix(sshd:session): session opened for user testuser
Nov 29 10:56:09 kali sshd-session[239102]: pam_unix(sshd:session): session closed for user testuser
Nov 29 10:56:11 kali sshd-session[239104]: Failed password for testuser from 127.0.0.1 port 46448 ssh2
Nov 29 10:56:11 kali sshd-session[239103]: Failed password for testuser from 127.0.0.1 port 46410 ssh2
Nov 29 10:56:12 kali sshd-session[239101]: Failed password for testuser from 127.0.0.1 port 46412 ssh2
```

Note: Kali does not write a traditional `/var/log/auth.log` by default. 
Authentication events were instead found in the systemd journal, scoped 
to the SSH service with `journalctl -u ssh`.

## Key Findings

### Finding 1 — Four Distinct Login Attempts, Identifiable by Port
Each of Hydra's 4 password attempts created a separate SSH connection, 
each from a different source port: 46438, 46448, 46410, 46412. Counting 
distinct ephemeral ports in a short time window against one account is 
one way to confirm the number of attempts an automated tool made, 
independent of the attack tool's own self-reported count.

### Finding 2 — Successful Login Logged Identically to a Normal One
The log line for the successful attempt — `Accepted password for 
testuser from 127.0.0.1 port 46438 ssh2` — is indistinguishable in 
format from a legitimate login. The log alone doesn't say "this was an 
attack." The attack signature is the pattern: multiple failures against 
the same account in a tight time window, immediately followed by a 
success.

### Finding 3 — The Vulnerability Was the Password, Not the Open Port
SSH listening on port 22 is normal and necessary in most environments — 
it is not itself the finding. The actual weakness was that `testuser`'s 
password existed in a 4-word test list and was cracked in under 5 
seconds. Recommending that SSH be closed would not reflect how this is 
actually remediated in a real environment.

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Description |
|---|---|---|---|
| Credential Access | Brute Force | T1110 | Hydra used to guess SSH password via wordlist |

## Triage Note

**Observed:** SSH was running and listening on port 22 on the local 
host. Using Hydra, 4 password attempts were made against the account 
`testuser` in parallel. 3 attempts failed; 1 succeeded using the 
password `password123`, confirmed via systemd journal entries showing 
4 distinct source ports within a 4-second window.

**Severity:** High - the account's weak password allowed a successful 
brute-force login within seconds. SSH itself being open is expected 
and normal; the vulnerability is the weak, guessable password.

**Ruled out:** This was a self-run, authorized test against a lab 
account (`testuser`) created specifically for this exercise — not a 
real external compromise.

**Recommendation:** Enforce a strong password policy or disable 
password-based SSH login in favor of SSH key authentication. Add 
account lockout after repeated failed attempts. In a monitored 
environment, alert on multiple failed logins to one account followed 
immediately by a success — that pattern is the indicator of 
compromise, regardless of whether the password was weak or stolen.

## Tools Used
- Hydra v9.6
- Kali Linux SSH service (OpenSSH)
- systemd / journalctl
- Kali Linux terminal
