# Runbook: Suspicious process execution (auditd / EDR)

## Trigger

Any of:
- Wazuh rule **100200** (L10) "auditd: process execution event (key=lab_exec)"
- EDR (Velociraptor) flags a process: unexpected parent, unsigned binary,
  execution from /tmp, /dev/shm, or a web-server user spawning a shell
- A burst of `execve` events right after a login (script behaviour)

## Triage (10-15 min)

1. **Get the process line**: rule 100200 -> the alert carries `comm`, `exe`,
   `auid`, `uid`, `tty`, session id. No tty + auid set = non-interactive
   (script/cron/SSH one-liner), not a human at a keyboard.
2. **Who ran it**: `auid` (login user) vs `uid` (effective). auid=u3, uid=root
   means the user escalated (sudo) — expected for admins, odd for service accounts.
3. **What spawned it**: ppid chain. `sshd -> bash -c "..."` = remote command.
   `www-data -> /bin/sh` = web compromise. cron/systemd = check the unit/crontab.
4. **Burst check**: N execve events within a second right after a session opens
   (lab reference: 28 events / 400 ms, case SOC-2026-005) = scripted recon,
   not interactive work.
5. **Command content**: `whoami; hostname; uname -a; id` = classic post-login
   recon (T1033/T1057/T1082). Curls to unknown IPs, base64 blobs, /tmp paths = worse.
6. **Persistence check** (only if the process looks malicious): new crontab
   entries, systemd units, ~/.ssh/authorized_keys changes, new users.

## Verdict

- Known admin activity, interactive tty, business hours -> benign, close.
- No-tty scripted burst after an unexpected login -> **true positive, P2**
  (P1 if persistence found or data left the host).

## Escalate to L2 with

- rule id, session id, auid/uid, exe + full command line, ppid chain
- auth context: which login preceded it (source IP, time)
- requested: EDR timeline for the host, block source IP, image the host
  if persistence confirmed

## Contain (lab)

```bash
sudo iptables -A INPUT -s <SRC_IP> -j DROP
sudo pkill -KILL -s <SESSION_ID>   # kill the session's processes
```

## Document

Add a line to `incident-register.csv` (see case SOC-2026-005 for a worked example).
