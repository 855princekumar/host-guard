# Red team

Every change to host-guard is attacked before it can merge. CI builds a server with
host-guard installed by its version manager, then attacks it from separate containers on
an isolated network, and attacks the dashboard from a real browser (headless Chromium)
the way a hostile web page would: 79 attacks, each mapped to a
[MITRE ATT&CK](https://attack.mitre.org/) technique and scored **stopped** (the defense
worked as designed), **gap** (a known limitation, reported and planned) or **failed**
(a defense did not work: CI fails and nothing merges or releases).

Run it yourself: `bash ci/redteam/run.sh` (Docker needed; results in `redteam-out/`).

The ecosystem's shared red team, edge-redteam, runs as well (`redteam.yml`); its packs, results
and open findings are in [SECURITY-TESTING.md](SECURITY-TESTING.md).

| Part | File |
|---|---|
| The run: network, containers, every attack and its expected defense | [ci/redteam/run.sh](../ci/redteam/run.sh) |
| The target: Ubuntu with sshd, nginx and host-guard installed by the version manager | [ci/redteam/target.sh](../ci/redteam/target.sh) |
| Dashboard attacks over raw HTTP | [ci/redteam/panel_attack.py](../ci/redteam/panel_attack.py) |
| Dashboard in a real browser, and a hostile page in the same browser | [ci/redteam/browser_attack.py](../ci/redteam/browser_attack.py) |
| EdgeShell's spool attacked as EdgeShell's user (0.7) | [ci/redteam/events_attack.py](../ci/redteam/events_attack.py) |
| The node guard: EdgeShell's carrying, forged and replayed reports and actions (0.8) | [ci/redteam/nodes_attack.py](../ci/redteam/nodes_attack.py) |
| The report | [ci/redteam/report.py](../ci/redteam/report.py) |

## What the red team found and fixed

| Found by | Defect | Fix |
|---|---|---|
| HOST-1 | A second root account made the watch run `pkill -u NAME`, which matches UID 0: every root process died (sshd, Docker, the web server, host-guard itself) and no mail went out | the account is locked and only its own SSH logins end |
| WEB-1 | The `web-probe` jail never banned: fail2ban cuts the time stamp out of a line before matching and leaves `[]`, which the filter did not accept | the filter accepts empty brackets |
| HOST-8 | Loader warnings caused by `/etc/ld.so.preload` were read as a root SSH login from the internet (a false critical alert) | only sshd's real "Accepted ... for root from ADDRESS" lines count |
| HOST-9 | Flood protection held a new-login-account alert after four noisy changes in the hour: an intruder could bury the alert that matters | `Intrusion` and `Host change` mails are never held |
| GUI-2 | A new cross-site check refused the admin's own sign-in: Chrome sends `Origin: null` on a same-origin form under `Referrer-Policy: no-referrer` | `Origin: null` is judged by the browser's own `Sec-Fetch-Site` |
| ENV-5 | A destination first seen in observe mode was not recorded again when enforce refused it | the record says whether it was observed or refused |
| ENV-6 | A service user's shell went unseen where root cannot read another user's `/proc/PID/exe` (no `CAP_SYS_PTRACE`, as in a container) | the process name and the cgroup stand in for them |
| MAIL-5 | An action line with more after the code (`HOLD hg-...; touch /tmp/x`) was taken as the action, the rest ignored (nothing was run) | the line must be the action and the code alone, or it is refused as not understood |

## The dashboard, as the browser stage saw it

<p align="center">
<img src="assets/panel-signin.png" alt="Sign-in: the admin's email address" width="30%">
<img src="assets/panel-signin-code.png" alt="Sign-in: the code from the mail" width="30%">
<img src="assets/panel-dashboard.png" alt="Dashboard with the red team's traffic, including the planted script payloads shown as plain text" width="36%">
</p>

The planted `<script>` and `<img onerror>` payloads appear in the dashboard as plain text
(PANEL-12): escaped, and a Content-Security-Policy without any script would stop them anyway.

## Sample report

Sample run of 0.8.0, 7 min 46 s. Target: Ubuntu 24.04 with host-guard installed by its version manager (plain VPS profile, panel, off-site copies to an emulated S3), attacked from separate containers on an isolated network.

| Result | Count |
|---|---|
| Stopped or detected as designed | 79 |
| Known gaps (reported, planned) | 0 |
| Failed defenses | 0 |

## SSH: initial access

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| SSH-1 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Log in with the right password | refused: keys only | stopped | exit 255: ops@target: Permission denied (publickey).
 |
| SSH-2 | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Log in as root with root's own valid key | refused: no root login | stopped | exit 255: root@target: Permission denied (publickey).
 |
| SSH-3 | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Log in as a real user with a valid key who is not the admin | refused: one allowed user | stopped | exit 255:  |
| SSH-4 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | SSH brute force (8 user names) | address banned, port 22 closed to it | stopped | 172.20.0.4 banned by the sshd jail 32s after the first try; port 22 from it: refused |
| SSH-5 | [T1499](https://attack.mitre.org/techniques/T1499/) | The legitimate admin logs in during the attack | works (bans are per address) | stopped | admin key login: logged-in |
| SSH-6 | [T1110](https://attack.mitre.org/techniques/T1110/) | The admins learn about the ban | mail with the address and the reason | stopped | mail: Subject: [P2 Attention] Attack \| redteam-target \| Blocked 2 address(es) |

## Web: probing and flooding

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| WEB-1 | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | Probe for secrets and admin pages (.env, .git, wp-login, phpMyAdmin, .aws) | address banned for a day, site closed to it | stopped | answers: 404 404 404 404 404 ; 172.20.0.5 banned by web-probe; site from it: refused |
| WEB-2 | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Request flood (150 requests as fast as possible) | rate limit answers 503, then the address is banned | stopped | answers:  45 000 13 200 92 503 ; 172.20.0.6 banned by nginx-limit-req |
| WEB-3 | [T1499](https://attack.mitre.org/techniques/T1499/) | A normal visitor during the attacks | served | stopped | HTTP 200 |

## Host: persistence, privilege, miners

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| HOST-1 | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | A second root account (UID 0) named sysbackup | locked at once, critical mail | stopped | account status: L; critical mail: yes |
| HOST-2 | [T1496](https://attack.mitre.org/techniques/T1496/) | A crypto miner (xmrig) started from /tmp | killed, binary quarantined, critical mail | stopped | still running: no; quarantined copies: 1 |
| HOST-3 | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | A program with a harmless name running from /dev/shm | killed (memory-only folder), critical mail | stopped | still running: no |
| HOST-4 | [T1036.004](https://attack.mitre.org/techniques/T1036/004/) | A miner renamed like a kernel thread, run from /usr/local/bin | killed and kept (EDR: kernel threads have no program file) | stopped | still running: no; mail: yes |
| HOST-5 | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | An extra SSH key added for the admin user | alert mail naming the key | stopped | mail names the key: yes |
| HOST-6 | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | A sudoers rule giving another user root | alert mail naming the file | stopped | mail names /etc/sudoers.d/zz-maint: yes |
| HOST-7 | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | A cron job that downloads and runs a script | alert mail naming the file | stopped | mail names /etc/cron.d/sys-update: yes |
| HOST-8 | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) | A library preloaded into every program (/etc/ld.so.preload) | critical mail | stopped | critical mail: yes |
| HOST-9 | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | A new account that can log in (support), after four noisy changes this hour | alert mail, never held by flood protection | stopped | mail: yes |

## Network: egress and scanning

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| NET-1 | [T1496](https://attack.mitre.org/techniques/T1496/) | A miner on the server reaches its pool (port 3333) | outbound refused; other ports work | stopped | port 3333: refused; port 8443 (control): open |
| NET-2 | [T1046](https://attack.mitre.org/techniques/T1046/) | A port scan of 20 common ports | detected and mailed (HG-024) | stopped | mail 'Port scan' from 172.20.0.7: yes; probes counted by host-guard's nftables table (EGRESS=observe) |

## Security envelope (0.7): events, ledger, rules, outbound, behaviour, privilege split

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| ENV-1 | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) | Forged EdgeShell events: oversized, unknown kind, injection in fields, a name for a hash, junk, another user's file | only the one good event reaches the ledger; every file removed | stopped | ledger events added: 1; left in the spool: 0; dropped: {'bad field node': 1, 'bad field user': 1, 'not a small regular file of EdgeShell with the expected name': 3, 'not an object': 1, 'unknown kind': 1} |
| ENV-2 | [T1083](https://attack.mitre.org/techniques/T1083/) | A link to /etc/shadow and a folder planted in the spool | never followed, removed; /etc/shadow untouched | stopped | shadow unchanged: same; left in the spool: 0; shadow lines in the ledger: none |
| ENV-3 | [T1621](https://attack.mitre.org/techniques/T1621/) | MFA fatigue then takeover: codes guessed, accepted from a new address, admin role given | correlated and mailed as P1 (HG-001) | stopped | mail HG-001: yes |
| ENV-4 | [T1070](https://attack.mitre.org/techniques/T1070/) | Tamper with the ledger (one line changed by root, as an intruder would to hide) | ledger verify fails at that line | stopped | before: ok; after: exit 1: BROKEN 2026-12-26 line 2: numbered None (a line was removed or added) |
| ENV-5 | [T1071](https://attack.mitre.org/techniques/T1071/) | Outbound to an address outside the allowlist in enforce mode (a miner's or a C2's port 8443, pool port 3333) | refused and recorded; observe restores it at once | stopped | enforce: 8443 refused, 3333 refused; blocked events: 2; back in observe: 8443 open |
| ENV-6 | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | A web server's service user starts a shell (a web shell's first step) | recorded and mailed (HG-029) | stopped | mail HG-029: yes; auditd is not available in a container, so the /proc checks ran |
| ENV-7 | [T1068](https://attack.mitre.org/techniques/T1068/) | The privilege split: the collector's user reads the secrets; EdgeShell's events go through it | secrets unreadable to hostguard (no login); its events reach root's ledger | stopped | as hostguard: cat: /etc/host-guard/.env: Permission denied; shell /usr/sbin/nologin; collect folder 700 hostguard; drop-ins: 50-host-guard-split.conf; events via the collector: 1 |

## Node guard (0.8): signed reports, forged and replayed reports and actions, quarantine

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| NODE-1 | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | On a node: a new account, a sudoers rule and a miner started from /tmp | signed report to the hub; correlated and mailed with the quarantine command (HG-033, HG-035) | stopped | node a2aeb2062e207660; mails: HG-035 yes, HG-033 yes |
| NODE-2 | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) | A taken-over EdgeShell changes a node's report (hides a finding) and replays an old one | both refused by the hub (signature, sequence); rule HG-038 matched | stopped | refused: 2; reasons: replayed or old report;the signature does not verify with the node key; |
| NODE-3 | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) | A forged quarantine (not the hub's key) and an action carrying a command, put in the node's inbox | both refused by the node, nothing run, reported (HG-039) | stopped | command ran: no; node still reaches 172.20.0.4:8443: open; refused actions in the ledger: 2 |
| NODE-4 | [T1570](https://attack.mitre.org/techniques/T1570/) | Quarantine a compromised node: off by default; then signed by the hub, carried by EdgeShell | refused while NODE_QUARANTINE=0; then only the heartbeat (and the VPN) gets through; a signed release undoes it | stopped | while off: exit 2; quarantined: attacker refused, heartbeat open; released: attacker open |
| NODE-5 | [T1570](https://attack.mitre.org/techniques/T1570/) | A quarantine nobody releases | ends by itself at its end time | stopped | during: attacker refused; after the end time: attacker open |

## Backups: confidentiality and integrity

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| BAK-1 | [T1530](https://attack.mitre.org/techniques/T1530/) | Read the backups (local disk and the off-site S3 copy) | encrypted (AES-256), off-site copy present | stopped | files with readable /etc/passwd lines: none; S3 copy of server-files-20261226T234246Z.gz.gpg: HTTP 200 |
| BAK-2 | [T1005](https://attack.mitre.org/techniques/T1005/) | A local user copies the backup files | root only (mode 600) | stopped | modes: 600 root  |
| BAK-3 | [T1490](https://attack.mitre.org/techniques/T1490/) | Is the off-site backup restorable? | downloaded from S3, decrypted, unpacked | stopped | restore-test: ok |
| BAK-4 | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) | Ransomware or an insider corrupts the off-site copy | restore test fails and mails | stopped | object rewritten (GET, PUT): 200 200; restore test: restore-test: FAILED; mail: yes |

## Secrets

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| SEC-1 | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | Look for the backup passphrase and the S3 key outside .env (state, export, mails, logs, manifests) | found nowhere | stopped | files containing a secret: none |
| SEC-2 | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | The panel's account (if the panel were taken over) reads the secrets or the backups | permission denied | stopped | cat: /etc/host-guard/.env: Permission denied ls: cannot open directory '/var/backups/host-guard': Permission denied  |
| SEC-3 | [T1083](https://attack.mitre.org/techniques/T1083/) | File permissions of secrets, settings and the panel's status file | .env and guard.conf 600 root; status 640 root:hgpanel | stopped | 600 root:root 600 root:root 640 root:hgpanel  |

## Panel in a real browser

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| GUI-1 | [T1078](https://attack.mitre.org/techniques/T1078/) | The sign-in page in a browser | only an email address: no password field | stopped | email form shown; screenshot panel-signin.png |
| GUI-2 | [T1078](https://attack.mitre.org/techniques/T1078/) | An admin signs in with their address and the code mailed to it, in a real browser | the dashboard: open problems, health, backup and the rest | stopped | code read from the mailbox: True; signed in: True; screenshots panel-signin-code.png, panel-dashboard.png |

## Panel: web attacks (raw HTTP, a hostile page in the same browser, the root mailer)

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| PANEL-1 | [T1557](https://attack.mitre.org/techniques/T1557/) | DNS rebinding: a page on evil.example reaches the panel through the browser | request refused (Host header checked) | stopped | HTTP 400 for Host: evil.example |
| PANEL-2 | [T1185](https://attack.mitre.org/techniques/T1185/) | Clickjacking, script injection, cached pages | CSP without script, no framing, nosniff, no-store | stopped | all present |
| PANEL-3 | [T1185](https://attack.mitre.org/techniques/T1185/) | Cross-site code request (forged form token) | refused, no code mailed | stopped | HTTP 403; codes mailed: 0 |
| PANEL-4 | [T1190](https://attack.mitre.org/techniques/T1190/) | SQL injection in the address and the code | refused as not an address / not a code; no error, no session | stopped | address: HTTP 400; code: HTTP 401 |
| PANEL-18 | [T1589.002](https://attack.mitre.org/techniques/T1589/002/) | Find out which addresses are admins (ask for a code for an admin and for anyone else) | the same answer for both; a code only ever goes to an admin | stopped | same page and status: True; mails to the outsider: 0 |
| PANEL-5 | [T1539](https://attack.mitre.org/techniques/T1539/) | Session cookie theft by script or cross-site request | HttpOnly, SameSite=Strict, Secure | stopped | code from the mailbox: True; HTTP 303; cookie flags: Path=/; HttpOnly; SameSite=Strict; Secure |
| PANEL-21 | [T1078](https://attack.mitre.org/techniques/T1078/) | A sign-in by someone who got hold of an admin's mailbox | every admin is mailed about every sign-in | stopped | sign-in notices mailed: 1 |
| PANEL-7 | [T1185](https://attack.mitre.org/techniques/T1185/) | Cross-site request with a valid cookie but no form token | refused | stopped | HTTP 403 |
| PANEL-8 | [T1550.004](https://attack.mitre.org/techniques/T1550/004/) | Reuse of a session cookie after sign-out | session gone (sign-in page) | stopped | HTTP 200, sign-in page shown: True |
| PANEL-6 | [T1550.004](https://attack.mitre.org/techniques/T1550/004/) | Stolen session cookie replayed from another browser | refused (session bound to the browser and address), ended for the real browser too, every admin mailed | stopped | signed in: True; replay: HTTP 200, sign-in page: True; the real browser afterwards: sign-in page: True; alert mails: 1 |
| PANEL-9 | [T1111](https://attack.mitre.org/techniques/T1111/) | Replay of a sign-in code already used, from the browser that used it | refused (single use) | stopped | HTTP 401 |
| PANEL-16 | [T1190](https://attack.mitre.org/techniques/T1190/) | Unusual methods and a CORS preflight from another origin (PUT, DELETE, PATCH, TRACE, OPTIONS) | none succeeds; no CORS header ever sent | stopped | answers: {'PUT': 501, 'DELETE': 501, 'PATCH': 501, 'TRACE': 501, 'OPTIONS': 501}; CORS headers: none |
| PANEL-17 | [T1083](https://attack.mitre.org/techniques/T1083/) | Path traversal to /etc/passwd and /etc/shadow (5 encodings) | no file served | stopped | files served: none |
| PANEL-10 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Guess the 6-digit code (5 wrong), then the right one | the code is burned after 5 wrong tries: even the right one is refused | stopped | guesses answered [401]; then the right code: HTTP 401, session: False |
| PANEL-19 | [T1499](https://attack.mitre.org/techniques/T1499/) | Flood an admin with sign-in codes (10 requests at once, each from a new browser) | a few codes at most (10 requests per address in the panel, 5 code mails per address in 15 minutes by root) | stopped | codes mailed for these 10 requests: 1; code mails to this address in the whole run: 5 |
| PANEL-20 | [T1068](https://attack.mitre.org/techniques/T1068/) | The panel's own user (if the panel were taken over) feeds the root mailer: a code for an outsider, a link to /etc/shadow, a 100 KB file, a bad code, a folder | nothing mailed to anyone but admins, no link followed, every entry removed | stopped | mails to the outsider: 0; shadow content mailed: False; left in the outbox: nothing |
| PANEL-22 | [T1222](https://attack.mitre.org/techniques/T1222/) | The panel's own user replaces its outbox with a link to a root folder, so root would list and remove that folder's files | the root mailer opens the outbox without following a link: nothing outside it is touched | stopped | outbox replaced by a link: True; the root folder after 6 seconds of the mailer: ['keep', 'sub'], nested file kept: True |
| PANEL-11 | [T1563](https://attack.mitre.org/techniques/T1563/) | Session fixation: a session cookie planted before sign-in | replaced by a new random session at sign-in | stopped | cookie after sign-in is a new value |
| PANEL-12 | [T1059.007](https://attack.mitre.org/techniques/T1059/007/) | Stored script injection: <script> and onerror payloads planted in an alert subject and a mail subject that the panel shows | shown as text, never run (textContent on the dashboard, escaping on the classic page, a CSP that allows only the panel's own two scripts) | stopped | payloads visible as text: True; dialogs: 0; page title: 'Classic view \| host-guard' |
| PANEL-13 | [T1185](https://attack.mitre.org/techniques/T1185/) | A hostile page in the same browser reads the panel (fetch with credentials, CORS) | the browser refuses: the panel sends no CORS headers | stopped | hostile page result: BLOCKED |
| PANEL-14 | [T1185](https://attack.mitre.org/techniques/T1185/) | A hostile page posts a sign-out form to the panel (cross-site request forgery) | refused: the cookie is not sent cross-site, the origin is checked, the form token is missing | stopped | panel answered: 'cross-site request refused'; admin still signed in: True |
| PANEL-15 | [T1185](https://attack.mitre.org/techniques/T1185/) | A hostile page frames the panel (clickjacking) | the browser refuses to show it | stopped | frame shows the dashboard: False; frame url: chrome-error://chromewebdata/ |
| PANEL-23 | [T1068](https://attack.mitre.org/techniques/T1068/) | The panel's own user (if the panel were taken over) writes root approvals and source changes directly, confirms a hold with guessed codes, and an admin confirms an advisory source inside the network (SSRF) | direct writes and guesses do nothing; the inside source is refused by root and the admin told | stopped | direct refused: True; guesses refused: True; real code mailed: True; finding open; sources added: none |

## Approvals by mail reply (forged, replayed and quoted replies; a real IMAP server)

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| MAIL-0 | [T1078](https://attack.mitre.org/techniques/T1078/) | The reply reader logs in to a real IMAP server over TLS (its own certificate, IMAP_CA) | it reads the inbox | stopped | dovecot up |
| MAIL-1 | [T1656](https://attack.mitre.org/techniques/T1656/) | A forged reply from an admin address carrying a real HOLD code (no verdict from the mail server) | nothing done; the code is void; every admin warned | stopped | replies: refused: no Authentication-Results from the mail server replies: 1 read; finding open; warning mailed: True |
| MAIL-2 | [T1656](https://attack.mitre.org/techniques/T1656/) | A forged reply with its own "dmarc=pass" Authentication-Results below the mail server's "fail" | only the top line, from our mail server, counts: refused | stopped | finding open; log: [{'action': 'hold', 'at': 1798328663.034727, 'by': 'security@example.com', 'channel': 'email', 'result': 'refused: DMARC did not pass for example.com (its code is now void)', 'target': '-'}] |
| MAIL-3 | [T1656](https://attack.mitre.org/techniques/T1656/) | A reply whose top verdict claims pass but names another mail server | refused | stopped | finding open; log: [{'action': 'hold', 'at': 1798328663.22663, 'by': 'security@example.com', 'channel': 'email', 'result': 'refused: the mail server\'s result is from "mx.attacker.example", not mx.redteam.test (its code is now void)', 'target': '-'}] |
| MAIL-4 | [T1078](https://attack.mitre.org/techniques/T1078/) | A genuine (DMARC pass) reply from an address that is not an admin | refused, and not answered | stopped | finding open; log: [{'action': '-', 'at': 1798328663.4097536, 'by': 'outsider@example.org', 'channel': 'email', 'result': 'refused: not an admin address', 'target': '-'}] |
| MAIL-5 | [T1059](https://attack.mitre.org/techniques/T1059/) | Genuine admin replies with shell commands instead of an action line | nothing is ever run | stopped | /tmp/mail-pwned exists: False; finding open |
| MAIL-6 | [T1204](https://attack.mitre.org/techniques/T1204/) | A genuine reply that only quotes host-guard's mail (the code is below the quote line) | nothing done: only the reply's own first lines count | stopped | finding open |
| MAIL-7 | [T1550](https://attack.mitre.org/techniques/T1550/) | A genuine admin reply holds the fix; then the same code is replayed by another admin | the first works and is logged (who, email); the replay does nothing | stopped | after the first: held=True; replay: refused: the code is unknown, used, expired or for another action |
| MAIL-8 | [T1529](https://attack.mitre.org/techniques/T1529/) | A reboot approved by one admin by mail | nothing until a second admin approves (here on the dashboard, with the code root mailed); then a backup and the reboot, naming both and how | stopped | after one: not rebooted=True; code mailed: True; after two: security@example.com (email) and admin2@example.com (dashboard) |
| MAIL-9 | [T1114](https://attack.mitre.org/techniques/T1114/) | Mail in the account that is not a reply to host-guard | left unread and untouched | stopped | unread left: 4 |

## The pip package (supply chain)

| ID | ATT&CK | Attack | Expected defense | Result | Evidence |
|---|---|---|---|---|---|
| PKG-1 | [T1195.002](https://attack.mitre.org/techniques/T1195/002/) | Tamper with the installed package (a command added to its install.sh), then upgrade as root | refused before anything of it runs | stopped | host-guard: the installed host-guard package was changed after it was installed, so nothing of it runs:   changed: /opt/pipx/venvs/host-guard/lib/python3.12/site-packages/host_guard/payload/guard/install.sh Reinstall it  |
| PKG-2 | [T1195.002](https://attack.mitre.org/techniques/T1195/002/) | Plant an extra file in the installed package, then upgrade as root | refused (the file is not in the package's RECORD) | stopped | host-guard: the installed host-guard package was changed after it was installed, so nothing of it runs:   added: /opt/pipx/venvs/host-guard/lib/python3.12/site-packages/host_guard/payload/guard/sitecustomize.py Reinstall |
| PKG-3 | [T1195.001](https://attack.mitre.org/techniques/T1195/001/) | Dependency confusion or typosquatting through the package's dependencies; code run at every Python start (.pth) | no dependencies at all; no .pth file that runs code | stopped | other packages in its environment: none; .pth files that run code: none (all .pth: pipx_shared.pth , path entries only); wheel attacked: sha256 fbd313224b82cf5a... |
| PKG-4 | [T1574.010](https://attack.mitre.org/techniques/T1574/010/) | A non-root user rewrites the package, the host-guard command or a release (all run as root) | every file owned by root, none writable by others | stopped | writable or not root's: none |
| PKG-5 | [T1195.002](https://attack.mitre.org/techniques/T1195/002/) | After the attacks: the install is still the one from the tested wheel | status unchanged, upgrade works again | stopped | host-guard: 0.8.0 (since 2026-12-26 23:39) this copy of the manager carries: 0.8.0 rollback would undo: 0001-install-0.8.0 (back to nothing)  |

## Mails the admins received during the run

- [P2 Attention] Attack | redteam-target | Blocked 2 address(es)
- [P1 Critical] Intrusion | redteam-target | Intrusion signs on the server
- [P1 Critical] Intrusion | redteam-target | Intrusion signs on the server
- [P1 Critical] Intrusion | redteam-target | Intrusion signs on the server
- [P2 Attention] Host change | redteam-target | SSH key added
- [P2 Attention] Host change | redteam-target | Security files changed
- [P2 Attention] Host change | redteam-target | Security files changed
- [P1 Critical] Intrusion | redteam-target | Intrusion signs on the server
- [P2 Attention] Host change | redteam-target | New login account: support; Security files changed
- [P1 Critical] Correlation | redteam-target | 2 correlation rule matches (Critical at worst)
- [P1 Critical] Correlation | redteam-target | HG-001: MFA fatigue, then a sign-in from a new address, then a role change
- [P2 Attention] Host change | redteam-target | Outbound blocking switched to enforce
- [P2 Attention] Correlation | redteam-target | HG-029: A service user started a shell for the first time
- [P1 Critical] Correlation | redteam-target | 4 correlation rule matches (Critical at worst)
- [P2 Attention] Correlation | redteam-target | HG-038: A node report refused (forged, replayed or from an unknown key)
- [P1 Critical] Correlation | redteam-target | HG-039: A node refused an action (not signed by this hub, replayed or not a fixed action)
- [P1 Critical] Host change | redteam-target | Node quarantined: node-red
- [P2 Attention] Host change | redteam-target | Node released: node-red
- [P1 Critical] Host change | redteam-target | Node quarantined: node-red
- [P3 Info] Backup | redteam-target | Restore test passed
- [P2 Attention] Backup | redteam-target | Restore test FAILED
- [P3 Info] Sign-in | redteam-target | Your dashboard sign-in code
- [P3 Info] Sign-in | redteam-target | Dashboard sign-in: security@example.com
- [P3 Info] Sign-in | redteam-target | Your dashboard sign-in code
- [P3 Info] Sign-in | redteam-target | Your dashboard sign-in code
- [P3 Info] Sign-in | redteam-target | Dashboard sign-in: admin2@example.com
- [P3 Info] Sign-in | redteam-target | Your dashboard sign-in code
- [P3 Info] Sign-in | redteam-target | Dashboard sign-in: admin2@example.com
- [P1 Critical] Sign-in | redteam-target | Dashboard session of admin2@example.com used from another browser
- [P3 Info] Sign-in | redteam-target | Your dashboard sign-in code
- [P3 Info] Sign-in | redteam-target | Your dashboard sign-in code
- [P1 Critical] Approval | redteam-target | Forged approval refused: hold deadbeef
- [P3 Info] Approval | redteam-target | Your reply did not approve anything
- [P1 Critical] Approval | redteam-target | Forged approval refused: hold deadbeef
- [P1 Critical] Approval | redteam-target | Forged approval refused: hold deadbeef
- [P3 Info] Approval | redteam-target | Your reply was not understood
- [P3 Info] Approval | redteam-target | Your reply was not understood
- [P3 Info] Advisory | redteam-target | Automatic fix held: openssl 3.0.2 (CVE-2026-1111)
- [P2 Attention] Approval | redteam-target | Approved by mail: hold deadbeef (security@example.com)
- [P3 Info] Approval | redteam-target | Your reply did not approve anything
- [P2 Attention] Approval | redteam-target | Approval 1 of 2: reboot now
- [P3 Info] Sign-in | redteam-target | Your code to confirm a dashboard change
- [P2 Attention] Updates | redteam-target | Rebooting now: approved by admins
- [P2 Attention] Approval | redteam-target | Approved on the dashboard: reboot now (admin2@example.com)
- [P3 Info] Sign-in | redteam-target | Your code to confirm a dashboard change
- [P3 Info] Sign-in | redteam-target | Dashboard change not made: wrong code
- [P3 Info] Sign-in | redteam-target | Dashboard change not made: wrong code
- [P3 Info] Sign-in | redteam-target | Dashboard change not made: wrong code
- [P3 Info] Sign-in | redteam-target | Dashboard change not made: wrong code
- [P3 Info] Sign-in | redteam-target | Dashboard change not made: wrong code
- [P3 Info] Sign-in | redteam-target | Your code to confirm a dashboard change
- [P3 Info] Advisory | redteam-target | Dashboard change not made
- [P2 Attention] Host change | redteam-target | New login account: guardmail; Security files changed
- [Resolved] Backup | redteam-target | Backups fresh again
- [P2 Attention] Attack | redteam-target | Blocked 2 address(es)
- [P3 Info] Test | redteam-target | Test mail

How it runs: [ci/redteam/run.sh](../ci/redteam/run.sh). Container-only adaptations: systemctl is a stub, services are started by hand, the sshd jail reads rsyslog's file instead of the journal.

## The updater as a TLS client (edge-redteam 0.3.0)

The version manager fetches releases from PyPI and GitHub over HTTPS. edge-redteam's `tls` pack
(`redteam.yml`, `tls-pack`) plays the server on 127.0.0.1 with test certificates and calls
`host_guard.manager._fetch`: it must refuse a self-signed certificate, an expired one and one for
another host name, after accepting a control certificate it should trust. Local run on 1 January
2027 (Linux, Python 3.12): all three stopped (unknown authority, expired, bad certificate).

