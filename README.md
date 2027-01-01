<div align="center">

<img src="docs/assets/banner.svg" alt="host-guard: one Linux server watched, patched, backed up and proven restorable. Python standard library and systemd, no agent, no bill." width="100%">

<a href="docs/assets/host-guard-intro.mp4" title="Watch the 42-second intro with sound (MP4)"><img src="docs/assets/host-guard-intro.webp" alt="host-guard in 42 seconds: health and intrusion watch every 5 minutes, encrypted backups with restore tests, early warning, the patch window and a one-command install" width="100%"></a>

<sub>host-guard in 42 seconds. <a href="docs/assets/host-guard-intro.mp4">Watch with sound (MP4)</a></sub>

**Security, health, backups and early warning for one Linux server.**<br>
For anyone running a product on a single cloud instance, VPS or bare-metal box without a platform team.

[![CI](https://github.com/855princekumar/host-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/855princekumar/host-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/host-guard)](https://pypi.org/project/host-guard/)
[![CodeQL](https://github.com/855princekumar/host-guard/actions/workflows/codeql.yml/badge.svg)](https://github.com/855princekumar/host-guard/actions/workflows/codeql.yml)
[![edge-redteam](https://github.com/855princekumar/host-guard/actions/workflows/redteam.yml/badge.svg)](docs/SECURITY-TESTING.md)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)

[![Python](https://img.shields.io/badge/python-3.10%2B%2C%20standard%20library%20only-3776AB?logo=python&logoColor=white)](guard/hostguard.py)
[![systemd](https://img.shields.io/badge/runs%20on-systemd%20timers-30D475?logo=linux&logoColor=white)](guard/systemd/)
[![Ubuntu | Debian](https://img.shields.io/badge/OS-Ubuntu%2022.04%20to%2026.04%20%7C%20Debian%2012-E95420?logo=ubuntu&logoColor=white)](docs/INSTALL.md)
[![Anywhere](https://img.shields.io/badge/runs%20on-AWS%20%7C%20Google%20Cloud%20%7C%20Azure%20%7C%20Oracle%20%7C%20VPS%20%7C%20bare%20metal-0f172a)](docs/CLOUDS.md)

[![Bandit](https://img.shields.io/badge/security%20lint-Bandit-yellow)](.github/workflows/ci.yml)
[![gitleaks](https://img.shields.io/badge/secret%20scan-gitleaks-blueviolet)](.github/workflows/ci.yml)
[![Red team](https://img.shields.io/badge/red%20team-53%20attacks%20stopped%2C%203%20gaps%20open-c0392b)](docs/REDTEAM.md)
[![Rollback](https://img.shields.io/badge/install-manifest%20%2B%20rollback-success)](docs/VERSIONS.md)
[![No agent](https://img.shields.io/badge/agent-none-lightgrey)](#why-host-guard)

[![CPU](https://img.shields.io/badge/CPU-~1%25%20of%20a%202%20vCPU%20VM%20(measured)-059669)](docs/PERFORMANCE.md)
[![Memory](https://img.shields.io/badge/always%20in%20memory-26%20MB%20(panel%20only)-1a56db)](docs/PERFORMANCE.md)
[![Disk](https://img.shields.io/badge/on%20disk-4.4%20MB-0891b2)](docs/PERFORMANCE.md)
[![Network](https://img.shields.io/badge/downloads-~47%20MB%20a%20day-7c3aed)](docs/PERFORMANCE.md)
[![Dashboard](https://img.shields.io/badge/dashboard-Apache%20ECharts%2C%20no%20CDN-d97706)](docs/PANEL.md)
[![Bulletins](https://img.shields.io/badge/bulletins-Oracle%20%7C%20AWS%20%7C%20GCP%20%7C%20Azure%20%7C%20VPS%20%7C%20distros-dc2626)](docs/ADVISORIES.md#cloud-and-vendor-bulletins)

[Install](docs/INSTALL.md) · [Versions and rollback](docs/VERSIONS.md) · [How it works](docs/HOW-IT-WORKS.md) · [Advisories](docs/ADVISORIES.md) · [Approvals](docs/APPROVALS.md) · [Clouds](docs/CLOUDS.md) · [Mail](docs/MAIL.md) · [Red team](docs/REDTEAM.md) · [Configuration](docs/CONFIGURATION.md) · [Running cost](docs/COST.md) · [Performance](docs/PERFORMANCE.md) · [Panel](docs/PANEL.md) · [Releasing](docs/RELEASING.md) · [CI and testing](docs/CI.md) · [Security testing](docs/SECURITY-TESTING.md) · [Security](SECURITY.md)

</div>

## Why host-guard

Small products often run on one server. Nobody watches it at night, backups are
"probably fine", and security updates wait until something breaks. Monitoring
suites and security agents cost money, need their own servers, and send data
somewhere else.

host-guard is one Python file (standard library only) and a few systemd timers.
It installs with one command, keeps every secret in one root-only file on the
server, and mails every admin when a person is needed. Nothing leaves the server
except the mail and, if you want, an encrypted backup copy in S3.

<img src="docs/assets/how-it-works.svg" alt="How host-guard works: systemd timers start the jobs; health and intrusion watch every 5 minutes, early warning every 6 hours, a nightly encrypted backup, a weekly scan, restore test and patch window; results go to every admin's inbox and to an optional local panel" width="100%">

## What it does

| Job | How often | What it checks or does | When something is wrong |
|---|---|---|---|
| Health | every 5 min | disk, memory, containers, HTTPS answer, TLS certificate, database replication, backup age, pending reboot, new bans | one alert, then a "resolved" mail |
| Intrusion watch | every 5 min | extra root accounts, new login accounts and SSH keys, changed sudo, SSH, cron and systemd files, rootkit preload, crypto miners, programs in memory-only folders, root SSH from the internet | critical mail at once; extra root accounts locked, miners killed (a copy kept); optional lockdown of the web server |
| Early warning | every 6 h | CISA's exploited vulnerabilities, Ubuntu security notices, OSV advisories for the Python packages in your containers, matched to what runs here | mail with the advisory and the fixed version |
| Advisories | every 6 h | every package, container, server program and library against CISA KEV, OSV, NVD, EPSS, endoflife.date and vendor pages; news, research labs and the admins' own sources as context ([advisories](docs/ADVISORIES.md)) | Critical at once, Moderate per run; optional automatic fix after a hold, with a restore point and rollback |
| Approvals | every 2 min (optional) | an admin fixes, holds or approves a reboot by replying to the mail, on the dashboard or on the server; only fixed actions, single-use codes, the mail server's DMARC verdict, two admins for a reboot ([approvals](docs/APPROVALS.md)) | every approval and refusal logged with who and how, and mailed to every admin |
| Backup | nightly | your database (MariaDB or PostgreSQL) or any command's output, gzipped, encrypted with AES-256, checksummed, newest 3 kept, optional S3 copy | alert if the dump, encryption or upload fails |
| Restore test | weekly | the newest backup decrypted and loaded into a throwaway database (or unpacked completely) | alert: a backup that does not restore is no backup |
| Scan | weekly | Trivy on every running image, Lynis on the host | mail with what to fix |
| Patch window | weekly | security updates install daily; the reboot they need happens here, after a fresh backup and only with healthy replication | reboot postponed, with the reason |
| Daily report | daily | at a glance (OK or ATTENTION per area), what needs a person, every detail, the running cost, priced from the provider's own price list (AWS, Azure, Oracle, Google Cloud, Linode, Vultr, OVHcloud, DigitalOcean, Hetzner) or the price you entered, and where it could cost less ([cost](docs/COST.md)) | problems listed first |
| EdgeShell's security events (0.7, off until `hostguard events on`) | every minute | sign-ins, MFA, roles, tokens, rollouts, terminals and node commands from [EdgeShell](https://github.com/855princekumar/edgeshell), through a one-way spool read without links, owner and size checked ([events](docs/EVENTS.md)) | into the ledger for the rules; forged or oversized events dropped and counted |
| Ledger (0.7) | every minute | every event from every source in a hash-chained daily file, sealed at midnight UTC: the final hash in the daily report, the day copied off-site; `hostguard ledger verify` ([ledger](docs/LEDGER.md)) | a broken chain is a P1 mail |
| Correlation rules (0.7, `RULES=1`) | every minute | 30 rules (threshold, sequence, new value), each with a level and MITRE ATT&CK ids: MFA fatigue then a role change, a stolen token on many nodes, a banned address signing in, a port scan ([rules](docs/RULES.md)) | mailed by level; exported to edge-intelligence; only ban, hold and alert run without an admin |
| Outbound blocking (0.7, `hostguard egress observe`) | every minute | an nftables allowlist for the host and its containers, observe first; probes to closed ports counted ([outbound](docs/EGRESS.md)) | what would be blocked in the report; `egress enforce` refuses it, `egress observe` undoes that at once |
| Behaviour checks (0.7, `hostguard edr on`) | every 5 min | auditd rules (or /proc): programs run from temporary folders, service-user shells, fake kernel threads, `ptrace`, new listening ports ([EDR](docs/EDR.md)) | a program named like a kernel thread is killed and kept; the rest mailed through the rules |
| Node guard (0.8, `hostguard nodes on`) | every 5 min on each node | an EdgeShell app on every edge node: SSH settings, accounts, sudoers, listening ports, programs from temporary folders, miners, a few files; signed reports to the hub's ledger and rules ([node guard](docs/NODE-GUARD.md)) | mailed with the quarantine command; a quarantine is a signed, fixed action an admin sends (`NODE_QUARANTINE=1`), keeping only the VPN and the heartbeat, ending by itself |
| Privilege split (0.7, `hostguard split on`) | with each job | downloads and EdgeShell's events read by the unprivileged `hostguard` user in a systemd sandbox ([privilege split](docs/PRIVILEGE-SPLIT.md)) | |

On install it also hardens the base: SSH by key only for one user, fail2ban for
SSH and repeat offenders (and for sign-in floods and probes when you give it the
web logs), kernel network settings, outbound mining ports blocked, automatic
security updates.

## Proven by attack

Every change is attacked in CI before it can merge: 79 real attacks on an isolated
network against a server installed by the version manager, plus the dashboard attacked
from a real browser, each mapped to MITRE ATT&CK.
**79 stopped or detected, 0 known gaps, 0 failed** (0.8.0). The suite lives in
[ci/redteam/](ci/redteam/) and runs as the `Red team` job, required for every merge and release.

| Phase | Attacks | Result |
|---|---|---|
| SSH: brute force, password, root, wrong user | 6 | 6 stopped |
| Web: probes for secrets, request floods | 3 | 3 stopped |
| Host: root backdoor, miners (also renamed like a kernel thread), SSH keys, sudoers, cron, preload | 9 | 9 stopped |
| Network: mining-pool egress, port scan | 2 | 2 stopped |
| Security envelope (0.7): forged events, links in the spool, MFA-fatigue takeover, ledger tampering, outbound in enforce mode, service-user shell, privilege split | 7 | 7 stopped |
| Node guard (0.8): findings on a node, a tampered and a replayed report, a forged quarantine and an action carrying a command, quarantine and release, the end time | 5 | 5 stopped |
| Backups: theft, tampering of the off-site copy, restore | 4 | 4 stopped |
| Secrets: leaks, file permissions, panel account | 3 | 3 stopped |
| Dashboard in a real browser: sign-in with the mailed code, screenshots | 2 | 2 stopped |
| Dashboard attacks: DNS rebinding, CSRF, CORS, framing, stored XSS, SQL injection, session fixation, theft and replay from another browser, code replay and guessing, address enumeration, code flooding, a taken-over panel abusing the root mailer or swapping its outbox for a link, methods, path traversal | 23 | 23 stopped |
| Approvals by mail reply: forged, replayed and quoted replies, a real IMAP server | 10 | 10 stopped |
| The pip package: tampered or planted files, dependencies, startup code, write access | 5 | 5 stopped |

The three gaps of 0.6 (a miner renamed like a kernel thread, a port scan, a stolen session cookie
replayed from another browser) are closed by the 0.7 envelope.
The suite found and fixed five real defects on its first runs.
[Full report, screenshots and samples of the mails it sent](docs/REDTEAM.md).

**Advisories checked against known answers (0.9.2).** A weekly CI job, and every change to the
advisory code, scans real containers with well-known histories: an old nginx and an old Redis must
raise their published CVEs and end-of-life notices, and the current releases must raise nothing a
vendor or NVD does not confirm. It caught a vendor parser that read none of nginx.org's advisories
and false alerts from checking the vendor's own package against Debian's data; both are fixed in
0.9.2 ([docs/ADVISORIES.md](docs/ADVISORIES.md)).

**Security testing with the ecosystem's shared red team.** On top of its own suite, host-guard runs
[edge-redteam](https://github.com/855princekumar/edge-redteam) (`redteam.yml`): the web pack against
the panel, the ssh and host packs against the hardened test server, the shared OWASP ZAP baseline,
and the shared release audit gate. Local runs of 28 and 29 Dec 2026 (edge-redteam 0.2.0): 15 stopped, 0 gaps, 0 failed, ZAP 0 FAIL.
The one weakness it found (a blocked sign-in answered 401, not 429) is fixed. Details: [docs/SECURITY-TESTING.md](docs/SECURITY-TESTING.md).

## Runs anywhere, sets itself up

The cloud is read from its own metadata service; anything else is a VPS or bare metal.
The installer records it and adapts: the off-site store that fits, the cost estimate
(AWS prices only on AWS), the usual login user.

| | AWS | Google Cloud | Azure | Oracle Cloud | VPS or bare metal |
|---|---|---|---|---|---|
| Detected by | IMDSv2 | `Metadata-Flavor: Google` | `Metadata: true` | `Bearer Oracle` | no metadata service |
| Off-site copy | S3 | Cloud Storage (S3 interop) | Blob (SAS URL) | Object Storage (pre-authenticated URL or S3 API) | any S3-compatible store |
| Tested in CI with | Floci, AWS Emulator | Floci GCP | Azurite | Floci OCI | |

[docs/CLOUDS.md](docs/CLOUDS.md).

## Mail that sorts itself

```
[P1 Critical]  Intrusion    | web-01 | Intrusion signs on the server
[P2 Attention] Attack       | web-01 | Blocked 3 address(es)
[P3 Info]      Backup       | web-01 | Restore test passed
[Daily]        Daily report | web-01 | Daily report: all good
```

Severity, then category, then server, in every subject, plus `List-Id` and
`X-Host-Guard-*` headers for filters. P1 always goes out at once; similar P2 and P3
mails are capped per hour, so an attack does not bury the inbox.
[docs/MAIL.md](docs/MAIL.md).

## Quick start

On the server (Ubuntu 22.04 to 26.04 or Debian 12), with an SSH key that works and a
second session open:

```bash
sudo apt install -y pipx
sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install host-guard
sudo host-guard install --mail-to you@gmail.com,teammate@example.com \
     --profile examples/profiles/plain-vps.conf --with-trivy
```

(From a clone instead: `sudo ./host-guard install ...` in the repository folder.)

It asks for the Gmail app password of the first address (not shown as you type),
then sends a test mail. Copy the backup passphrase somewhere offline:
`sudo grep BACKUP_PASSPHRASE /etc/host-guard/.env`.

Pick the profile closest to your server, or start from `plain-vps.conf` and edit
`/etc/host-guard/guard.conf` later:

| Profile | For |
|---|---|
| [plain-vps.conf](examples/profiles/plain-vps.conf) | any VPS or bare-metal box; backs up `/etc` and `/home` |
| [compose-postgres.conf](examples/profiles/compose-postgres.conf) | a Docker Compose app with PostgreSQL |
| [bare-metal-mariadb.conf](examples/profiles/bare-metal-mariadb.conf) | nginx and MariaDB installed on the host |
| [edgeshell.conf](examples/profiles/edgeshell.conf) | [EdgeShell](https://github.com/855princekumar/edgeshell): Compose, MariaDB primary and replica |

Full steps for EC2, a VPS and bare metal, other mail providers and an off-site
S3 copy: [docs/INSTALL.md](docs/INSTALL.md).

### Upgrade, roll back, remove

Every install is recorded file by file in `/opt/host-guard`, so it can be undone exactly:

```bash
sudo host-guard upgrade              # same options as the install
sudo host-guard rollback             # undo the last install (or --to 0.3.0)
sudo host-guard uninstall            # settings, secrets and backups stay
host-guard history
```

A failed install undoes itself; a file you edited since is kept, not overwritten;
SSH settings are checked before they apply. [docs/VERSIONS.md](docs/VERSIONS.md).

### Updates, automatic or by hand

From 0.9.0 host-guard keeps itself current. A new release is installed automatically 24 hours
after it is published (same major version), and only after it passes every check: PyPI
provenance from this repository's release workflow for that exact file, a published GitHub
release, the file hash, every file against the package record, and a pre-flight. A health check
follows; anything unhealthy is rolled back at once, skipped from then on, and mailed.

```bash
sudo host-guard update                    # installed, newest, what happens next
sudo host-guard update list               # every published version
sudo host-guard update apply              # the newest now
sudo host-guard update apply 0.8.0        # any version, older too (then pinned)
sudo host-guard update auto off           # or: on --delay-hours 72
sudo host-guard update unpin
```

[docs/VERSIONS.md, Updates](docs/VERSIONS.md#updates).

## How it fits together

```mermaid
flowchart LR
    T["systemd timers"] --> H["hostguard health / watch / feeds"]
    T --> B["hostguard backup"]
    T --> R["hostguard restore-test"]
    T --> P["hostguard patch-window"]
    T --> D["hostguard report"]
    H --> S[("state in /var/lib/host-guard")]
    B --> K["encrypted file, AES-256"]
    K --> L["local, newest 3"]
    K -. optional .-> S3["S3 with Object Lock"]
    R --> K
    H --> M["msmtp"]
    D --> M
    M --> A["every admin's inbox"]
    S --> E["hostguard export: status without secrets"]
    E --> UI["panel, 127.0.0.1 only"]
```

More diagrams (the life of an alert, a night's backup, the weekly rhythm, the
panel's security split): [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

### The security envelope (0.7)

From 0.7 host-guard can also be the envelope around what the server runs: EdgeShell's security
events, a hash-chained ledger of everything, correlation rules, outbound blocking and behaviour
checks, with untrusted input read by an unprivileged user. Every part is off until switched on.
[docs/ENVELOPE.md](docs/ENVELOPE.md).

<img src="docs/assets/envelope.svg" alt="The 0.7 security envelope: EdgeShell's events, system logs, behaviour checks, outbound sets and host-guard's own findings go into a hash-chained ledger; 30 correlation rules mail every admin and feed edge-intelligence; each day is sealed in the daily report and copied to object storage; every part off until switched on" width="100%">

## The dashboard (optional)

One interactive page with everything host-guard knows, for the admins, in the EdgeShell design
language (light, sectioned sidebar, stat cards, icon cards), drawn with Apache ECharts in the browser: open problems, bans by hour and jail, an attack heat map, threat
hunting with **Ban** and **Unban**, vulnerabilities with Fix and Hold, cloud, provider and
vendor bulletins, integrity events, sources, and **mail and alerting** (L1, L2 and L3 lists by
severity, the outgoing account, app password rotation). Each change needs a code from your
mailbox. The server only hands out a JSON file; every page also works without script.
**No password**: an admin types their email address and signs in with the 6-digit code
mailed to it (single use, 10 minutes); every sign-in is mailed to all admins. The admins are
the `--mail-to` addresses. It runs as an unprivileged user that cannot read any secret
(root mails the codes, and only to admins), and listens on `127.0.0.1` only.

<p align="center">
<img src="docs/assets/panel-signin.png" alt="The panel's sign-in page" width="40%">
<img src="docs/assets/panel-dashboard.png" alt="The panel's dashboard" width="58%">
</p>

Install it with `--with-panel`, then open it through a tunnel, no port opened and no VPN:

```bash
ssh -N -L 8650:127.0.0.1:8650 you@your-server        # then http://127.0.0.1:8650
```

AWS SSM, Google IAP, Azure Bastion and OCI Bastion tunnels work the same way:
[docs/PANEL.md](docs/PANEL.md#open-it). Every change is attacked in a real browser in CI
(sign-in with the code from the mailbox, address enumeration, code flooding, a taken-over
panel abusing the mailer, stored script injection, CORS, cross-site posts, framing, session
fixation, guessing).

<p align="center"><img src="docs/assets/dashboard-flow.svg" alt="Root's checks save state, a path unit writes a status file on every change, the unprivileged panel serves it and the browser draws the charts; a change goes through the panel's outbox to root, which mails a code and applies it only with that code" width="100%"></p>

## Light on the server

Measured with systemd's own accounting on a 1 GB, 2 vCPU cloud VM: about **1 %** of the machine
over a day, **26 MB** always in memory (the panel; every other job starts and exits), **4.4 MB**
on disk, about **47 MB** downloaded a day. The numbers, how they were taken, and how to measure
your own server: [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

<p align="center"><img src="docs/assets/footprint.svg" alt="CPU seconds a day by job: health 634, export 346, watch 308, patch window 184, shield 132, panel 51, scan 27, the rest 17" width="100%"></p>

## Everyday commands

| Task | Command |
|---|---|
| Installed version, then status and open problems | `sudo host-guard status` |
| The daily report now | `sudo hostguard report` |
| Check that mail reaches everyone | `sudo hostguard test-mail` |
| When each job runs next | `systemctl list-timers 'host-guard-*'` |
| Back up now / restore test now | `sudo systemctl start host-guard-backup` / `host-guard-restore-test` |
| Unban an address | `sudo fail2ban-client set <jail> unbanip <address>` |
| End a web lockdown | `sudo hostguard unlock` |
| What the 0.7 envelope has on | `sudo hostguard envelope status` |
| The nodes reporting to this hub | `sudo hostguard nodes list` |
| Check the ledger has not been changed | `sudo hostguard ledger verify` |
| What outbound blocking would block | `sudo hostguard egress status` |
| The correlation rules | `sudo hostguard rules` |

## Tests

```bash
python -m pytest -q tests guard/tests panel/tests
docker run --rm -v "$PWD:/src:ro" ubuntu:26.04 bash /src/ci/fresh_install.sh
python ci/build_dist.py && docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/dist:ro" debian:12 bash /src/ci/lifecycle.sh
```

| CI job | What it proves |
|---|---|
| Tests (Python 3.10, 3.12, 3.14) | the guard, the panel and the version manager, without root |
| Fresh install (Ubuntu 24.04, 26.04, Debian 12) | a real install, a real `sshd -t`, a rerun, a backup and a restore test |
| Install, upgrade, rollback, uninstall (same three) | the pip package through its whole life; after `uninstall --purge` the server is byte-for-byte as before |
| Database backups and restore tests | real MariaDB and PostgreSQL, restored into throwaway databases |
| Package | sdist and wheel carry what runs on a server; `twine check`; VERSION matches the changelog |
| Red team | 79 real attacks on an isolated network, scored per MITRE ATT&CK; a failed defense fails CI |
| Red team (edge-redteam) | the ecosystem's shared web, ssh and host packs and ZAP baseline against disposable copies of the panel and the server ([security testing](docs/SECURITY-TESTING.md)) |
| Clouds | AWS, Google Cloud, Azure, Oracle Cloud and bare metal detected; backups off-site to emulated stores and restore-tested; forged signatures refused |
| CodeQL (Python, Actions) | security-extended queries on every change and weekly |
| Lint, Bandit, gitleaks, ShellCheck, systemd units | code quality, security patterns, no secret in the whole history, unit files valid |
| Docs and text | every local link resolves; no em dash |

## Contributing and security

Issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md).
Please report vulnerabilities privately: [SECURITY.md](SECURITY.md).

MIT licensed. Built by [Prince Kumar](https://github.com/855princekumar), first
for the server that runs [EdgeShell](https://github.com/855princekumar/edgeshell).
