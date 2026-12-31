# Changelog

## [Unreleased]

## [0.9.2] - 2027-01-01

### Fixed
- **nginx.org's advisory page was read as empty.** The parser required a "Severity:" line, which
  most items on the real page do not have, so the vendor check found nothing (the test fixture had
  one). It now reads each item for its title, every CVE, the fixed and the vulnerable ranges, with
  the severity optional: all 84 CVEs on the page. nginx 1.20.0 is flagged for CVE-2021-23017 again.
- **A vendor's own package was checked against the distribution's data.** The official nginx image
  installs nginx.org's Debian package (`1.30.9-1~trixie`); compared with Debian's security data it
  gave false alerts ("fixed in 1.30.6-8", two CVEs from 2009 and 2013) and hid real ones. A package
  that is the vendor's build of an upstream product in the same place is now checked as that
  product only; the distribution's own packages are unchanged.

### Added
- **Advisory accuracy** (`ci/advisory_accuracy.py`, weekly, on scanner changes, and by hand): the
  real scanner against live sources on old releases with published vulnerabilities (they must be
  flagged) and current ones (every finding must be about the product and not already fixed). Its
  first run found both problems above.

## [0.9.1] - 2026-12-31

### Fixed
- **A false Critical advisory: a CVE that only mentions a product was matched to it.** NVD's
  keyword search for `nginx` returned CVE-2026-71999, a command injection in a router's firmware
  whose description mentions nginx, and its "before 5.3.7" (the firmware's version) was compared
  with nginx 1.30.7, so host-guard mailed a P1 for nginx. A CVE now counts for a product only when
  one of its vulnerable CPEs names the product, or, while NVD has no CPEs for it yet, when the
  description's subject does; a fix version counts only within the same version line (major.minor,
  else major). Open findings that no longer match are resolved by the next run.
  [docs/ADVISORIES.md](docs/ADVISORIES.md#sources)
- Red team (CI only): the stand-in for `host-guard-panel-mail.path` in the red-team target ran
  under `set -e`, so one failed `panel-outbox` ended it and every attack needing a mailed code
  failed (the 0.9.0 release run). It runs in its own session, logs each failure, and is started
  again if it is gone.

## [0.9.0] - 2026-12-30

### Added
- **Updates from the manager itself** (`host-guard update`, [docs/VERSIONS.md](docs/VERSIONS.md#updates)):
  `check`, `list`, `apply [VERSION]` (the newest, or any published version, newer or older),
  `auto on|off [--delay-hours N] [--allow-major|--same-major]`, `pin VERSION`, `unpin`. Before a
  byte of a version runs it must pass, failing closed: PyPI's provenance record names this
  repository's `release.yml` and the exact file name and SHA-256; GitHub's own SHA-256 of the
  wheel attached to the release `vX.Y.Z` (or its `SHA256SUMS`) equals PyPI's, so faking a version
  needs both PyPI and the GitHub repository; the download matches; every file matches the wheel's
  RECORD (no links, no absolute or climbing paths, no `.data` files, no command but `host-guard`,
  a size limit); every Python file compiles, every shell script parses, and the version's own
  manager starts. After the install a health check runs (the engine answers, `sshd -t`, the login
  user still allowed by `sshd -T`, `fail2ban-client -t`, every timer that ran before and is still
  installed, the panel); a failure rolls the install back at once, marks the version bad and
  mails (ACTION NEEDED if the rollback fails too). An install that is stopped half-way is undone
  before the program ends, and one cut off by a power loss is undone by the next run (the
  snapshot is saved before install.sh starts). A failed install is retried once before the version
  is skipped; a busy lock never counts. If a new manager fails, the previous one is put back from
  its verified file. Settings changed while an install runs are kept. Test-only overrides of the
  index addresses need `HG_TEST_INDEX=1`; redirects must stay HTTPS and drop the GitHub token
  when they leave the host. An older version gets only the options its install.sh knows.
  Going back to a version installed here before restores it exactly from the record; an older
  version is pinned so automatic updates leave it alone until `update unpin`. When the new version
  is newer than the manager, the manager moves first (pipx, from the verified file) and the new
  manager finishes the update. Verified wheels are kept in `/opt/host-guard/wheels` (root only, 4).
- **Automatic updates, on by default**: `host-guard-update.timer` runs `host-guard update run`
  daily at about 04:30 (45 minutes random delay); a release is applied 24 hours after it appears
  on PyPI plus 0 to 23 hours fixed per server (never more than the delay), same series only (below 1.0 a new minor is a new
  series), never while pinned or off, never without a release time. `host-guard status` shows the
  setting. Updates, failures, rollbacks, refusals and a weekly reminder while pinned are mailed
  (category Updates) through the engine's new `notice` command. apt in install.sh waits up to 10
  minutes for its lock.
- CI: `ci/autoupdate.sh` on Ubuntu 24.04, Ubuntu 26.04 and Debian 12: against the real PyPI and
  GitHub (going back to real older releases, verified, pinned, forward again, exact restore,
  `rollback --to`), then against `ci/fake_index.py` with made-up newer versions (manager moves
  through pipx, an unhealthy release rolled back and skipped, a wrong hash and a missing GitHub
  release refused with nothing changed, automatic updates obeying off, pin and delay).

### Fixed
- The panel restarts on install, so an upgrade runs the new dashboard code (before, a running
  panel kept serving the old code until it was restarted by hand).

### Added (CI, merged after 0.8.0)
- CI: the ecosystem's shared red team, edge-redteam 0.2.0 (`redteam.yml`), on top of host-guard's
  own: the web pack against the panel, the ssh and host packs against the hardened test server,
  the shared OWASP ZAP baseline; the release also runs it and edge-redteam's release audit gate
  before PyPI (host-guard's own gate stays). Profiles `ci/redteam.json` and
  `ci/redteam-server.json`; [docs/SECURITY-TESTING.md](docs/SECURITY-TESTING.md) with the results
  of the local runs (15 stopped, 0 gaps, 0 failed; ZAP 0 FAIL).

### Fixed (merged after 0.8.0)
- The panel's status export no longer stops for good after a burst of state changes. The weekly
  scan saves state about 15 times in a minute; each save started an export, systemd refused the
  sixth start within 10 seconds and left `host-guard-export.path` failed, so the dashboard only
  refreshed from the 15-minute fallback until the next reboot (seen on a production server on
  27 Dec 2026). The export now waits 5 seconds, so a burst makes one export, and it has no
  start limit.

### Security
- Panel: a sign-in blocked after too many failures is answered `429 Too Many Requests` with
  `Retry-After` (the `LOCK_MIN` window in seconds), same page and message, instead of `401`; a
  wrong or burned code that is not blocked stays `401`. Found on 28 Dec 2026 by the red team
  (edge-redteam's WEB-AUTH-LOCKOUT), fixed in the same change
  ([security testing](docs/SECURITY-TESTING.md#found-and-fixed)).

## [0.8.0] - 2026-12-27

The envelope reaches the edge nodes ([node guard](docs/NODE-GUARD.md),
[design](docs/ENVELOPE.md#08-in-detail-the-node-guard)). **Off until an admin switches it on**
(`NODE_GUARD=0`, `NODE_QUARANTINE=0`): an upgrade changes nothing.

### Added
- **The node guard**, an EdgeShell app (`node/`, esapp `node-guard`, Python 3.7+, no root,
  `net_admin` only for the quarantine table): SSH settings drift, new and second-root accounts,
  sudoers, new listening ports, programs from `/tmp`, `/var/tmp` and `/dev/shm`, miners and fake
  kernel threads, and a few watched files. The first run is the baseline; each finding is reported
  once, in a report signed with the node's own Ed25519 key.
- **The hub side** (`guard/nodes.py`): EdgeShell leaves the nodes' reports in a strict inbox; each
  node's key is pinned on first sight (with its EdgeShell id), and signature, sequence, age and
  contract are checked before the findings go into the ledger. Rules HG-031 to HG-040; a node
  match names the quarantine command. `hostguard nodes on|off|status|list|pubkey|trust|forget|
  quarantine|release|package`.
- **Quarantine as a signed, fixed action**: only an admin on the console, only with
  `NODE_QUARANTINE=1`, signed with the hub's key (`NODE_SIGNING_KEY` in `.env`), for one node, with
  a nonce and an end time of at most 7 days. The node pins the hub key, refuses everything else,
  and keeps only the management VPN (`VPN_ALLOW` narrows it to the hub and admins), the heartbeat
  brokers, NTP, DHCP and neighbour discovery; the table ends by itself at the end time, also after
  a reboot with a wrong clock.
- `guard/ed25519.py`: Ed25519 (RFC 8032) in the standard library, checked against the RFC's
  vectors, refusing small-order keys and S above the group order.
- Red team: NODE-1 to NODE-5 (findings on a node, a tampered and a replayed report, a forged
  quarantine and an action carrying a command, quarantine and release, the end time).
- `docs/NODE-GUARD.md`; the envelope infographic shows the nodes; Bandit also scans `node/`.

## [0.7.1] - 2026-12-27

### Changed
- **The cost report prices the server by the provider it runs on** ([cost](docs/COST.md)). Before,
  every server was priced with AWS's price files and the heading said "AWS list prices" everywhere.
  Now each provider's own official source: the Azure Retail Prices API, Oracle's public price list,
  the Linode and Vultr plan lists and the OVHcloud catalog (no key); the Cloud Billing Catalog API,
  DigitalOcean and Hetzner with an optional read-only key in `.env` (`GCP_BILLING_KEY`, `DO_TOKEN`,
  `HETZNER_TOKEN`); anywhere else the provider and monthly price an admin entered. The heading names
  the provider, the source, its date and the region. Savings ideas come from the same provider's own
  plans and reservations; Graviton, Lightsail and Savings Plans show only on AWS.
- Only the official hosts are asked, over https with the certificate checked, public addresses only;
  a redirect may not leave the host, and a key never follows a redirect or reaches the unprivileged
  user of the privilege split. Answers are capped and read defensively, cached a day; when a source
  is down, the last known price is used and the report says so.
- `INSTANCE_TYPE` off AWS now names the provider's plan (it priced an AWS type before).
  A `PRICE_HOUR` set before is kept as an entered price; the old AWS-style disk, egress and IPv4
  lines off AWS are gone (a VPS plan includes them).
- `docs/COST.md`'s examples are generic (a small instance, a public VPS plan, an entered price).

### Added
- `hostguard setup [--provider NAME --monthly PRICE --currency EUR]`: the price where no official
  list can be read, or to override one; the installer asks once (or takes `--provider`,
  `--monthly-price`, `--currency`). `PROVIDER_REGION`, `OVH_SUBSIDIARY`.
- The clouds CI checks that no AWS word or idea appears off AWS and that an entered price is used.

## [0.7.0] - 2026-12-27

The security envelope ([docs/ENVELOPE.md](docs/ENVELOPE.md)): host-guard grows from guarding one
server into the envelope around what it runs. **Every new part is off, or in observe mode, until an
admin switches it on: an upgrade from 0.6.0 changes nothing that runs today.**

### Added
- **EdgeShell's security-event slot** (`hostguard events on`, `EVENTS=1`): EdgeShell 1.32.0 writes one
  JSON file per sign-in, MFA, role, token, rollout, terminal, node command and settings event into a
  0700 spool of its user (`/var/lib/host-guard-events/edgeshell`, uid 10001). host-guard reads it the
  way it reads edge-intelligence's inbox (no links, owner and mode checked, 200 files and 4 KB each,
  the name pattern, every entry removed), checks every event against the contract and drops the
  rest with a counted reason. ([events](docs/EVENTS.md))
- **The ledger:** every event from every source (EdgeShell, sshd, fail2ban, nginx, the MQTT broker,
  the behaviour checks, outbound blocking, host-guard's own mails and rule matches) as one line of a
  daily JSONL file, each carrying the SHA-256 of the line before. `hostguard ledger verify [day]`
  names the first line that was changed, removed or added. At midnight UTC each day is sealed: its
  final hash goes into the daily report mail and the day is copied to the off-site store under the
  backup prefix. 90 days kept. ([ledger](docs/LEDGER.md))
- **30 correlation rules** (`RULES=1`) in three shapes (threshold, sequence, new value), each with a
  level (Low, Moderate, Critical) and MITRE ATT&CK ids: MFA fatigue then a role change, a token used
  from a new address then commands on many nodes, a banned address signing in, a service-user shell
  then outbound traffic, an update to an unpublished release, password spraying, port scans and more.
  Matches are mailed and exported to edge-intelligence. ([rules](docs/RULES.md))
- **Outbound blocking, observe first** (`hostguard egress observe|enforce|off|status`): one nftables
  table with an allowlist built from the server's own settings for the host and its containers;
  observe records what it would block, enforce needs 7 days of observing (or `--now`) and mails every
  admin. Probes to closed ports are counted to detect port scans. ([outbound](docs/EGRESS.md))
- **Behaviour checks, EDR-lite** (`hostguard edr on`): auditd rules for programs run from `/tmp`,
  `/var/tmp` and `/dev/shm`, shells of service users, `ptrace` and new listening ports, with /proc
  checks when auditd is missing. A program named like a kernel thread that runs from a file is
  killed and kept like a miner. ([EDR](docs/EDR.md))
- **The privilege split** (`hostguard split on`): the installer makes the unprivileged `hostguard`
  user (idempotently; uninstall, a failed install and a rollback remove it). With the split, every
  download of the feeds and advisories runs in a child process as that user, and EdgeShell's spool
  is read by `host-guard-events.service` as that user in a tight sandbox (exposure 0.6 by
  `systemd-analyze security`). ([privilege split](docs/PRIVILEGE-SPLIT.md))
- **Dashboard sessions bound to their browser** (`SESSION_BIND`, `observe` by default): a session
  used from another browser or address is mailed to every admin as P1; with `enforce` it also ends.
- New units: `host-guard-envelope.service` and `.timer` (every minute; returns at once while every
  part is off) and `host-guard-events.service`.
- Red team: ENV-1 to ENV-7 (forged and oversized events, links in the spool, the MFA-fatigue
  takeover, ledger tampering, outbound traffic in enforce mode, a service-user shell, the privilege
  split). HOST-4 (the renamed miner), NET-2 (a port scan) and PANEL-6 (a stolen session cookie
  replayed) are no longer gaps.

### Changed
- The engine's own file `guard/envelope.py` is installed next to `shield.py` and loaded only when a
  part of the envelope is on.

## [0.6.0] - 2026-12-24

### Changed
- **The dashboard in the EdgeShell design language:** light, a top bar with a live badge, a
  sectioned sidebar with counts, an alert strip, stat cards with icon tiles, icon card headers,
  status pills; Bootstrap Icons (MIT) built into the script, no font or CDN. The sign-in and
  no-script pages match.
- **Measured and lighter** ([performance](docs/PERFORMANCE.md)): about 1 % of a 2 vCPU VM a day,
  26 MB always in memory, 4.4 MB on disk. State files are written with the C JSON encoder; the
  export runs on state changes (`host-guard-export.path`) instead of every minute and reads each
  file once; helper modules are compiled once into `/var/cache/host-guard`; background jobs run
  at `CPUWeight=20` and idle disk priority; every unit counts its network use (`IPAccounting`).

### Added
- **edge-intelligence's actions** (`INTEL_ACTIONS=1`, off by default): at every 5-minute check root reads
  the decisions edge-intelligence's security loop left in its intel inbox (a 0700 folder of its user, read
  without following links, every entry removed) and does only three things: ban one public address in
  `INTEL_JAIL` (at most `INTEL_BANS_PER_DAY` a day), hold a known advisory id, or mail an alert. Each is
  mailed to the admins with how to undo it; the results are in the export (`intel`) for edge-intelligence
  to show. Its bans never touch an ignored address, this server's own or one with an SSH session open;
  its holds end after `INTEL_HOLD_H` (24) hours and come once per finding.
- **`BASE_PATH`** for the panel behind a proxy under a prefix (EdgeShell 1.30.0 serves it at
  `/host-guard/` behind its own admin and 2FA gate): only paths under the prefix are answered;
  links, forms, redirects, the dashboard's calls and the cookie path carry it.
- **Interactive dashboard.** The panel's home page is now one page drawn with Apache ECharts
  6.1.0 (served from the server, checked by Subresource Integrity, no other script allowed):
  overview tiles and gauges, bans per hour and by jail, an attack heat map, the most banned
  addresses, threat hunting with **Ban** and **Unban**, vulnerabilities with Fix and Hold,
  bulletins on a time line, integrity events, sources, mail activity. Every page still works
  without script (`/classic`, `/bans`, `/mail`).
- **Mail lists by severity.** `MAIL_TO` is L1 (every mail), `MAIL_TO_L2` also gets P2
  Attention and P1 Critical, `MAIL_TO_L3` P1 Critical only, `MAIL_REPORT_TO` the daily report.
  Every mail opens with what its severity asks and of whom. The lists, the outgoing account
  and its app password can be changed and rotated on the dashboard, each with a code from
  the admin's mailbox; a new password is tested at once and undone if it cannot send.
- **VPS providers.** Contabo, Hostinger, Hetzner, DigitalOcean, Linode, Vultr, Scaleway,
  UpCloud, OVHcloud and IONOS are recognised (firmware strings or reverse name), and the
  provider's status page is read as a bulletin source on that provider. AlmaLinux and Arch
  Linux advisories are read on those distributions.
- `TRUST_PROXY=1` for a panel behind a reverse proxy on the same machine.

### Changed
- Lighter: the 5-minute check asks fail2ban once for every jail (`fail2ban-client banned`)
  instead of once per jail, and the totals once an hour; the minute export starts no program
  and writes compact JSON; the panel checks its schema once per process.
- **Cloud and vendor bulletins.** On every shield run, host-guard reads every cloud's and
  vendor's own security bulletins, whichever cloud it runs on:
  - Oracle's Critical Patch Updates, Security Patch Updates and Security Alerts, with each
    advisory's risk matrices;
  - AWS security bulletins;
  - Google Cloud security bulletins;
  - the Microsoft Security Update Guide (Azure);
  - Ubuntu USN, Debian DSA and Amazon Linux ALAS.

  What a bulletin does depends on what it names:
  - **Installed here with an update waiting:** it becomes a finding with the usual tiers,
    hold, automatic fix and rollback.
  - **From this server's own cloud, about its machines:** it is mailed with a summary.
  - **Installed here, no update waiting:** it is mailed as worth a look.

  Snaps join the inventory, because the clouds ship their guest agents as snaps. A snap is
  fixed with `snap refresh` and undone with `snap revert`. New command:
  `hostguard bulletins`. ([docs/ADVISORIES.md](docs/ADVISORIES.md#cloud-and-vendor-bulletins))

### Fixed
- **Ban notices no longer pile up as open problems.** A ban is an event that nothing ever
  resolves, so its notice now carries no key; notices kept by earlier versions leave the open
  problems by themselves at the next health check, without a mail. A host-change notice stays
  listed for a day (so the same change still mails once) and then leaves the same way.
- **Package and snap updates no longer raise "Security files changed".** Before alerting, the
  watch asks what changed each file: a snap unit rewritten while snapd refreshed that same snap
  (from `snap changes`), or a file byte for byte what its Debian package installed (`dpkg
  --verify`), is listed in the daily report under "Changed by updates" instead. Accounts, sudo,
  SSH, cron and `/etc/ld.so.preload` are never explained this way: they always alert. (On
  25 Nov 2026 a snap refresh of the SSM agent raised a false alert on production.)
- **A failed backup upload says what failed.** The mail tells a refusal by the store (and its
  likely reason: a policy that allows only some folders, a wrong key, another region, no such
  bucket) from a request that never reached it, and keeps the store's own message.

## [0.5.0] - 2026-11-23

### Added
- **Advisories (`hostguard shield`, every 6 hours).** host-guard lists every OS package (and
  which ones running programs load), the kernel, every container and its packages, upstream
  server programs and the libraries on disk. It checks them against CISA KEV, OSV, NVD,
  FIRST EPSS, endoflife.date and vendor pages, and lists what it cannot check. Findings are
  tiered Critical, Moderate or Low; a finding with no fix released yet is Low unless it is
  exploited. With `AUTO_FIX=critical`, a Critical fix runs by itself after a hold the admins
  can stop, inside `FIX_WINDOW`, with a restore point first, a health check after, and an
  automatic rollback. ([docs/ADVISORIES.md](docs/ADVISORIES.md))
- **Sources the admins trust.** Admins add or remove them on the dashboard (each change is
  confirmed with a fresh mailed code and mailed to every admin) or with `hostguard sources`.
  They are always context, never official. They must be https on a public host, checked when
  added, before each read, and on the connection actually made, through every redirect.
  Web pages can be read through a reader (`READER`, e.g. Jina Reader) as Markdown.
- **Approvals by reply, dashboard and console.** With `REPLY_ACTIONS=on`, a Critical mail
  carries single-use lines (`FIX hg-...`, `HOLD hg-...`) and a pending reboot carries
  `REBOOT hg-...`; an admin replies with that line first. Replies are read over IMAP every
  2 minutes. A reply acts only when all of these hold:
  - it comes from an admin address;
  - the inbox's own mail server reports DMARC pass (the topmost `Authentication-Results`);
  - it carries a live code for that one action.

  Nothing else in a mail is ever run. A reboot needs two different admins on any channels.
  A forged reply carrying a real code voids that code and warns every admin. Every approval
  and refusal is logged with who and the channel (email, dashboard, console):
  `hostguard approvals`, and the dashboard's Approvals log.
  ([docs/APPROVALS.md](docs/APPROVALS.md))
- **The dashboard's Advisories page:** the open Critical and Moderate findings with
  **Fix now** and **Hold**, **Approve a reboot now**, what waits for a second admin, and the
  approvals log. Every button is confirmed with a fresh code mailed for that one change, and
  root checks it again.
- **Red team:**
  - a new stage against a real IMAP server: forged senders, a planted DMARC verdict, another
    server's verdict, a non-admin, commands instead of an action line, quoted codes, replays,
    a one-admin reboot (MAIL-0 to MAIL-9);
  - a taken-over panel feeding root approvals and an internal source (PANEL-23);
  - nightly: an OWASP ZAP baseline scan of the panel.
- **CI:**
  - a nightly run of everything;
  - fuzz tests of every parser that reads outside data (replies, feeds, pages, vendor pages,
    source addresses);
  - [docs/CI.md](docs/CI.md) on what runs, and how the suite is kept healthy and grows.

### Security
- Audit of the changes ([docs/audits/0.5.0.md](docs/audits/0.5.0.md)), all fixed before release:
  - **The dashboard's confirm codes are now made by root,** bound to one admin and one exact
    change; a taken-over panel could otherwise approve anything as any admin.
  - A waiting change could be swapped under an admin's code.
  - Hostile feeds could stall the advisories (parsing is now linear).
  - A hold made during a shield run was undone.
  - Newer mail could hide a reply.
  - The DMARC result was read too loosely.
- Found by the red team: a reply's action line must be the action and the code alone. Text after
  the code was ignored before (nothing was ever run); now the line is refused as not understood.

### Fixed
- Loading the advisories wrote Python bytecode (`__pycache__`) beside the installed files, so a
  rollback was no longer exact and an uninstall left files behind. No bytecode is written there now
  (found by the install, upgrade, rollback and uninstall test).
- Found by the new fuzzer before release: a reply whose headers the mail parser could not read
  raised an exception. Left unread in the inbox, one such mail would have stopped every reply
  behind it. Now it is refused and logged, and the rest go on.

## [0.4.0] - 2026-11-19

### Changed
- **Dashboard sign-in by email, no password.** An admin types their email address and signs
  in with the 6-digit code mailed to it: single use, 10 minutes, only in the browser that
  asked for it, 5 wrong tries burn it, 3 requests per browser and 10 per address in 10 minutes. The admins are the `--mail-to` addresses (`MAIL_TO`), or
  `PANEL_ADMINS` when only some of them should see the dashboard. The panel answers every
  address the same way (it never learns who the admins are), and every sign-in is mailed to
  all admins. The password, the authenticator and `hgpanel init-admin` are gone; the old
  admin row is dropped from the panel's database on first start.
- The panel still cannot read the mail password: it leaves the request in its own outbox and
  a root service (`host-guard-panel-mail.path` running `hostguard panel-outbox`) mails it,
  only to an admin address, at most 5 codes per address in 15 minutes and 30 an hour (sign-in
  notices: 5 per address and 20 an hour), working only inside the outbox it opened (no link
  followed, by path or by folder), sandboxed by systemd, so a panel that was taken over cannot
  mail anyone else or touch anything outside its outbox.
- New mail category `Sign-in` (never held by flood protection).

### Added
- Red team: sign-in with the code read from the captured mailbox (browser and raw HTTP),
  address enumeration (PANEL-18), code flooding (PANEL-19), a taken-over panel feeding the
  root mailer a code for an outsider, a link to `/etc/shadow`, a huge file and a folder
  (PANEL-20), the sign-in notice (PANEL-21); code guessing and replay rewritten for codes.

### Security
- Audit of the changes ([docs/audits/0.4.0.md](docs/audits/0.4.0.md)), all fixed before release:
  a taken-over panel could swap its outbox for a link and make the root mailer empty any folder;
  wrong codes stopped counting once the shared failure block tripped; a visitor could replace or
  burn an admin's code (codes are now bound to the browser that asked); sign-in notices had no
  limit.
- 0.3.1 was not published on its own: its changes ship in 0.4.0.

## [0.3.1] - 2026-11-19

### Added
- **The package checks itself**: before anything runs as root, the version manager compares
  every file of its pip install with the package's SHA-256 RECORD; a changed, missing or added
  file, or any symbolic link, stops it with the command to reinstall. It catches accidents and
  changes by anyone who is not root (the pipx install is root's); root can change anything.
- **Published = tested**: CI builds the wheel once (reproducibly) and audits it
  (`ci/package_audit.py`: contents, no drift from the repository, RECORD, metadata with no
  dependencies, archive safety, secrets, a smoke install that must refuse a tampered file);
  the red team, the cloud emulators and the lifecycle all run on that wheel; the release
  publishes that same file, then checks byte for byte that PyPI serves it, that its
  provenance attestation names this repository's `release.yml`, and installs it from PyPI on
  three systems ([docs/RELEASING.md](docs/RELEASING.md)).
- Red team: 5 attacks on the pip package (PKG-1 to PKG-5): a tampered or planted file in the
  installed package is refused before anything runs as root; no dependencies, no `.pth` file
  that runs code, nothing writable by non-root users.

### Security
- Audit of the changes ([docs/audits/0.3.1.md](docs/audits/0.3.1.md)): every workflow step runs
  with pipefail (a failing package audit or PyPI check could not fail its step); every wheel
  file must map to the repository; the build backend and every action are pinned; `v*` tags can
  be created only by repository admins.

### Changed
- The release publishes the wheel and sdist CI built and tested (no second build), attaches
  `SHA256SUMS` to the GitHub release, and only then creates it.

## [0.3.0] - 2026-11-19

### Added
- **Version manager** (`host-guard`): `install`, `upgrade`, `rollback [--to VERSION]`,
  `uninstall [--purge]`, `status`, `history`. Every install is recorded file by file in
  `/opt/host-guard` (releases, a manifest per install, a copy of every replaced file).
- **Rollback that cannot break the server**: a file is restored only while it holds
  what the install wrote (an admin's later edit is kept and reported); SSH and
  fail2ban settings are checked before they apply; a failed install undoes itself.
- **Downgrade guard**: installing an older version over a newer one asks first
  (`--allow-downgrade` without a terminal).
- **Adoption**: a server installed before the manager is adopted by its first
  upgrade; a rollback returns to exactly that setup.
- **Saved options**: `upgrade` reuses the install options, so who may log in over SSH
  never changes by accident; recipients come from `guard.conf`.
- **pip package** with Trusted Publishing from a tagged release (`pipx install host-guard`).
- CI: the pip package through install, upgrade, refused downgrade, injected failure,
  rollback and `uninstall --purge` on Ubuntu 24.04, 26.04 and Debian 12, ending
  byte-for-byte pristine; ruff lint; package checks.
- **Red team in CI** (`ci/redteam/`): 46 real attacks on an isolated network
  against a server installed by the version manager, each mapped to MITRE ATT&CK and
  scored stopped, gap or failed (a failed defense fails CI): SSH brute force and policy,
  web probes and floods, root backdoor accounts, miners, persistence (keys, sudoers,
  cron, ld.so.preload), mining-pool egress, backup theft and tampering of the off-site
  copy in an emulated S3 (Floci), secret leaks, and the panel (DNS rebinding, CSRF,
  SQL injection, cookie theft and replay, code replay, guessing, unusual methods, path
  traversal), and the dashboard in a real browser (headless Chromium): sign-in, session
  fixation, stored script injection, CORS reads, cross-site posts and framing from a hostile
  page. The report goes to the CI summary; a sample with screenshots is in
  [docs/REDTEAM.md](docs/REDTEAM.md).
- **Dashboard**: a form post from another site (its `Origin`, or `Sec-Fetch-Site:
  cross-site`) is refused and audited; screenshots and a guide to reach it through SSH,
  AWS SSM, Google IAP, Azure Bastion or OCI Bastion, no port opened and no VPN
  ([docs/PANEL.md](docs/PANEL.md)); `host-guard install --with-panel`.
- **Any cloud, detected by itself**: `hostguard whereami` and the installer read the
  cloud from its own metadata service (AWS, Google Cloud, Azure, Oracle Cloud); anything
  else is a VPS or bare metal. The report names it; the cost section uses AWS prices only
  on AWS and otherwise says which setting gives an estimate. Detection never stops anything.
- **Off-site copies on every cloud**: `BACKUP_REMOTE=s3` (AWS, Google Cloud Storage through
  S3 interoperability, OCI's S3 compatibility API, R2, B2, Wasabi, MinIO), `azure` (a
  container SAS URL) and `oci-par` (a bucket pre-authenticated request URL); uploads are
  confirmed by every size and MD5 the store reports; `S3_CA_BUNDLE` for a private CA.
- **Mail that sorts itself**: every subject is `[P1 Critical] Intrusion | server | what`
  (severity P1, P2, P3, Resolved or Daily; ten fixed categories), with `List-Id`,
  `X-Host-Guard-Severity` and `X-Host-Guard-Category` headers for filters and high
  importance on P1. Flood protection: P2 and P3 mails of one category are capped at
  `MAIL_MAX_PER_HOUR` (4); the rest are named in the next one and counted in the daily
  report. P1 is never held. [docs/MAIL.md](docs/MAIL.md).
- **Cloud CI** (`ci/clouds/run.sh`): on AWS, Google Cloud, Azure, Oracle Cloud and bare
  metal (metadata answered like each cloud's), a real backup goes off-site to an emulated
  store (Floci for AWS, Google Cloud and Oracle Cloud, Microsoft's Azurite with a random
  key per run, and AWS's own AWS Emulator with real SigV4 checks over HTTPS) and is restore-tested; forged Azure signatures and wrong AWS secrets
  must be refused.
- **Release gates**: a tag publishes to PyPI only after the whole CI (red team and clouds
  included), CodeQL, and a security audit report for that version with no open confirmed
  finding ([docs/RELEASING.md](docs/RELEASING.md)). CodeQL, secret scanning with push
  protection, Dependabot alerts and private vulnerability reporting are on.

### Security
Found by the security audit of this release ([docs/audits/0.3.0.md](docs/audits/0.3.0.md)), all fixed
with a test each:
- A huge or sparse program named like a miner is kept in quarantine only up to 64 MiB (a copy
  without limit could fill the disk and silence every later alert); the copy never follows a link.
- A full disk no longer stops an intrusion mail or the lockdown.
- A held mail no longer starts its problem's cooldown (a real alert could wait 6 hours).
- Odd text never stops a run: invalid UTF-8 from a container, a lone surrogate in a feed, a
  certificate date or replication lag that does not parse. A health check that crashes is
  reported as its own problem while the others still run.
- An urgent advisory is marked as seen only after its mail went out.
- Feed answers are limited to 200 MiB, also after decompression; mails to 200 KB.
- A root SSH login is read only from sshd's own line: a crafted user name cannot fake one.
- The restore test's throwaway database gets its password from a root-only file, never a
  command line, and runs without a network; a backup is opened only after its checksum matches.
- Panel: a negative, signed or oversized Content-Length is refused before any body is read; a
  stalled client is dropped after 20 s; the service is capped at 256 MB and 64 tasks; the shared
  address block slows guessing but never refuses the right name, password and code; the audit
  listing prints no terminal control characters and keeps 180 days.
- The installer never follows a symbolic link planted in the web log folder.
- A release tag publishes only when it is on main.

### Fixed
- **A root login check mailed a false critical alert** (found by the red team): with
  `/etc/ld.so.preload` pointing at a missing library, loader warnings mention "from
  /etc/ld.so.preload", which was read as a login address. Only sshd's "Accepted ... for
  root from ADDRESS" lines with a public address count now.
- An unreachable S3 store or a refused TLS certificate crashed the backup instead of
  mailing "upload failed".
- **A second root account made the watch kill every root process** (found by the red
  team): `pkill -u NAME` on a UID 0 account matches root itself, so sshd, Docker, the
  web server and host-guard died, and no mail went out. Now the account is locked and
  only its own SSH logins end.
- **The `web-probe` jail never banned** (found by the red team): fail2ban cuts the time
  stamp out of a line before matching and leaves `[]`, which the filter did not accept.
- Rollback and uninstall stopped when fail2ban rejected the restored settings (stock
  fail2ban on Debian 12 does, without rsyslog). Now only an SSH settings failure stops
  them; a fail2ban failure is a warning that says what to do.
- The AWS credentials message pointed at `guard.conf`; keys live in `.env`.

## [0.2.0] - 2026-11-17

### Added
- **Any server, any app**: everything app-specific is a setting, off when empty
  (`APP_NAME`, `STACK_DIR`, `HEALTH_PATH`, `WEB_SERVICE`, `DB_ENGINE`,
  `DB_SERVICE`, `DB_REPLICA`, `BACKUP_CMD`, `BACKUP_PREFIX`, `PG_USER`, ...). A
  plain VPS with nothing set gets host checks only, with no false alarms.
- **PostgreSQL** backups (`pg_dumpall`) and restore tests in a throwaway container,
  next to MariaDB.
- **`BACKUP_CMD`**: back up anything that can be written to stdout (files, SQLite,
  ...); its restore test decrypts and unpacks it completely.
- **Profiles** in `examples/profiles/`: plain VPS, Docker Compose with PostgreSQL,
  bare metal with MariaDB, EdgeShell. `install.sh --profile`.
- **Bundled base hardening** (`guard/conf/base-hardening.sh`) for any Ubuntu or
  Debian server: SSH by key for one user, fail2ban for SSH and repeat offenders, and
  with `--web-logs` for sign-in floods and probes. Local SSH forwarding stays on for
  the panel's tunnel.
- **HTML mail** with a level banner, an at-a-glance table, sections, tables and
  bullet points; the plain text stays in every mail.
- **Mail to every admin**: a comma list in `MAIL_TO`, `--mail-from` for the sender.
- Debian 12 support; CI installs on Ubuntu 24.04, 26.04 and Debian 12, and backs up
  and restore-tests real MariaDB and PostgreSQL databases.
- Docs: install for EC2, any VPS and bare metal; how it works (with diagrams);
  every setting; the running cost; the panel. Community files.

### Fixed
- A first install stopped silently after the secrets step.
- Replication was misread when a field was empty (a false alarm).
- Health and intrusion watch, starting together, could erase each other's result.
- The report's container count included one-shot setup containers.

### Changed
- `EDGESHELL_DIR` is now `STACK_DIR` (the old name is still read);
  `--edgeshell-dir` is now `--stack-dir` (the old option still works).
- Defaults are neutral: `S3_PREFIX=host-guard/`, `BACKUP_PREFIX=backup`, no
  container list for OSV. The EdgeShell values moved to its profile.

## [0.1.0] - 2026-11-13

First version: the guard (from the EdgeShell production server) and the
read-only panel for one admin.
