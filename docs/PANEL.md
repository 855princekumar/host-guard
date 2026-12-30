# The panel

One interactive page with everything host-guard knows, for the admins, drawn with
[Apache ECharts](https://echarts.apache.org) in the browser (the server only hands out a JSON
file):

| View | What it shows |
|---|---|
| Overview | open problems, banned now, bans in 24 h, host events, findings by tier, bulletins, Lynis score; bans per hour for 7 days by jail; banned now by jail; load, memory and disk gauges; when attacks come (weekday by hour); the most banned addresses |
| Threat hunting | fail2ban's jails, every banned address with **Unban**, a form to **Ban** one, bans per day for 30 days, the ban history |
| Vulnerabilities | findings by status and tier, open Critical and Moderate findings with **Fix now** and **Hold**, waiting approvals, the approvals log, **Approve a reboot now** |
| Bulletins | cloud, provider, vendor and distribution bulletins on a time line (acted on, about this platform, naming software here) and as a list with links |
| Integrity | intrusion signs and host changes; files an update changed (no alert) |
| Sources | the advisory sources, whether each reads, and a form to add your own security references |
| Mail activity | mails per day by category, by level, and the list |
| Mail and alerting | who is mailed at which severity (L1, L2, L3, daily report), the outgoing account, rotating the app password, a test of every list |

**The numbers on the sidebar** are the same on every page, with or without script, and counted for
each admin by the panel: **Overview** (open problems) and **Vulnerabilities** (open Critical and
Moderate findings) stay until the problem is resolved or the finding fixed, held or ignored;
**Threat hunting**, **Integrity** and **Bulletins** count new bans, host events and bulletins worth a
look since that admin last opened the view, so they clear as soon as it is opened (`/bans` counts as
opening Threat hunting) and come back only for something newer.

Every change is confirmed with a fresh code mailed to the admin who asked, and mailed to the
admins when done:
- [advisory sources](ADVISORIES.md#sources);
- **Fix now** and **Hold** on a Critical or Moderate finding;
- **Approve a reboot now** ([approvals](APPROVALS.md); a reboot needs two admins);
- **Ban** and **Unban** an address in a fail2ban jail (never a private, local or reserved one);
- the mail lists and the outgoing mail account and app password ([below](#mail-and-alerting)).

<p align="center"><img src="assets/dashboard-flow.svg" alt="Root's checks save state; a path unit writes a status file on every change; the unprivileged panel serves it to the browser, which draws the charts; a change goes through the panel's outbox to root, which mails a code and applies the change only with it" width="100%"></p>

A change, for example an unban, from the button to fail2ban:

```mermaid
sequenceDiagram
    autonumber
    participant B as browser (dashboard)
    participant P as panel (hgpanel, no secrets)
    participant O as outbox (the panel's own folder)
    participant R as hostguard panel-outbox (root)
    participant M as the admin's mailbox
    participant F as fail2ban
    B->>P: POST /change unban 203.0.113.7 sshd (form token, session)
    P->>P: one internet address? a jail name? 5 changes in 10 min at most
    P->>O: change-request {unban, jail, ip}
    O-->>R: the path unit starts it
    R->>R: root's own check: an admin? a configured jail? a global address?
    R->>M: "Your code to confirm a dashboard change: unban 203.0.113.7 from sshd"
    B->>P: POST /confirm code
    P->>O: confirm {change id, code}
    O-->>R: the path unit starts it
    R->>R: code matches this change and this admin (HMAC from root's key)
    R->>F: fail2ban-client set sshd unbanip 203.0.113.7
    R->>M: every admin: "Unbanned 203.0.113.7 (sshd) on the dashboard by ..."
```

Everything else is changed on the server. Each view has a page without script too: `/bans`,
`/mail`, `/advisories`, `/sources`, `/classic` (the status) and `/audit`.

**No password.** An admin types their email address, gets a 6-digit code at that address,
and signs in with it. The admins are the addresses host-guard already mails (`--mail-to` at
install, `MAIL_TO` in `/etc/host-guard/guard.conf`), or `PANEL_ADMINS` there when only some
of them should see the dashboard.

Python 3 standard library and one SQLite file on the server; in the browser, the dashboard's
own script (in the EdgeShell design language, with Bootstrap Icons 1.11.3 path data built in,
MIT) and Apache ECharts 6.1.0, both served from the server itself (never a CDN), checked
by Subresource Integrity, under a policy that allows no other script. The sign-in, code and
confirm pages run no script at all.

## Install

host-guard must be installed first.

```bash
sudo host-guard install --mail-to you@example.com,ops@example.com ... --with-panel
# or later: sudo host-guard upgrade --with-panel
```

(Without the version manager: `sudo bash panel/install.sh`.) Nothing else to set up: the
admins are the `--mail-to` addresses. To let only some of them in, add
`PANEL_ADMINS=you@example.com` to `/etc/host-guard/guard.conf`.

## Sign in

1. Open the dashboard (below) and type your address: **Send me a sign-in code**.
2. A mail *Your dashboard sign-in code* arrives at that address only, with a 6-digit code.
3. Type the code. It works once, for 10 minutes.

Every sign-in is mailed to all admins (*Dashboard sign-in: you@example.com*), so a sign-in
nobody expected is seen at once.

<p align="center">
<img src="assets/panel-signin.png" alt="Step 1: the admin's email address" width="49%">
<img src="assets/panel-signin-code.png" alt="Step 2: the 6-digit code from the mail" width="49%">
</p>

## Open it

The panel listens on `127.0.0.1:8650` only: nothing on the internet can reach it, and no
port has to be opened. You bring it to your own computer through a tunnel, then open
**http://127.0.0.1:8650** in your browser. Pick the tunnel that fits the server:

| Where the server runs | Command on your computer | Needs |
|---|---|---|
| Any server you reach by SSH | `ssh -N -L 8650:127.0.0.1:8650 you@your-server` | your SSH key (host-guard keeps `AllowTcpForwarding local` on for this) |
| AWS, without opening SSH at all | `aws ssm start-session --target i-0123456789abcdef0 --document-name AWS-StartPortForwardingSession --parameters portNumber=8650,localPortNumber=8650` | the SSM agent and an instance role with `AmazonSSMManagedInstanceCore` |
| Google Cloud | `gcloud compute start-iap-tunnel VM_NAME 8650 --local-host-port=localhost:8650 --zone ZONE` | IAP TCP forwarding allowed to the VM (firewall rule from 35.235.240.0/20) |
| Azure | `az network bastion tunnel --name BASTION --resource-group RG --target-resource-id VM_ID --resource-port 8650 --port 8650` | Azure Bastion, Standard SKU or higher |
| Oracle Cloud | a Bastion port-forwarding session to the instance's port 8650, then the `ssh -N -L 8650:...` command the console shows | OCI Bastion |
| Tailscale or WireGuard | `BIND=<private address>`, `ALLOW_REMOTE=1`, `ALLOWED_HOSTS=<address>:8650` in `/etc/host-guard-panel/panel.conf`, then open `http://<address>:8650` | the private network; never a public address |

Every route ends in the same place: your browser talks to `127.0.0.1:8650` on your own
computer, which the tunnel carries to `127.0.0.1:8650` on the server. Whoever cannot open
the tunnel cannot even see the sign-in page; whoever can still needs a code from an admin's
mailbox.

<p align="center">
<img src="assets/panel-dashboard.png" alt="The panel's dashboard: open problems, health, intrusion watch, bans, backup, restore test, scan, early warning and recent mails" width="70%">
</p>
<p align="center"><img src="assets/panel-dashboard-dark.png" alt="The dashboard in dark mode" width="70%"></p>

<sub>Screenshots taken by the red team's browser stage in CI (a real headless Chromium,
signed in through the panel's own form), with the red team's attack traffic in the data.</sub>

## Security model

| Concern | How it is handled |
|---|---|
| Exposure | 127.0.0.1 by default; any other address is refused unless set on purpose; the `Host` header must match (no DNS rebinding) |
| Privilege | runs as `hgpanel`: no shell, no home, no capabilities, read-only system, private /tmp, system-call filter (`systemd-analyze security` exposure about 1.3) |
| Secrets | cannot read `/etc/host-guard`, `/var/lib/host-guard` or the backups (also blocked in the unit); root's `hostguard export` writes a status file without secrets into a folder the panel can read but not write |
| Who may sign in | only the admin addresses (`PANEL_ADMINS`, else `MAIL_TO`), decided by root, not by the panel: the panel never learns the list, so it answers every address the same way and nobody can find out which addresses are admins |
| Codes | 6 random digits; only a salted SHA-256 is stored; single use; 10 minutes; usable only in the browser that asked for it (an `hg_ask` cookie), so nobody else can replace, burn or use an admin's code; 5 wrong tries burn it, counted even while guessing is blocked; 3 requests per browser and address, 10 per address, in 10 minutes |
| Mailing | the panel cannot read the mail password: it leaves the request in its outbox (`/var/lib/host-guard-panel/outbox`, its own, 0700) and the root service `host-guard-panel-mail.path` runs `hostguard panel-outbox` (sandboxed by systemd), which mails a code only to that admin, at most 5 per address in 15 minutes and 30 an hour (sign-in notices: 5 per address, 20 an hour); it opens the outbox once, refuses it unless it is a 0700 folder of the panel's user, and reads and removes entries only through that open folder (a link put in place of the outbox reaches nothing), reads only small regular files of the panel's user and removes every entry; so even a panel that was taken over cannot mail anyone but the admins, mail them much, or touch anything outside its outbox |
| Guessing | 10 failures in 15 minutes block further guesses (every visitor arrives through the tunnel as 127.0.0.1, so the right code still gets in: nobody can lock the admins out this way); a blocked try is answered `429 Too Many Requests` with `Retry-After` (the `LOCK_MIN` window in seconds), a wrong code `401` |
| Notice | every sign-in is mailed to all admins |
| Sessions | 256-bit random token, only its SHA-256 stored; cookie HttpOnly, SameSite=Strict, Secure; 15 minutes idle, 8 hours at most; a new token at every sign-in |
| Web | a CSRF token on every form; parameterized SQL only; every value HTML-escaped; Content-Security-Policy `default-src 'none'`: no script at all on the sign-in, code, confirm and classic pages; on the dashboard only `script-src 'self'` for its two files, each with a sha384 the browser checks (no inline script, no eval, no other origin); the dashboard builds every value with `textContent`, opens only `https` links, with `noopener`; no framing; `no-store`; 8 KB request limit |
| Status JSON | `/api/status` answers only a signed-in session; it is root's export as is (no secrets, addresses masked); its 30-second polling keeps a session open only while the admin moves or types, so 15 minutes idle still ends it |
| Secrets typed in | an app password typed on the dashboard goes once into the outbox for root (0600, the panel's own folder), never into the panel's database; root keeps it only with the waiting change (10 minutes) and writes it to `.env` after the admin's code |
| Cross-site | a form post whose `Origin` is another site, or that the browser marks `Sec-Fetch-Site: cross-site`, is refused and audited; no CORS header is ever sent |
| Audit | code requests (with the address), sign-ins, failures, burned codes, blocked guesses, cross-site posts and sign-outs, at `/audit` or `hgpanel audit` |
| Tested | every change: unit tests, plus the red team in CI with raw HTTP and a real browser (sign-in with the code read from the mailbox, address enumeration, code flooding, a taken-over panel feeding the root mailer, session fixation, stored script injection, CORS reads, cross-site posts, framing, unusual methods, path traversal, guessing, code replay); see [REDTEAM.md](REDTEAM.md) |

```mermaid
sequenceDiagram
    participant B as your browser (through ssh -L)
    participant P as hgpanel (127.0.0.1)
    participant D as panel.db
    participant O as outbox (the panel's, 0700)
    participant R as hostguard panel-outbox (root)
    participant M as the admin's mailbox
    B->>P: GET / (no session)
    P-->>B: address form + one-time form token cookie
    B->>P: POST /login address, form token
    P->>D: salted hash of a new 6-digit code, audit "code requested"
    P->>O: {"kind": "code", address, code}
    P-->>B: the same answer for every address, code form
    O-->>R: host-guard-panel-mail.path starts it
    R->>R: address in PANEL_ADMINS or MAIL_TO? under the limits?
    R->>M: "Your dashboard sign-in code" (to that address only)
    B->>P: POST /login/code address, code, form token
    alt the right code, in time, under 5 tries
        P->>D: code deleted (single use), new session (token hash), audit "sign-in"
        P->>O: {"kind": "signed-in", address}
        O-->>R: every admin is mailed "Dashboard sign-in"
        P-->>B: 303 to /, session cookie (HttpOnly, Strict)
    else anything else
        P->>D: try counted (5 burn the code), audit
        P-->>B: 401 "That code is not valid. Ask for a new one."
    end
```

## Advisories and approvals

**Advisories and approvals** (`/advisories`) lists:
- the open Critical and Moderate findings, with **Fix now** and **Hold** where an automatic
  fix exists;
- a pending reboot, with **Approve a reboot now**;
- what waits for a second admin;
- the **Approvals log**: who approved what, by email reply, on the dashboard or on the
  server.

A button never acts by itself:
1. The panel only asks root.
2. Root mails the admin a code. Root made the code, the panel never sees it, and it is bound
   to that admin and exactly that change, which the mail names in root's own words (*Your code
   to confirm a dashboard change*).
3. The admin types it on the dashboard, and the panel passes it to root.
4. Root makes the change only when the code matches: 5 tries, 10 changes an hour, and two
   admins for a reboot.

A stolen session cookie, or even a taken-over panel process, changes nothing without the
admin's mailbox.

## Mail and alerting

`/mail`, or **Mail and alerting** on the dashboard:

- **Mail lists.** L1 gets every mail; L2 gets P2 Attention and P1 Critical; L3 gets P1
  Critical only; the daily report goes to its own list (empty: L1). Add or remove one address
  at a time. L1 never ends up empty. The panel shows the addresses masked: root keeps the
  lists, and names each address to the panel only by an id. A change here never changes who
  the admins are: on the first change of L1, root writes the admins of that moment down as
  `PANEL_ADMINS` (until then they were the L1 addresses), so one admin cannot add a second
  address of their own, or remove the others, to approve a two-admin reboot alone.
- **Outgoing mail.** The mail server (`smtp.gmail.com`, port 587), the account, and its app
  password. To rotate it: make a new app password (Google Account, Security, 2-Step
  Verification, App passwords), paste it, confirm with the mailed code. A test mail goes out
  through the new settings at once; if it cannot be sent, the old settings come back and you
  are told. Then delete the old app password in your Google Account. A new server, port or
  account always needs its own password: the stored one is never sent to another server. A
  move to another server is announced to every admin through the server in use before it,
  since the new server sees every later mail, sign-in codes included.
- **Send a test to every list**: one mail to every address, saying which levels it gets (at
  most every 10 minutes).

Every mail starts with what its severity asks and of whom ([severity](MAIL.md#severity)).

## Behind a reverse proxy

The panel listens on 127.0.0.1. A proxy on the same machine (Caddy, nginx) can publish it on
its own name with HTTPS: add the name to `ALLOWED_HOSTS` and set `TRUST_PROXY=1`, so the
address of each visitor (the last `X-Forwarded-For` entry, believed only from a loopback peer)
is the one counted, audited and limited.

### Behind EdgeShell

On a server that runs [EdgeShell](https://github.com/855princekumar/edgeshell) (1.30.0 or later),
its nginx can serve the panel at `/host-guard/`, behind EdgeShell's own gate: administrators only,
with a fresh EdgeShell 2FA code, opened from EdgeShell's sidebar. The panel still asks for its
own code from the admin's mailbox. In `/etc/host-guard-panel/panel.conf`:

```
# the Docker bridge, which EdgeShell's nginx reaches as host.docker.internal
BIND=172.17.0.1
ALLOW_REMOTE=1
ALLOWED_HOSTS=fleet.example.com
BASE_PATH=/host-guard
TRUST_PROXY=0
```

A comment goes on its own line: a value is everything after `=`. EdgeShell's nginx sends the
panel only its own cookies (`hg_*`). Keep the firewall closed to port 8650 from outside: only
containers on this host reach the bridge address.

What the gate does and does not cover:
- EdgeShell's gate stands in front of nginx only. Any container on this host can reach
  `172.17.0.1:8650` directly and skip it. For such a container the panel is what it is on its
  own: a mailbox code to sign in, and a fresh one for every change. It is never more open than
  that.
- Leave `TRUST_PROXY=0`. nginx reaches the panel from a container address, not from loopback, so
  `TRUST_PROXY=1` would change nothing. Any rule that believed `X-Forwarded-For` from bridge
  addresses would let every container choose the address the panel counts and limits.
- Pages of EdgeShell share the panel's origin. Anything that runs script in an EdgeShell page
  could use a signed-in panel session in the same browser, but could not confirm a change
  without the admin's mailbox.

## Light on the server

- The dashboard draws in the browser. The server sends a static page and two files (the
  browser keeps them a day) and, every 30 seconds while the page is open and visible, root's
  status file as it is: no work per request beyond reading one file.
- `hostguard export` runs when host-guard's state changes (`host-guard-export.path`), about
  5 seconds later so that a burst of changes (the weekly scan saves about 15 times in a minute)
  makes one export, not one each, with a 15-minute timer as a fallback, not every minute. It reads each state file once and starts no
  program. The bans come from the 5-minute check, which asks fail2ban once for every jail
  (`fail2ban-client banned`) and for the totals once an hour.
- The load, memory and disk gauges: what the panel's sandbox lets it read live, over root's last
  export.
- Where the server runs (cloud or VPS provider) is worked out once a day.
- The panel checks its database schema once per process; SQLite runs in WAL mode.
- Measured: 26 MB resident, 2 ms per request, about 51 CPU-seconds a day idle
  ([performance](PERFORMANCE.md)).

## Settings

`/etc/host-guard-panel/panel.conf` (`KEY=value`; environment `HGP_<KEY>` wins):

| Key | Default | What |
|---|---|---|
| `BIND` | `127.0.0.1` | listening address |
| `PORT` | `8650` | listening port |
| `ALLOW_REMOTE` | `0` | `1` allows a non-loopback `BIND` |
| `ALLOWED_HOSTS` | empty | extra accepted `Host` headers, comma separated |
| `COOKIE_SECURE` | `1` | browsers accept Secure cookies on 127.0.0.1 and localhost |
| `IDLE_MIN`, `MAX_HOURS` | `15`, `8` | session limits |
| `CODE_MIN`, `CODE_TRIES`, `CODE_REQUESTS`, `CODE_REQUESTS_ALL` | `10`, `5`, `3`, `10` | a code's life in minutes, wrong tries before it is burned, requests per browser and address, and per address in all, in 10 minutes |
| `LOCK_MIN`, `IP_LIMIT` | `15`, `10` | failures in that many minutes that block further guesses |
| `TRUST_PROXY` | `0` | `1`: behind a proxy on this machine, the visitor's address is the last `X-Forwarded-For` entry |
| `SESSION_BIND` | `observe` | 0.7: `observe` mails every admin when a session is used from another browser or address, `enforce` also ends it, `off` as before ([below](#a-session-is-bound-to-its-browser)) |
| `BASE_PATH` | empty | behind a proxy that serves the panel under a prefix (one segment, such as `/host-guard`): only paths under it are answered, and every link, form, redirect, script call and cookie path carries it |
| `DB`, `STATUS_FILE`, `OUTBOX` | `/var/lib/host-guard-panel/panel.db`, `/var/lib/host-guard-export/status.json`, `/var/lib/host-guard-panel/outbox` | files |

Who the admins are is a host-guard setting, not a panel one: `PANEL_ADMINS` in
`/etc/host-guard/guard.conf` (empty: every `MAIL_TO` address).

## Roadmap

1. Advisory sources, fix, hold and reboot approvals with a fresh code; the interactive
   dashboard; ban and unban; mail lists by severity and the outgoing account, with the app
   password write-only (this version).
2. More settings from the panel (thresholds, schedule) through the same root helper.
3. More quick actions (back up now, restore test, end a lockdown), each confirmed with a
   fresh code and audited.
4. Anomaly detection from statistics on host-guard's own numbers, with a baseline
   per hour of the week.
5. Optionally, a small local language model that explains findings and suggests
   an action, and never acts on its own (log text can carry an attacker's words).

## A session is bound to its browser

From 0.7 a session is bound to the browser (a hash of its User-Agent) and the address that signed
in. Set in `/etc/host-guard-panel/panel.conf`:

| `SESSION_BIND` | A session cookie used from another browser or address |
|---|---|
| `observe` (default) | still works; every admin gets a P1 mail once per session ("Dashboard session of ... used from another browser"), and it goes into the audit log and the ledger |
| `enforce` | ends at once, for the real browser too, and the same mail goes out |
| `off` | as before 0.7 |

A browser update or a new network also counts as another browser: sign in again. The panel
cannot send mail itself: it leaves a `session-replay` notice in its outbox, and root decides what
to mail (only to admins, at most 5 notices per address and 20 an hour).

