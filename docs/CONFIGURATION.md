# Configuration

Two files, both written by the installer:

| File | Holds | Mode |
|---|---|---|
| `/etc/host-guard/guard.conf` | every setting below, **no secrets** | 600, root |
| `/etc/host-guard/.env` | the secrets only | 600, root |

Both are `KEY=value`, one per line, `#` for comments. host-guard reads them at every
run, so a change applies at the next timer without a restart. A secret put in
`guard.conf` is ignored (with a warning): it belongs in `.env`. For a one-off run,
an environment variable `HG_<KEY>` wins over both files
(`sudo HG_DISK_WARN=70 hostguard health`).

Start from a profile in [examples/profiles/](../examples/profiles/) and change what differs.

## Secrets (`.env` only)

| Key | What |
|---|---|
| `SMTP_PASSWORD` | the mail account's password (a Gmail app password); msmtp reads it at send time |
| `BACKUP_PASSPHRASE` | encrypts every backup; made at install; **keep a copy offline** |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | only for S3 backups without an instance role (also a Google Cloud HMAC key, an OCI customer secret key, R2, B2, ...) |
| `BACKUP_REMOTE_URL` | `BACKUP_REMOTE=azure`: a container SAS URL; `oci-par`: a bucket pre-authenticated request URL ([clouds](CLOUDS.md)) |
| `EDGESHELL_KEY` | only for EdgeShell: a read-only service key for fleet numbers in the report |
| `IMAP_PASSWORD` | only for [approvals by reply](APPROVALS.md) with another mailbox than the sending one; empty: `SMTP_PASSWORD` |
| `NVD_API_KEY` | optional: a higher NVD rate limit for the [advisories](ADVISORIES.md) |
| `READER_KEY` | optional: the key of the web page reader (`READER`) |
| `GCP_BILLING_KEY`, `DO_TOKEN`, `HETZNER_TOKEN` | optional (0.7.1): read-only keys for the cost report's price lists on Google Cloud, DigitalOcean and Hetzner ([cost](COST.md)); sent only in a request header |

## Mail

| Key | Default | What |
|---|---|---|
| `MAIL_TO` | (installer) | every admin, separated by commas or spaces; anything that is not a plain address is skipped |
| `MAIL_TO_L2` | empty | also mailed P2 Attention and P1 Critical ([who gets which mail](MAIL.md#who-gets-which-mail)) |
| `MAIL_TO_L3` | empty | also mailed P1 Critical only |
| `MAIL_REPORT_TO` | empty (L1) | who gets the daily report |
| `MAIL_FROM` | first of `MAIL_TO` | the sending account |
| `MSMTPRC` | `/etc/msmtprc` | the mail account msmtp reads (the dashboard rewrites it when the account changes) |
| `PANEL_ADMINS` | `MAIL_TO` | the addresses that may sign in to the dashboard; a sign-in code is mailed only to them ([panel](PANEL.md#sign-in)) |
| `INTEL_ACTIONS` | `0` | `1`: carry out what [edge-intelligence](https://github.com/855princekumar/edge-intelligence)'s security loop decided (0.6.0): ban one public address in `INTEL_JAIL`, hold a known advisory id, or mail an alert; nothing else. Each is mailed to the admins with how to undo it and logged in `intel.json` |
| `INTEL_INBOX`, `INTEL_UID` | `/var/lib/host-guard-intel/inbox`, `10001` | the 0700 folder of edge-intelligence's user where it leaves its decisions; anything else is not read |
| `INTEL_JAIL`, `INTEL_BANS_PER_DAY` | `recidive`, `20` | the jail its bans go to, and how many a day at most. Never banned: an address on the jail's `ignoreip` (fail2ban's own `banip` does not check it), this server's own addresses, and the address of an open SSH session |
| `INTEL_HOLD_H` | `24` | an edge-intelligence hold ends by itself after this many hours (the finding is open again and its automatic fix goes on), and it holds each finding at most once; only an admin holds for longer |
| `SITE` | host name | the server's name in every subject |
| `COOLDOWN_H` | `6` | the same open problem is mailed at most this often |
| `NOTIFY_CMD` | `msmtp -a default` | the command that sends a mail (the message on stdin, recipients as arguments) |
| `MAIL_MAX_PER_HOUR` | `4` | P2 and P3 mails of one category an hour; more are held and named in the next one ([mail](MAIL.md)) |

## The app on the server

All optional: with nothing set, host-guard guards the host itself.

| Key | Default | What |
|---|---|---|
| `APP_NAME` | `the website` | the app's name in mails ("My shop not answering") |
| `DOMAIN` | empty | the site's name; with it, health checks HTTPS (from the server itself) and the certificate's days left |
| `HEALTH_PATH` | `/` | the path checked on `DOMAIN`; any 2xx or 3xx answer is healthy |
| `STACK_DIR` | empty | the Docker Compose folder; with it, every container is checked and listed in the report |
| `WEB_SERVICE` | `nginx` | the web server: a Compose service with `STACK_DIR`, else a systemd unit; stopped by `LOCKDOWN=web` |
| `LOCKDOWN` | `alert` | `alert`: a critical intrusion sign only mails. `web`: it also stops `WEB_SERVICE` until `sudo hostguard unlock` |
| `CONTAINERS_PYTHON` | empty | Compose services whose Python packages are checked against OSV advisories |
| `LOGIN_USER` | installer's `--login-user` | the SSH user whose `authorized_keys` the intrusion watch follows |

## Backups

| Key | Default | What |
|---|---|---|
| `DB_ENGINE` | `none` | `mariadb`, `postgres` or `none` |
| `DB_SERVICE` | empty | the database's Compose service (with `STACK_DIR`); empty: the database runs on the host |
| `DB_REPLICA` | empty | a MariaDB or MySQL replica's Compose service: health checks replication and its delay |
| `BACKUP_CMD` | empty | any command that writes the backup to stdout; used instead of the database dump |
| `BACKUP_PREFIX` | `backup` | the start of each backup's file name |
| `BACKUP_DIR` | `/var/backups/host-guard` | where encrypted backups are kept |
| `BACKUP_KEEP` | `3` | how many are kept there |
| `BACKUP_MAX_AGE_H` | `26` | an older newest backup is a problem |
| `BACKUP_MIN_BYTES` | `1024` | a smaller backup is treated as failed |
| `MARIADB_IMAGE`, `PG_IMAGE` | `mariadb:11.4`, `postgres:17` | the throwaway database of the restore test (match your version) |
| `S3_BUCKET` | empty | with it, every backup is also uploaded, and the restore test downloads from there |
| `S3_PREFIX` | `host-guard/` | the key prefix in the bucket |
| `AWS_REGION` | `ap-south-1` | the bucket's region (and the price list for the cost report) |
| `S3_ENDPOINT` | empty | an S3-compatible service's URL (Google Cloud Storage, OCI, B2, Wasabi, R2, MinIO) |
| `S3_CA_BUNDLE` | empty | a CA file for a store with a private certificate |
| `BACKUP_REMOTE` | `s3` when `S3_BUCKET` is set | `s3`, `azure` or `oci-par` ([clouds](CLOUDS.md)) |

What each combination does:

| Settings | Backup | Restore test |
|---|---|---|
| `DB_ENGINE=mariadb`, `STACK_DIR`, `DB_SERVICE` | `mariadb-dump --all-databases` inside the service | loaded into a throwaway `MARIADB_IMAGE` container, tables counted |
| `DB_ENGINE=mariadb` on the host | `mariadb-dump --all-databases` as root (unix socket) | the same, when Docker is installed |
| `DB_ENGINE=postgres`, `STACK_DIR`, `DB_SERVICE` | `pg_dumpall -U PG_USER` inside the service (default user `postgres`) | loaded into a throwaway `PG_IMAGE` container, tables per database counted |
| `DB_ENGINE=postgres` on the host | `sudo -u postgres pg_dumpall` | the same, when Docker is installed |
| `BACKUP_CMD=...` | the command's output | decrypted and unpacked completely, size reported |

Examples of `BACKUP_CMD`:

```ini
# files and folders
BACKUP_CMD=tar -cf - /etc /srv/app/uploads
# a SQLite database, consistent while the app runs
BACKUP_CMD=sqlite3 /srv/app/data.db .dump
# a database and files together
BACKUP_CMD=sh -c 'mkdir -p /tmp/hg && mariadb-dump --all-databases > /tmp/hg/db.sql && tar -cf - /tmp/hg /srv/app/uploads; rm -rf /tmp/hg'
```

The command runs as root with `pipefail`: if it fails, the backup fails and you get a mail.

## Thresholds

| Key | Default | What |
|---|---|---|
| `DISK_WARN` | `85` | root disk use, in percent, that is a problem |
| `MEM_FREE_MIN` | `10` | available memory, in percent, below which it is a problem |
| `CERT_DAYS` | `14` | the certificate expiring sooner is a problem |
| `LAG_WARN` | `300` | replication delay, in seconds, that is a problem |
| `LYNIS_MIN` | `65` | a Lynis hardening index below this marks the weekly scan "action needed" |
| `JAILS` | `sshd recidive nginx-limit-req web-probe edgeshell-probe` | fail2ban jails reported (missing ones are skipped) |

## Early warning sources

| Key | Default |
|---|---|
| `KEV_URL` | CISA's Known Exploited Vulnerabilities feed |
| `USN_URL` | Ubuntu security notices |
| `OSV_URL`, `OSV_VULN_URL` | the OSV advisory database |

## Advisories

[ADVISORIES.md](ADVISORIES.md): every 6 hours, the server's software against official sources.

| Key | Default | What |
|---|---|---|
| `AUTO_FIX` | `off` | `critical`: fix Critical findings by themselves after the hold; `off`: only an admin fixes |
| `AUTO_FIX_HOLD_H` | `24` | hours the admins have to hold a Critical fix before it runs |
| `FIX_WINDOW` | empty | when automatic fixes may run, e.g. `Sun 03:30-05:00`; empty: any time after the hold |
| `READER` | empty | a reader for context web pages, e.g. `https://r.jina.ai/` (Markdown back); empty: read directly. Never used for official sources |
| `SOURCES_MAX` | `20` | sources the admins may add |
| `NVD_URL`, `EPSS_URL`, `EOL_URL` | the public APIs | NVD, FIRST EPSS, endoflife.date |
| `SHIELD_PATH` | `/usr/local/lib/host-guard/shield.py` | where the advisories (and `approvals.py`, next to it) are installed |

## Approvals

[APPROVALS.md](APPROVALS.md): fix, hold and reboot approved by reply, on the dashboard or on the server.

| Key | Default | What |
|---|---|---|
| `REPLY_ACTIONS` | `off` | `on`: host-guard's mails carry reply lines, and replies are read every 2 minutes |
| `IMAP_HOST`, `IMAP_PORT` | `imap.gmail.com`, `993` | the inbox replies arrive in (TLS only) |
| `IMAP_USER` | `MAIL_FROM` | its user |
| `IMAP_CA` | empty | a CA file for a mail server with its own certificate |
| `REPLY_AUTHSERV` | `mx.google.com` | the name the inbox's own mail server writes first in `Authentication-Results`; only its DMARC verdict counts |
| `REPLY_TTL_H` | `24` | hours a reply code works |
| `REBOOT_APPROVALS` | `2` | different admins needed for a reboot (never more than there are) |
| `FIX_APPROVALS` | `1` | different admins needed for a fix now |

## Where it runs

| Key | Default | What |
|---|---|---|
| `CLOUD` | written at install | `aws`, `gcp`, `azure`, `oci`, a VPS provider (`contabo`, `hostinger`, `hetzner`, `digitalocean`, `linode`, `vultr`, `scaleway`, `upcloud`, `ovh`, `ionos`) or `other`; empty: asked from the metadata service, then the firmware strings and the reverse name of the public address ([clouds](CLOUDS.md)) |

## Running cost

See [COST.md](COST.md). Off AWS (0.7.1) the price comes from the provider's own price list:

| Key | Default | What |
|---|---|---|
| `INSTANCE_TYPE` | empty | the plan or type, when it cannot be read or matched by size (AWS `t3.small`, Linode `g6-standard-2`, Vultr `vc2-2c-4gb`, DigitalOcean `s-2vcpu-4gb`, Hetzner `cx22`, an OVHcloud plan code) |
| `PROVIDER_REGION` | empty | the region for plan lists with regional prices (Linode, Vultr, DigitalOcean, Hetzner) |
| `OVH_SUBSIDIARY` | `IE` | the OVHcloud catalog (and its currency) to read |
| `PRICE_PROVIDER`, `PRICE_MONTH`, `PRICE_CURRENCY` | empty, empty, `USD` | the price you entered (`hostguard setup`), used where no official price list can be read |
| `GCP_BILLING_KEY`, `DO_TOKEN`, `HETZNER_TOKEN` | empty, in `.env` only | read-only keys for the price APIs that need one |

On AWS: `PUBLIC_IPV4`, `EBS_GB`, `S3_RETENTION_DAYS`, `PRICES_URL`, and the fallbacks
`PRICE_EBS_GB_MONTH`, `PRICE_EGRESS_GB`, `PRICE_IPV4_HOUR`, `PRICE_S3_GB_MONTH`. Everywhere:
`USD_INR` adds rupees to dollar figures. `PRICE_HOUR` from before 0.7.1 counts as an entered price.

## The security envelope (0.7)

Every part is off (or in observe mode) until switched on, so an upgrade from 0.6 changes nothing.
The overview: [ENVELOPE.md](ENVELOPE.md).

| Key | Default | What |
|---|---|---|
| `EVENTS` | `0` | `1`: read EdgeShell's security events ([events](EVENTS.md)); `hostguard events on` sets it and makes the folder |
| `EVENTS_SPOOL`, `EVENTS_UID` | `/var/lib/host-guard-events/edgeshell`, `10001` | the 0700 spool folder and EdgeShell's container user, who must own it and every file in it |
| `LEDGER` | `0` | `1`: keep the hash-chained ledger ([ledger](LEDGER.md)); on by itself with `EVENTS`, `RULES`, `EDR` or `EGRESS` |
| `LEDGER_KEEP_DAYS` | `90` | days of ledger files kept on the server (sealed days are also copied off-site) |
| `RULES` | `0` | `1`: run the correlation rules and mail their matches ([rules](RULES.md)) |
| `RULES_OFF` | empty | rule ids to leave out, for example `HG-016 HG-021` |
| `WORK_HOURS`, `WORK_DAYS` | `08-20`, `Mon-Fri` | working hours (local time) for "outside working hours" |
| `RELEASE_REPOS` | empty | published releases for HG-006, for example `edgeshell=owner/repo` (GitHub's public API, every 6 hours) |
| `EGRESS` | `off` | `observe` or `enforce` ([outbound blocking](EGRESS.md)); set it with `hostguard egress observe` |
| `EGRESS_ALLOW` | empty | more host names, addresses and networks the server may reach (MQTT brokers, VPN relays, partner APIs) |
| `EGRESS_ANY` | `udp/123` | ports allowed to any address (`tcp/N`, `udp/N`) |
| `EGRESS_OBSERVE_DAYS` | `7` | days in observe mode before `egress enforce` is accepted without `--now` |
| `EDR` | `0` | `1`: behaviour checks ([EDR](EDR.md)); `hostguard edr on` also loads the auditd rules where auditd is installed |
| `AUDIT_LOG` | `/var/log/audit/audit.log` | auditd's log |
| `PRIV_SPLIT` | `0` | `1`: untrusted input is read by the `hostguard` user ([privilege split](PRIVILEGE-SPLIT.md)); `hostguard split on` sets it |
| `SPLIT_USER`, `COLLECT_DIR` | `hostguard`, `/var/lib/host-guard-collect` | the unprivileged user and its only folder |
| `SSH_LOG` | empty | where sshd's lines are read: empty means `/var/log/auth.log` when it exists, else the journal; `journal` forces the journal |
| `FAIL2BAN_LOG` | `/var/log/fail2ban.log` | fail2ban's bans, for the ledger (empty: not read) |
| `NGINX_LOG` | empty | an access log whose refused requests (401, 403, 429, 444) go into the ledger |
| `MQTT_LOG` | empty | the MQTT broker's log (mosquitto); refused sign-ins go into the ledger |

0.8, the node guard ([node guard](NODE-GUARD.md)):

| Key | Default | What |
|---|---|---|
| `NODE_GUARD` | `0` | `1`: read the nodes' signed reports (`hostguard nodes on` sets it) |
| `NODE_INBOX`, `NODE_ACTIONS` | `/var/lib/host-guard-nodes/inbox`, `/var/lib/host-guard-nodes/actions` | where EdgeShell leaves the nodes' reports and picks up the hub's actions (both 0700, owned by `EVENTS_UID`) |
| `NODE_TRUST` | `first` | `first`: a node's first key is pinned; `manual`: only after `hostguard nodes trust KEY` |
| `NODE_QUARANTINE` | `0` | `1`: an admin on the console may quarantine a node (`hostguard nodes quarantine`) |

The hub's signing key, `NODE_SIGNING_KEY`, lives only in `.env` (made by `hostguard nodes on`).

The panel's `SESSION_BIND` (`observe` by default, `enforce`, `off`) is set in
`/etc/host-guard-panel/panel.conf` ([panel](PANEL.md#a-session-is-bound-to-its-browser)).

## Paths

| Key | Default |
|---|---|
| `STATE_DIR` | `/var/lib/host-guard` |
| `ENV_FILE` | `/etc/host-guard/.env` |
| `EXPORT_FILE`, `EXPORT_GROUP` | `/var/lib/host-guard-export/status.json`, `hgpanel` (for the panel) |

## EdgeShell only

| Key | What |
|---|---|
| `EDGESHELL_URL` | EdgeShell's address for the API (default: `https://DOMAIN` when `EDGESHELL_KEY` is set) |
| `EDGESHELL_DIR` | the former name of `STACK_DIR`; still read |

## Schedules

Times are in the systemd timers, set by the installer (`--report-time`,
`--maintenance`, `--tz`). To change another one, override the timer:

```bash
sudo systemctl edit host-guard-backup.timer
# [Timer]
# OnCalendar=
# OnCalendar=*-*-* 02:45
```
