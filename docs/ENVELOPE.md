# The security envelope (0.7 to 1.0)

host-guard is the only security part of the ecosystem that runs in production. From 0.7 it
grows from guarding one server into the envelope around everything that server runs: the fleet
manager (EdgeShell), the heartbeat service (SenseHive), the analytics (edge-intelligence), the
MQTT broker, and from 0.8 the edge nodes themselves.

Testing is not part of it. Static and dynamic scans, red-team attack packs and the release
audit gate live in the companion repository **edge-redteam**, which runs only in CI and on test
machines. Attack tools never ship to a production server.

## Rules that keep the envelope from becoming the weak point

1. **Small and dependency-free.** Standard-library Python and systemd, as before. A large
   security product brings a large attack surface.
2. **Collecting needs no power; acting does, through fixed actions only.** Jobs that read
   untrusted input (advisory feeds, other programs' events) run as an unprivileged user in a
   systemd sandbox. Only a narrow root helper acts, and only with a fixed list of actions.
3. **One-way hand-offs.** Other programs hand events to host-guard through folders it checks
   strictly (no links, owner and mode checked, size and schema limits, every entry removed after
   reading). Nothing host-guard reads can make it run a command. This is the pattern 0.6.0 uses
   for edge-intelligence's decisions.
4. **Safe by default when switched on.** Anything that can block traffic starts in observe mode
   and reports what it would have blocked. An admin turns enforcement on.
5. **Nodes take signed fixed actions only** (0.8). A compromised server must not be able to run
   arbitrary code on the fleet.

```mermaid
flowchart TB
  subgraph server["Central server"]
    direction TB
    subgraph hg["host-guard"]
      col["Collectors (unprivileged, sandboxed)<br/>feeds, events, logs, audit"]
      led["Ledger<br/>hash-chained, daily seal"]
      rules["Correlation rules"]
      helper["Root helper<br/>fixed actions only"]
      col --> led --> rules
      rules -->|alert| mail["Mail every admin"]
      rules -->|fixed action| helper
    end
    es["EdgeShell<br/>(slot: security events)"] -->|spool, one-way| col
    sh["SenseHive, nginx, MQTT, sshd, auditd"] -->|logs| col
    ei["edge-intelligence<br/>security loop"] -->|decisions inbox| helper
    led -->|read-only export| ei
  end
  led -->|sealed copy| s3[("Object storage<br/>write-once")]
  nodes["Node guard on each edge node (0.8)"] -->|signed reports| col
  helper -->|quarantine via VPN rule (0.8)| nodes
```

## Releases

| Release | Scope |
|---|---|
| **0.7** | EdgeShell's security-event slot; the ledger and correlation rules; outbound blocking (observe first); audit-based behaviour checks (EDR-lite); feed jobs moved to an unprivileged sandboxed user |
| 0.8 | Node guard, delivered as an EdgeShell app with staged rollout and rollback; quarantine of a node through a VPN rule (admin approval) |
| 0.9 | Short-lived SSH certificates for the nodes, secret rotation, a sealed break-glass account, write-once backup copies |
| 1.0 | Full audit across every part, incident drills, published detection and response times |

## 0.7 in detail

### EdgeShell's slot: security events

EdgeShell writes one small JSON file per event into a spool folder that host-guard owns the
rules for (`EVENTS_SPOOL`, default `/var/lib/host-guard-events/edgeshell`). The folder must be
`0700`, owned by EdgeShell's user id (`EVENTS_UID`). host-guard reads at most 200 files a run,
only regular files with the expected name, at most 4 KB each, and removes every entry.

Accepted event kinds (anything else is dropped and counted):

| Kind | Fields besides `at`, `kind`, `ip` |
|---|---|
| `login_ok`, `login_fail` | `user` (hashed by EdgeShell), `method` |
| `mfa_fail`, `mfa_ok` | `user` |
| `role_change`, `user_create`, `user_delete`, `user_lock` | `user`, `target`, `role` |
| `token_create`, `token_revoke`, `token_new_ip` | `user`, `token` (id only) |
| `update_request`, `approval` | `user`, `component`, `version` |
| `terminal_open`, `node_command` | `user`, `node` (id only) |
| `settings_change` | `user`, `key` |

User names arrive as a keyed hash, so host-guard can link events from one user without storing
who it was. Nothing in an event is ever placed in a command line.

### The ledger

Every event from every source (EdgeShell, sshd, fail2ban, nginx, the MQTT broker, auditd and
host-guard's own findings and actions) becomes one line in
`/var/lib/host-guard/ledger/YYYY-MM-DD.jsonl`. Each line carries the SHA-256 of the line before
it, so removing or changing a line breaks the chain from that point on. At midnight UTC the day
is sealed: its final hash goes into the daily report mail (so a copy sits outside the server)
and the file is copied to object storage under the backup prefix, where a write-once rule can
protect it. `hostguard ledger verify [day]` checks the chain. Local files are kept 90 days.

### Correlation rules

A small rule engine (no dependencies) reads the ledger. Three rule shapes cover most needs:
**threshold** (N events in a window), **sequence** (A, then B by the same user or address within
a window) and **new value** (first time a user is seen from an address or a node runs a program).
0.7 ships about 25 rules, for example:

- several `mfa_fail`, then `mfa_ok` from a new address, then `role_change` within an hour;
- `token_new_ip` followed by `node_command` on many nodes;
- `login_ok` for an admin from an address never seen before, outside working hours;
- a fail2ban ban for an address that EdgeShell then sees sign in successfully;
- a shell started by a service user (audit), then an outbound connection to a new address;
- `update_request` that does not match a published release.

Each rule has a level (Low, Moderate, Critical) and maps to MITRE ATT&CK. Matches are mailed
and exported to edge-intelligence, which may recommend an action; only the fixed actions that
already exist (ban, hold, alert) can run without an admin.

### Outbound blocking (observe first)

An nftables output policy for the host and a `DOCKER-USER` policy for containers, with an
allowlist built from what the server legitimately reaches (DNS, NTP, package mirrors, Docker
Hub, GitHub, PyPI, the object store, mail, the MQTT brokers, the VPN). It installs in **observe**
mode: for 7 days or more it logs and reports what it would block. An admin reviews the report
and switches to **enforce** with `hostguard egress enforce`. `hostguard egress observe` switches
back at once. Dropped probes to closed ports are counted to detect port scans.

### Behaviour checks (EDR-lite)

When `auditd` is present, host-guard installs a small rule set and reads its log: programs
started from `/tmp`, `/var/tmp` or `/dev/shm`; shells started by service users; a process whose
name imitates a kernel thread but runs from a file (the renamed-miner gap); `ptrace` on other
processes; new listening ports. Without `auditd` the current `/proc` checks run as before.

### Privilege split

The `feeds`, advisory and events jobs move to a `hostguard` system user with systemd
sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, `ProtectHome`,
`ProtectKernelTunables`, a fixed `ReadWritePaths`). Root keeps only jobs that need it (bans,
firewall, backups, account locks), and those get every sandbox option that does not stop them.

## Rolling it out without breaking anything

- Every new part is off or in observe mode until switched on; an upgrade changes nothing that
  runs today.
- EdgeShell's slot writes events only when the spool folder exists; without host-guard it does
  nothing.
- The red team in CI gains attacks for each part: forged and oversized events, links in the
  spool, ledger tampering, outbound mining traffic in enforce mode, the renamed miner, a port
  scan. A release needs them all stopped or detected.
- Production changes only through a script that takes a backup first and can roll back.

## As built in 0.7.0

![The 0.7 security envelope](assets/envelope.svg)

| Part | Switch | Docs |
|---|---|---|
| EdgeShell's security-event slot | `hostguard events on` (`EVENTS=1`) | [EVENTS.md](EVENTS.md) |
| The ledger, its daily seal and off-site copy | `LEDGER=1` (on by itself with any part below) | [LEDGER.md](LEDGER.md) |
| 30 correlation rules with levels and ATT&CK ids | `RULES=1` | [RULES.md](RULES.md) |
| Outbound blocking, port-scan counting | `hostguard egress observe`, later `enforce` | [EGRESS.md](EGRESS.md) |
| Behaviour checks (EDR-lite) | `hostguard edr on` (`EDR=1`) | [EDR.md](EDR.md) |
| Privilege split | `hostguard split on` (`PRIV_SPLIT=1`) | [PRIVILEGE-SPLIT.md](PRIVILEGE-SPLIT.md) |
| Dashboard sessions bound to their browser | `SESSION_BIND=observe` (default), `enforce` | [PANEL.md](PANEL.md#a-session-is-bound-to-its-browser) |

```mermaid
flowchart LR
  up["upgrade to 0.7.0<br/>(nothing changes)"] --> on1["events on, RULES=1, edr on<br/>(record and mail only)"]
  on1 --> obs["egress observe<br/>(7 days or more)"]
  obs --> rev["read: egress status,<br/>daily report"]
  rev -->|allowlist complete| enf["egress enforce"]
  enf -->|anything breaks| obs
  on1 --> split["split on"]
```

Where 0.7.0 differs from the text above:

- **Containers:** the outbound policy for containers is a forward-hook chain in host-guard's own
  nftables table, ahead of Docker's filter, which sees what `DOCKER-USER` sees; it keeps
  host-guard's rules out of Docker's chains, so a Docker restart never flushes them.
- **The events collector** (`host-guard-events.service`, user `hostguard`) holds one capability,
  `CAP_DAC_OVERRIDE`, because the spool is a 0700 folder of EdgeShell's user; its sandbox leaves it
  no network, no secret and no write outside the spool and its own folder.
- **The feeds and advisories jobs** stay root, because they mail (the password is root's) and the
  advisories inventory containers and apply fixes; every download they make runs in a child
  process as `hostguard`. The sandbox drop-ins `split on` adds give the feeds job the full set and
  the advisories job only what cannot stop a package update.
- **Event format, additions that stay compatible:** an optional `role` on `login_ok`, optional `id`
  and `v`, and `at` also as a number of seconds or milliseconds.
