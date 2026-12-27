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
| 0.8: the node guard and quarantine | `hostguard nodes on`; `NODE_QUARANTINE=1` | [NODE-GUARD.md](NODE-GUARD.md) |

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

## 0.8 in detail: the node guard

The envelope reaches the edge nodes: a small watcher on each Raspberry Pi-class (aarch64) Linux
node, installed and updated as an EdgeShell app, reports what changed on the node to the hub
(host-guard on the central server), and takes exactly one kind of order: a quarantine or its
release, signed by the hub. Everything else stays where it is: EdgeShell carries the files both
ways over the connection it already has, and decides nothing.

```mermaid
sequenceDiagram
  participant N as Node guard (es-node-guard, esapp)
  participant ES as EdgeShell (uid 10001)
  participant HG as host-guard hub (root)
  participant A as Admin
  N->>N: checks every 5 min; first run is the baseline
  N->>N: findings signed with the node's own Ed25519 key, into APP_DATA/outbox
  ES->>N: collect outbox over its SSH connection (and remove what it took)
  ES->>HG: wrap each report and leave it in /var/lib/host-guard-nodes/inbox (0700, uid 10001)
  HG->>HG: strict read, node key pinned, signature, sequence, contract
  HG->>HG: ledger lines, correlation rules HG-031 to HG-040
  HG->>A: mail: findings, with the quarantine command to use if it is not expected
  A->>HG: hostguard nodes quarantine KEY --hours 4 --reason ... (NODE_QUARANTINE=1)
  HG->>HG: action signed with the hub's Ed25519 key, into /var/lib/host-guard-nodes/actions
  ES->>N: deliver the action file into APP_DATA/inbox
  N->>N: verify: hub key, this node, fresh, nonce unseen, end time; then nftables
  N-->>HG: quarantine_applied in its next report
  Note over N: until the end time or a signed release; on restart it is put back while it lasts
```

### What the node guard is

- An esapp package `node-guard` (`node/` in this repository; `hostguard nodes package DIR` adds the
  hub's public key, `esapp pack DIR` builds it). It runs as its own system user `es-node-guard`
  under esapp's sandbox (`ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges`, writes only to
  its data folder) with `net_admin: true` (the three network capabilities, for the quarantine
  table) and `apt: ["nftables"]`. Python 3.7+, standard library only, about 48 MB at most.
- No root and no capability to read what only root may read: files only root can read (sudoers,
  `/etc/sudoers.d`) are watched by their size, times and inode, which anyone can see; another
  user's `/proc/PID/exe` is not readable, so programs are seen by their command line and name.

### Local checks (every `NODE_EVERY_S`, 300 seconds)

| Finding | How |
|---|---|
| `ssh_drift` | the first value of PermitRootLogin, PasswordAuthentication, PubkeyAuthentication, AuthorizedKeysFile, Port, PermitEmptyPasswords, AllowUsers, KbdInteractiveAuthentication in `sshd_config` and `sshd_config.d/*.conf` (before any Match block), against the baseline |
| `user_new`, `user_root` | `/etc/passwd`: a new account with a login shell; any second UID 0 account (always) |
| `sudoers` | `/etc/sudoers` and `/etc/sudoers.d`: content when readable, else size, time and inode |
| `port_new` | `/proc/net/tcp`, `tcp6`, `udp`, `udp6`: a listening port not in the baseline |
| `exec_tmp`, `miner`, `kthread_name` | every process's command line and name: a program from `/tmp`, `/var/tmp` or `/dev/shm`; a known miner's name; a name like a kernel thread with a command line (kernel threads have none) |
| `file_change` | `passwd`, `group`, `crontab`, `ld.so.preload`, `sshd_config`, every file in `cron.d`, `systemd/system`, `sshd_config.d` |

The first run records the baseline and reports nothing; every finding is reported once.

### Reports: signed, one way

- On first start the node makes its own Ed25519 key (`APP_DATA/node.key`, 0600, never leaves the
  node). Its fingerprint (the first 16 hex digits of the SHA-256 of the public key) is its name to
  the hub.
- A report is one JSON object: `v`, `node` (fingerprint), `key` (public key), `label` (host name),
  `seq` (one more each report), `at`, `agent`, `events` (at most 100, each `kind` and `detail`),
  `sig` (Ed25519 over the canonical JSON of the rest). It goes into `APP_DATA/outbox/` as
  `[0-9a-f]{12}-[0-9a-f]{6}.json`, written to a temporary name and renamed; at most 500 are kept.
  A node with nothing to say still reports once a day.
- EdgeShell collects the outbox and leaves each report, wrapped as
  `{"edgeshell_node": "<its node id>", "received": "<ISO time>", "report": {...}}`, in the hub's
  node inbox, `/var/lib/host-guard-nodes/inbox` (0700, EdgeShell's uid 10001), same name pattern,
  at most 64 KB a file.
- host-guard reads that folder exactly like EdgeShell's security events (no links, owner and mode,
  size, name, every entry removed, 200 a run), then for each report: the fingerprint must be the
  key's, the signature must verify, the sequence must be higher than the last one, the events must
  be of the known kinds (unknown details are left out). The first key seen for a node is pinned
  (`NODE_TRUST=first`, at most 20 new nodes an hour, and only with the EdgeShell node id that
  carried it; `manual` waits for `hostguard nodes trust KEY`). A second key for the same EdgeShell
  node is not trusted, a pinned node can never claim another EdgeShell node, a report older than
  the last one accepted (or than 7 days) is refused, and a forgotten node never takes its old
  reports back. Keys waiting to be trusted are capped at 200; trusted nodes are never pushed out.
  Every refused report becomes a `report_refused` ledger line (at most 20 a run, the rest counted),
  and at most 2,000 node findings go into the ledger a run.

### Quarantine: a signed, fixed action

- **Off by default.** `NODE_QUARANTINE=1` switches it on, and then only an admin on the server
  issues one: `hostguard nodes quarantine KEY --hours N --reason TEXT` (at most 7 days) and
  `hostguard nodes release KEY`. The rules recommend (the mail names the command), they never act;
  edge-intelligence gets no such action.
- The action is `{"v": 1, "action": "quarantine"|"release", "node": KEY, "nonce": 32 hex,
  "issued": seconds, "expires": seconds, "sig": hex}`, signed with the hub's Ed25519 key
  (`NODE_SIGNING_KEY` in `.env`, made by `hostguard nodes on`). The node has only the hub's public
  key (`hub.pub`, in the app) and pins it the first time it starts (`APP_DATA/hub.pinned`); a later
  package with another key is refused until an admin on the node removes the pin. So whoever can
  only write the node's inbox cannot make an action. EdgeShell itself deploys the node app's code,
  so a taken-over EdgeShell is trusted for that, as for every app it installs; what it cannot do is
  change the hub key of a node that already has one, or forge an action for it.
- The node accepts an action only with exactly those fields, for its own key, issued within 15
  minutes of its clock and not before an action it already took, with a nonce it has not seen, an
  end time in the future and at most 7 days after issue, and a signature that verifies. The nonce and
  the end time are written down before the table is loaded. Anything else is removed and reported as
  `action_refused` with the reason. There is no field that could carry a command.
- Quarantine loads one nftables table (`inet node_guard`): in and out, only loopback, the
  management VPN (`VPN_IFACE`, `tailscale0`; with `VPN_ALLOW` only the hub's and admins' tailnet
  addresses, so the node cannot reach the other nodes), Tailscale's own marked packets and port,
  replies to what is allowed, NTP, DHCP and IPv6 neighbour discovery (so the clock and the address
  stay right), and the heartbeat brokers (`HEARTBEAT_HOSTS`, resolved when it is applied);
  everything else is dropped, forwarding too. The first rule of each chain lets everything through
  once the end time has passed, so the table ends by itself even if the node guard is stopped. The
  node guard also lifts it at the end time, counting the time left from boot after a reboot (a node
  without a clock chip may start with a wrong date), or with a signed release; after a restart or a
  reboot it is put back while it lasts. On the node, root can always end it:
  `nft delete table inet node_guard`. A node that sends all its traffic through a Tailscale exit
  node is not cut off from the internet by this table: use `VPN_ALLOW` and no exit node there.

### The hub

- `guard/nodes.py`: the reader and checker, the node keys (`nodes.json`), the signed actions,
  `hostguard nodes on|off|status|list|pubkey|trust|forget|quarantine|release|package`.
- Node findings are `src: node` ledger lines, sealed with the rest; rules HG-031 to HG-040 (SSH
  drift, new account, root or sudoers, new port, temporary-folder program or miner, file change,
  the same finding on three nodes in an hour, a refused report, a refused action, a finding then an
  account change on the same node).
- `NODE_GUARD=0` by default: nothing is read and nothing changes until an admin runs
  `hostguard nodes on`. Rollback and uninstall remove `/var/lib/host-guard-nodes`.

### What EdgeShell has to do (its own change, not in this repository)

1. **Install:** offer `node-guard` as an app built from `hostguard nodes package`; its manifest asks
   for `net_admin` and `nftables`, which esapp already allows.
2. **Collect:** at least every 5 minutes per node, over its existing SSH connection, read
   `/opt/edgeshell/apps/node-guard/data/outbox/*.json` (regular files, name pattern, at most 64 KB),
   remove each one read, and write each into `/var/lib/host-guard-nodes/inbox` on the server (the
   hub's `NODE_INBOX`, mounted like the events spool), under a name EdgeShell gives it, as
   `{"edgeshell_node": ID, "received": ISO, "report": <the file's JSON, unchanged>}`, through a
   temporary dot name and a rename. Never alter a report: the signature covers it.
3. **Deliver:** watch the hub's `NODE_ACTIONS` folder (`/var/lib/host-guard-nodes/actions`,
   0700 and owned by EdgeShell's `EVENTS_UID`; each action file is 0600 and owned by that uid too, and
   nothing else on the server can read them), and for each file write its `action` object unchanged into the named
   node's `/opt/edgeshell/apps/node-guard/data/inbox/` as root (through its own sudo, mode 0644,
   `[0-9a-f]{12}-[0-9a-f]{6}.json`, temporary name then rename), never as the app's user: that user
   owns the node's key and state. Then mark it delivered. Set `VPN_ALLOW` in the app's environment to
   the hub's and admins' tailnet addresses. Show "quarantined until" from the node's
   `status.json` (0600, owned by the app's user, so read it through sudo, like the outbox).
4. **Optional, later:** an esapp manifest key granting `CAP_DAC_READ_SEARCH` only (no write, no
   other capability) would let the node guard read root-only files (sudoers content) instead of
   watching their size and times.
