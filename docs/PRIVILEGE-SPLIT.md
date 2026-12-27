# The privilege split (0.7)

Collecting needs no power; acting does, through fixed actions only. With `PRIV_SPLIT=1` the jobs
that read untrusted input do it as the unprivileged `hostguard` system user:

| Job | Untrusted input | With the split |
|---|---|---|
| Early warning (`feeds`) and advisories (`shield`) | feeds and pages from the internet | every download (TLS, HTTP, redirects, gzip) runs in a child process as `hostguard`: no groups, an empty environment, no setting or secret readable, killed after its timeout; root only gets the capped bytes back |
| EdgeShell's events | files another program wrote | `host-guard-events.service` reads and empties the spool as `hostguard` (no network, no secret visible, writes only to the spool and its own folder); root reads what it left the strict way and checks every event again |
| Published releases (rule HG-006) | GitHub's API | downloaded the same way as the feeds |

Root keeps the jobs that need it: bans, the firewall table, backups, account locks, mail (the mail
password is root's), the inventory and the fixes (apt and docker).

```mermaid
flowchart LR
  subgraph unpriv["hostguard user, sandboxed"]
    F["download child<br/>(feeds, advisories, releases)"]
    EV["host-guard-events.service<br/>(EdgeShell's spool)"]
  end
  subgraph root["root, fixed actions only"]
    J["feeds / shield / envelope"] --> A["mail, ban, hold,<br/>ledger, rules"]
  end
  NET((internet)) --> F -->|capped bytes| J
  SP[/spool 0700 uid 10001/] --> EV -->|"JSON lines, 0700 folder<br/>checked again"| J
```

## Switching it on

The installer makes the user and its folder idempotently (no login, no home, owns only
`/var/lib/host-guard-collect`, whose `events` folder it makes itself), and installs `host-guard-events.service`, which nothing starts
until the split is on:

```bash
sudo hostguard split on       # PRIV_SPLIT=1, the folder, sandbox drop-ins for feeds and shield
sudo hostguard split status
sudo hostguard split off      # every job runs as root again, as in 0.6
```

`split on` adds systemd drop-ins (`50-host-guard-split.conf`):

- **feeds:** `ProtectSystem=strict` with `ReadWritePaths=/var/lib/host-guard /var/cache/host-guard
  -/var/log`, `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectHome`,
  `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `ProtectClock`,
  `ProtectHostname`, `RestrictSUIDSGID`, `RestrictRealtime`, `RestrictNamespaces`,
  `LockPersonality`, `SystemCallArchitectures=native`, `RestrictAddressFamilies`.
- **shield:** only what cannot stop a package update (it installs fixes with apt): `PrivateTmp`,
  `ProtectHome=read-only`, `ProtectClock`, `RestrictRealtime`, `LockPersonality`.

`host-guard-envelope.service` (root) is always sandboxed: `ProtectSystem=strict` with a fixed
`ReadWritePaths`, `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectHome=read-only`,
kernel and control-group protection, `RestrictNamespaces`, `RestrictSUIDSGID`,
`SystemCallArchitectures=native`. It loads nftables, so it keeps the right to load the
`nf_tables` module.

## The events collector's one capability

EdgeShell's spool is a 0700 folder of EdgeShell's own user, so reading and emptying it needs
`CAP_DAC_OVERRIDE`. `host-guard-events.service` gets that one capability and nothing to use it
on (checked under systemd: the collector's view of `/var/lib` holds only its two folders):

- `TemporaryFileSystem=/etc /var /run /opt /srv /mnt /media` (empty and read-only) with only the
  spool and the collect folder bound back writable and `guard.conf` read-only; `ProtectHome=yes`,
  `/root` inaccessible: no secret, no container volume, no TLS or VPN key, no Docker socket is
  even visible;
- `PrivateNetwork=yes`, `IPAddressDeny=any` and `RestrictAddressFamilies=none`: no socket of any
  kind;
- `CapabilityBoundingSet=CAP_DAC_OVERRIDE`, `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectProc=invisible`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`.

`systemd-analyze security` rates it 0.6 (SAFE); CI fails above 2.0.

Root never changes ownership through a path the user could have put a link in: the installer
makes `events` as the user itself, and `split on` opens each folder without following links and
changes it through the open descriptor.

## Undo

`split off` removes the drop-ins. Uninstall, a failed install that made the user, and a rollback
past the install that made it remove host-guard's own drop-in files (`50-host-guard-split.conf`;
an admin's own drop-ins stay), the user and its folders, with the outbound table, the auditd rules
and the spool folder.
