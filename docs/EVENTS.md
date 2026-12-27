# EdgeShell's security events (0.7)

EdgeShell (1.32.0 and later) writes one small JSON file per security event into a spool folder
whose rules host-guard owns. host-guard reads it once a minute (`host-guard-envelope.timer`),
checks every event against the contract below and adds the good ones to the [ledger](LEDGER.md),
where the [correlation rules](RULES.md) see them. It is a one-way hand-off: nothing in an event can
make host-guard run a command, and EdgeShell cannot read anything back.

```mermaid
sequenceDiagram
  participant ES as EdgeShell (uid 10001)
  participant SP as Spool 0700, uid 10001
  participant HG as host-guard (root, or hostguard with PRIV_SPLIT=1)
  participant L as Ledger
  ES->>SP: .NAME.tmp, then rename to NAME (only when the folder exists)
  loop every minute
    HG->>SP: open once, O_NOFOLLOW, check owner and mode 0700
    HG->>SP: at most 200 entries: regular file of uid 10001, name pattern, 4 KB, one link
    HG->>SP: remove every entry read (a link or a folder too, never followed)
    HG->>HG: check kind, time, address and every field
    HG->>L: good events, one hash-chained line each
  end
```

## Switching it on

```bash
sudo hostguard events on        # makes /var/lib/host-guard-events/edgeshell, 0700, owned by EVENTS_UID; EVENTS=1
sudo hostguard events status    # read, dropped (by reason), refused folder
sudo hostguard events off       # EVENTS=0 and the folder goes, so EdgeShell stops writing
```

EdgeShell mounts the folder into its container and writes only while it exists; without
host-guard it does nothing. The parent `/var/lib/host-guard-events` may already exist, owned by
root (Docker makes it for the mount); that is fine.

| Setting | Default | |
|---|---|---|
| `EVENTS` | `0` | `1`: read the spool |
| `EVENTS_SPOOL` | `/var/lib/host-guard-events/edgeshell` | the folder |
| `EVENTS_UID` | `10001` | EdgeShell's container user; the folder and every file must be its own |

## The contract

**Files.** Name `[0-9a-f]{12}-[0-9a-f]{6}.json` (12 hex digits of milliseconds since 1970, then
6 random hex digits; the shape of edge-intelligence's inbox). EdgeShell writes `.NAME.tmp` first
and renames it. A dot-prefixed `.tmp` file younger than 5 minutes is being written: it is skipped
and not counted; an older one is removed. Every other entry that is read is removed, used or not.
At most 4 KB a file (EdgeShell's are under 1 KB), 200 files a run.

**Values.** One JSON object. `at` is an ISO time `YYYY-MM-DDTHH:MM:SSZ` (a number of seconds or
milliseconds is accepted as well) within the last 2 days and at most 10 minutes ahead. `ip` is
always present, `""` when unknown, otherwise one IPv4 or IPv6 address (a scoped IPv6 address,
`fe80::1%...`, is refused: the scope is free text). `user` is the actor and
`target` the account acted on, each a keyed hash (EdgeShell: HMAC-SHA256 truncated to 32 hex
digits), so host-guard can link one user's events without storing who it was. Every other value is
at most 64 characters of `A-Z a-z 0-9 . _ : -`. An empty value counts as absent.

| Kind | Fields besides `at`, `kind`, `ip` | Meaning on EdgeShell's side |
|---|---|---|
| `login_ok`, `login_fail` | `user`, `method` (and optionally `role` on `login_ok`) | a sign-in |
| `mfa_fail`, `mfa_ok` | `user` | the second factor |
| `role_change`, `user_create`, `user_delete`, `user_lock` | `user`, `target`, `role` | an approved sign-up arrives as `user_create` |
| `token_create`, `token_revoke`, `token_new_ip` | `user`, `token` (id only) | `token_new_ip`: used from a different address than its last use |
| `update_request`, `approval` | `user`, `component`, `version` | `approval`: an admin starts an app rollout or a rollback (version `""` for a rollback); a rollback's `update_request` carries its target version |
| `terminal_open`, `node_command` | `user`, `node` (id only) | |
| `settings_change` | `user`, `key` | |

Also accepted, never required: `id` (an event id) and `v` (a schema version, a whole number).

**Refused and counted** (`hostguard events status`, the daily report): an unknown kind, a bad or
stale time, a bad address, a field that breaks its pattern (a name instead of a hash, `$(...)`,
a line break), anything not a JSON object, a file that is too big, a link, a folder, another
user's file, a hard link or a wrong name. A field the kind does not have is left out (counted as
extra), never passed on. A spool that is a link, not 0700 or not EdgeShell's is not read at all.

## With the privilege split

With `PRIV_SPLIT=1` root does not read the spool: `host-guard-events.service` does, as the
`hostguard` user with no network and no secret visible, and leaves the good events as one
JSON-lines file in its own 0700 folder. Root reads that folder the same strict way and checks every
event against the contract again, so a taken-over collector can only hand over events that would
have passed anyway. See [PRIVILEGE-SPLIT.md](PRIVILEGE-SPLIT.md).
