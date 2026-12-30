# Install, upgrade, roll back, remove

`host-guard` (the version manager) installs host-guard on a server and keeps a
record of every file each install changed, so any install can be undone exactly.
`hostguard` (no dash) is the program the timers run; the manager passes its
commands through (`sudo host-guard report` runs `hostguard report`).

## Get the manager

From PyPI (current Ubuntu and Debian refuse a plain `pip install` into the system
Python, so pipx puts it in its own environment):

```bash
sudo apt install -y pipx
sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install host-guard
```

Or from a clone of the repository: `sudo ./host-guard ...` in its folder.

## Commands

| Command | What it does |
|---|---|
| `sudo host-guard install --mail-to a@x.com,b@y.org --profile examples/profiles/plain-vps.conf [--with-panel]` | first install; every [install option](INSTALL.md#3-install) works here |
| `sudo host-guard upgrade` | install the version this copy carries, with the options saved at install |
| `sudo host-guard rollback` | undo the last install |
| `sudo host-guard rollback --to 0.3.0` | undo every install back to 0.3.0 |
| `sudo host-guard uninstall` | remove host-guard; settings, secrets and backups stay |
| `sudo host-guard uninstall --purge --delete-backups` | remove everything, including the packages it added |
| `sudo host-guard status` | installed version, what a rollback would undo, then `hostguard status` |
| `host-guard history` | every install, upgrade and rollback |
| `host-guard version` | the version this copy of the manager carries |
| `sudo host-guard update` | what is installed, the newest release, what automatic updates will do next ([Updates](#updates)) |
| `sudo host-guard update list` | every published version, and which were installed here |
| `sudo host-guard update apply [VERSION]` | the newest, or any published version (newer or older), verified, health-checked, rolled back if unhealthy |
| `sudo host-guard update auto on\|off [--delay-hours N] [--allow-major\|--same-major]` | automatic updates (on by default) |
| `sudo host-guard update pin VERSION` / `unpin` | hold a version / let automatic updates move again |

`--yes` answers the questions (needed without a terminal), `--force` also undoes
files an admin changed since, `--allow-downgrade` installs an older version over a
newer one without asking.

## Updates

From 0.9.0 the manager fetches and installs releases itself, by hand or automatically. It
takes any published version, newer or older, and refuses anything it cannot check.

```mermaid
flowchart TD
    A["update apply [VERSION], or the daily timer"] --> B[PyPI: the version's wheel and SHA-256]
    B --> C{"PyPI provenance: published by this repository's release.yml, for exactly this file?"}
    C -- no --> X[stop, nothing changed]
    C -- yes --> D{"GitHub release vX.Y.Z published, carrying this file with the same SHA-256?"}
    D -- no --> X
    D -- yes --> E{"download matches the SHA-256?"}
    E -- no --> X
    E -- yes --> F{"every file matches the wheel RECORD; no links or climbing paths?"}
    F -- no --> X
    F -- yes --> G{"pre-flight: every Python file compiles, every shell script parses?"}
    G -- no --> X
    G -- yes --> G2{"its own manager starts and names the version?"}
    G2 -- no --> X
    G2 -- yes --> H{"older and installed here before?"}
    H -- yes --> I[restore it exactly from the record]
    H -- no --> J{"newer than the manager?"}
    J -- yes --> K[the manager moves first through pipx, from the verified file; the new manager installs]
    J -- no --> L[install with the record, as any install]
    I & K & L --> M{"health: engine answers, sshd -t, fail2ban-client -t, every timer that ran, the panel"}
    M -- healthy --> N[done; mailed; an older version is pinned]
    M -- unhealthy --> O[roll back at once, mark the version bad, mail]
    O -- the rollback itself fails --> P[mail ACTION NEEDED, the version stays marked]
```

**The checks, all before a byte of the new version runs** (any failure stops it; nothing changes):

| Check | Against |
|---|---|
| Provenance | PyPI's record for the file must name GitHub, `855princekumar/host-guard`, `release.yml`, and exactly this file name and SHA-256. The record comes from PyPI and its signature is not checked here (the manager uses Python's standard library only), so on its own it would not stop someone who controls what PyPI answers. That is what the next check is for |
| GitHub release | `vX.Y.Z` must be a published release (not a draft or pre-release), and GitHub's own SHA-256 of the wheel attached to it (or the release's `SHA256SUMS`) must equal PyPI's. Faking a version therefore needs control of both PyPI and this GitHub repository |
| File hash | the download must match that SHA-256 |
| Contents | every file must match the wheel's own RECORD; no links, no absolute or climbing paths, no files installed outside the package (`.data`), no command other than `host-guard`, at most 120 MB unpacked |
| Pre-flight | every Python file compiles (compiled only, never run), every shell script parses (`bash -n`), and the version's own manager starts and names its version |

Each release also passes CI before it is published: install, upgrade, rollback, uninstall, and
this whole update path on Ubuntu 24.04, Ubuntu 26.04 and Debian 12 (`ci/autoupdate.sh`).

**After the install**, a health check runs: the engine answers `hostguard status`, `sshd -t`
and `fail2ban-client -t` pass, the login user is still allowed in over SSH (`sshd -T`), every
host-guard timer that ran before and is still installed still runs, and the panel runs if
installed. If anything fails, the install is rolled back at once, the version is marked bad
(automatic updates skip it; `update apply` still can, with a note), and a mail goes out. If the
rollback itself fails, the version stays marked and the mail says ACTION NEEDED.

**What can go wrong half-way, and what then.**

| Case | What happens |
|---|---|
| The install fails (for example apt is busy) | undone at once; the next daily run tries once more; a second failure marks the version bad |
| Another install, rollback or update is running | nothing is tried and nothing is marked; the next run tries again |
| The update is stopped (systemd, Ctrl-C) | the half-done install is undone before the program ends |
| The server loses power during the install | the next install, rollback or update undoes it first (each install saves what the server looked like before it starts) |
| The new manager (when it moves first, through pipx) fails | the previous manager is put back from its own verified file; the version is marked bad |
| A check fails (provenance, GitHub, hash, contents) | nothing changes; an automatic run mails it (at most once a week per version) |

**Going back.** `update apply 0.6.0` installs an older version. If it was installed here before,
it is restored exactly from the record (like `rollback --to`); otherwise it is installed over the
current one. Either way it is **pinned**: automatic updates leave it alone until
`host-guard update unpin`. The manager itself only moves forward, so it can always undo.
Options saved by a newer version that the older install.sh does not know are left out (and
named). If the latest release notes say `Do not go back below: X.Y.Z` (a version with a known
hole), going below it is refused unless you add `--below-safe-version`.

**Automatic updates** are on by default. `host-guard-update.timer` runs `host-guard update run`
daily at about 04:30 (up to 45 minutes later, at random). A release is applied once it has been on
PyPI for 24 hours (`--delay-hours`) plus 0 to 23 hours fixed for each server (from its machine
id, never more than the delay; `--delay-hours 0` means at once), so a fleet does not update in
the same window. Only within the same series unless you allow
more (`--allow-major`): 1.x stays 1.x, and while host-guard is below 1.0 a new minor (0.9 to 0.10)
counts as a new series. A release without a time on PyPI is never applied automatically. Nothing
happens while off or pinned; a pinned server gets a weekly mail while newer releases exist.
Updates, failures, rollbacks and refused versions are mailed (category Updates) and shown by
`host-guard update` and `host-guard status`.

```bash
sudo host-guard update auto off                 # stop automatic updates
sudo host-guard update auto on --delay-hours 72 # on, three days after each release
sudo host-guard update apply 0.8.0              # go back to 0.8.0 (pinned; options it does not know are left out)
sudo host-guard update unpin                    # let automatic updates move again
```

Verified wheels are kept in `/opt/host-guard/wheels` (root only, the last 4); the unpacked
version under test in `/opt/host-guard/staging`.

**Requirements:** the manager installed with pipx, as above (a manager run from a git checkout
can update too, but the version it then carries is not replaced). Outbound HTTPS to `pypi.org`,
`files.pythonhosted.org` and `api.github.com`; all three are in the default allowlist of
host-guard's outbound blocking ([EGRESS.md](EGRESS.md)). If they are blocked, updates stop
safely: nothing changes.

## What happens on an install

```mermaid
flowchart TD
    A[host-guard install or upgrade] --> B{installed version?}
    B -- none --> C[install]
    B -- older --> D[upgrade]
    B -- same --> E[repair: apply again]
    B -- newer --> F{asked: install the older one anyway?}
    F -- no / no terminal --> X[stop, nothing changed]
    F -- yes or --allow-downgrade --> G[downgrade]
    B -- "unversioned (installed before the manager)" --> H[adopt]
    C & D & E & G & H --> I[record every watched file: hash, mode, owner, a copy]
    I --> J[run install.sh with the saved options]
    J -- fails --> K[undo at once from the record]
    J -- ok --> L[record what changed: manifest]
    L --> M[current -> releases/version, keep 3 releases]
```

The watched places are where host-guard, its base hardening, an app's own
hardening script and the panel write: `/etc/ssh/sshd_config.d`, `/etc/fail2ban/jail.d`
and `filter.d`, `/etc/sysctl.d`, `/etc/apt/apt.conf.d`, `sources.list.d`, `keyrings`,
`/etc/logrotate.d`, `/etc/systemd/system` (units and the links that enable them),
`/usr/local/sbin`, the panel's folders, `/etc/msmtprc` and `/etc/docker/daemon.json`.
A new file that a package brought in belongs to that package and is left to dpkg.

## The folder

```
/opt/host-guard/
  releases/0.3.0/                   what runs on a server: guard/, panel/, examples/, VERSION
  releases/0.3.1/
  current -> releases/0.3.1
  history/0001-install-0.3.0/
    manifest.json                   version, options, every changed file before and after
    files/etc/msmtprc               the file as it was before this install
  history/0002-upgrade-0.3.1/
  state.json                        installed version and the saved options (no secrets)
  manager.py                        the newest manager seen, used by /usr/local/sbin/host-guard
```

## Rollback rules

* A file is put back only while it still holds what that install wrote. A file an
  admin changed since is kept and named in the output; `--force` puts it back anyway.
* SSH and fail2ban settings are checked (`sshd -t`, `fail2ban-client -t`) before
  they apply. If a check fails, the files go back to how they were a moment before
  and the rollback stops: a rollback cannot lock you out.
* Units, sysctl, sshd and fail2ban are reloaded to match the restored files.
* Never rolled back: `/etc/host-guard` (secrets and settings only move forward; a
  newer version only adds settings, so an older one still reads them), the state
  in `/var/lib/host-guard` and the backups.
* Packages are never removed by a rollback. `uninstall --purge` removes only the
  packages host-guard added, and keeps them when apt would take anything else with them.
* `uninstall --purge` refuses while backups exist unless `--delete-backups` is
  given too: it deletes `.env`, the only copy of the backup passphrase.

## Options are kept

The install options are saved (without secrets or the one-off `--smtp-file`) and
reused by `upgrade`, so an upgrade never changes who may log in over SSH, the
report time or the patch window. Recipients always come from `guard.conf`, where
they may have been changed since. On a server installed before the manager, the
options are read back from the files the old install wrote.

## Tested

CI builds the pip package and, on Ubuntu 24.04, 26.04 and Debian 12, installs it,
upgrades to a changed version, refuses a downgrade without a terminal, injects a
failure into an upgrade (the system must be identical afterwards), rolls back with
a file an admin edited (kept and reported, everything else exactly as before), runs
a backup and a restore test through the manager, and finally runs `uninstall
--purge`: every watched place and the package list must then be byte-for-byte as
they were before host-guard was installed ([ci/lifecycle.sh](../ci/lifecycle.sh)).
