# Correlation rules (0.7)

`RULES=1` in guard.conf. A small rule engine (standard library only) reads every line added to
the [ledger](LEDGER.md) since its last run, once a minute, in order. A match is written back into
the ledger, mailed to the admins (one mail per run, at the worst level of its matches) and kept
for the dashboard and [edge-intelligence](https://github.com/855princekumar/edge-intelligence)
(`envelope.matches` in the status export). edge-intelligence may recommend an action; only the
fixed actions that already exist (ban, hold, alert) can run without an admin.

```mermaid
flowchart LR
  L[(Ledger lines since the last run)] --> A[Annotate<br/>new address for this user?<br/>role last seen, working hours,<br/>published release?]
  A --> T{{threshold<br/>N events, N distinct values<br/>or a sum, in a window}}
  A --> S{{sequence<br/>step A, then B, by the same<br/>user or address, in a window}}
  A --> V{{new value<br/>first address of a user,<br/>first port, first shell}}
  T --> M[Match: level, ATT&CK ids,<br/>evidence lines]
  S --> M
  V --> M
  M --> W[(back into the ledger)]
  M --> E[mail every admin]
  M --> X[export for edge-intelligence]
```

## Levels

| Level | Mail |
|---|---|
| Critical | P1, to L1, L2 and L3 at once (never held back) |
| Moderate | P2 Attention |
| Low | P3 Info |

A rule fires once per key (a user, an address, a program) and window; switch single rules off
with `RULES_OFF=HG-016 HG-021`. `WORK_HOURS` (default `08-20`) and `WORK_DAYS` (`Mon-Fri`, local
time) decide "outside working hours". A "new address" only counts for a user with a history: the
first address ever seen for a user is learned, not alerted.

## The rules

`sudo hostguard rules` lists them on the server.

| ID | Level | Shape | Key | Condition | What it means | MITRE ATT&CK |
|---|---|---|---|---|---|---|
| HG-001 | Critical | sequence | `user` | 3 steps within 60 min | MFA fatigue, then a sign-in from a new address, then a role change | [T1621](https://attack.mitre.org/techniques/T1621/), [T1078](https://attack.mitre.org/techniques/T1078/), [T1098](https://attack.mitre.org/techniques/T1098/) |
| HG-002 | Critical | sequence | `user` | 2 steps within 60 min | A token used from a new address, then commands on many nodes | [T1550.001](https://attack.mitre.org/techniques/T1550/001/), [T1072](https://attack.mitre.org/techniques/T1072/) |
| HG-003 | Moderate | new value | `user` | first `ip` for a `user` | An admin signed in from an address never seen, outside working hours | [T1078](https://attack.mitre.org/techniques/T1078/) |
| HG-004 | Critical | sequence | `ip` | 2 steps within 1 day(s) | An address banned by fail2ban then signs in to EdgeShell | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| HG-005 | Critical | sequence | the server | 2 steps within 10 min | A service user started a shell, then the server reached a new address | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1071](https://attack.mitre.org/techniques/T1071/) |
| HG-006 | Moderate | threshold | `component` | 1 events in 60 min | An update asked for a version that is not a published release | [T1195.002](https://attack.mitre.org/techniques/T1195/002/) |
| HG-007 | Moderate | threshold | `ip` | 10 events in 10 min | EdgeShell password guessing from one address | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| HG-008 | Moderate | threshold | `ip` | 5 distinct `user` in 30 min | Password spraying: one address tried many EdgeShell accounts | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| HG-009 | Moderate | threshold | `user` | 5 distinct `ip` in 30 min | One EdgeShell account attacked from many addresses | [T1110](https://attack.mitre.org/techniques/T1110/) |
| HG-010 | Moderate | threshold | `user` | 5 events in 15 min | Second-factor codes guessed for one account | [T1110](https://attack.mitre.org/techniques/T1110/), [T1621](https://attack.mitre.org/techniques/T1621/) |
| HG-011 | Critical | sequence | `user` | 2 steps within 30 min | A sign-in from a new address, then a role change | [T1098](https://attack.mitre.org/techniques/T1098/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| HG-012 | Moderate | sequence | `target` | 2 steps within 60 min | A new account made admin within the hour | [T1136](https://attack.mitre.org/techniques/T1136/), [T1098](https://attack.mitre.org/techniques/T1098/) |
| HG-013 | Moderate | threshold | `user` | 3 events in 10 min | Accounts deleted or locked in bulk | [T1531](https://attack.mitre.org/techniques/T1531/) |
| HG-014 | Moderate | threshold | `user` | 1 events in 60 min | An API token made from an address never seen for that user | [T1528](https://attack.mitre.org/techniques/T1528/) |
| HG-015 | Moderate | threshold | `user` | 10 distinct `node` in 10 min | Commands sent to many nodes by one user | [T1072](https://attack.mitre.org/techniques/T1072/) |
| HG-016 | Low | threshold | `user` | 5 distinct `node` in 10 min | Terminals opened on many nodes by one user | [T1021.004](https://attack.mitre.org/techniques/T1021/004/) |
| HG-017 | Moderate | sequence | `user` | 2 steps within 30 min | Settings changed after a sign-in from a new address | [T1562](https://attack.mitre.org/techniques/T1562/) |
| HG-018 | Low | sequence | `user` | 2 steps within 10 min | An update asked for and rolled out by the same user within 10 minutes | [T1078](https://attack.mitre.org/techniques/T1078/) |
| HG-019 | Critical | sequence | `ip` | 2 steps within 7 day(s) | SSH login from an address fail2ban banned this week | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| HG-020 | Low | threshold | the server | 20 distinct `ip` in 10 min | Distributed SSH guessing from many addresses | [T1110](https://attack.mitre.org/techniques/T1110/) |
| HG-021 | Low | new value | `user` | first `ip` for a `user` | SSH login from an address never seen for that account | [T1078](https://attack.mitre.org/techniques/T1078/) |
| HG-022 | Moderate | threshold | `ip` | 10 events in 10 min | MQTT broker password guessing from one address | [T1110](https://attack.mitre.org/techniques/T1110/) |
| HG-023 | Moderate | threshold | the server | 10 distinct `dst` in 10 min | The server reached for many unknown destinations | [T1071](https://attack.mitre.org/techniques/T1071/), [T1048](https://attack.mitre.org/techniques/T1048/) |
| HG-024 | Low | threshold | `ip` | 10 `ports` in sum in 10 min | Port scan: one address tried many closed ports | [T1046](https://attack.mitre.org/techniques/T1046/) |
| HG-025 | Critical | threshold | `exe` | 1 events in 60 min | A program ran from a temporary folder | [T1059](https://attack.mitre.org/techniques/T1059/), [T1105](https://attack.mitre.org/techniques/T1105/) |
| HG-026 | Critical | threshold | `exe` | 1 events in 60 min | A program file named like a kernel thread | [T1036.004](https://attack.mitre.org/techniques/T1036/004/) |
| HG-027 | Moderate | threshold | `exe` | 1 events in 60 min | A process attached to another one (ptrace) | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) |
| HG-028 | Low | new value | the server | first `port` on the server | A new listening port | [T1571](https://attack.mitre.org/techniques/T1571/) |
| HG-029 | Moderate | new value | `uid` | first `exe` for a `uid` | A service user started a shell for the first time | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| HG-030 | Low | threshold | `ip` | 30 `count` in sum in 10 min | Web probing: many refused requests from one address | [T1595](https://attack.mitre.org/techniques/T1595/) |

Notes:

- **HG-002** reads EdgeShell's `token_new_ip` as "the token was used from a different address than
  its last use", then counts commands on 3 different nodes.
- **HG-006** checks the version of an `update_request` (a rollback carries its target version):
  not a release version shape, or not among the published releases of that component. The
  published releases are read every 6 hours from GitHub's public API for the components named in
  `RELEASE_REPOS` (for example `RELEASE_REPOS=edgeshell=owner/repo`); without it only the shape is
  checked.
- **HG-018** reads EdgeShell's `approval` as "an admin started an app rollout or a rollback".
- **HG-003** needs the user's role: EdgeShell may add an optional `role` to `login_ok`, and a
  `role_change` or `user_create` (an approved sign-up) also teaches it.
- **HG-028** and **HG-029** alert on the first value ever seen (the first time a service user
  starts that shell, the first time a port listens), so a container's health check alerts once and
  is then known.

Every rule has a test that makes it fire and several that keep it quiet below its condition
(`guard/tests/test_envelope.py`).
