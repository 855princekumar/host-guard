# Behaviour checks: EDR-lite (0.7)

`sudo hostguard edr on` (sets `EDR=1`). The intrusion watch already looks for miners by name and
for programs in memory-only folders. 0.7 adds behaviour: what a program does, not what it is
called.

| Behaviour | With auditd | Without auditd (/proc, every 5 minutes) | Rule |
|---|---|---|---|
| A program run from `/tmp`, `/var/tmp` or `/dev/shm` | `-w DIR -p x -k hg_exec_tmp` | the watch's own check (alert; killed in `/dev/shm`) | HG-025 Critical |
| A shell started by a service user (uid 1 to 999) | `execve` of each shell with `euid` 1 to 999 | a shell process of such a user on the host (not inside a container) | HG-029 Moderate, HG-005 Critical with an outbound connection to a new address |
| A name that imitates a kernel thread on a program file | (not an audit event) | a process called like `kworker`, `kswapd`, `ksoftirqd` ... that has a program file: **killed, a copy kept** | HG-026 Critical |
| `ptrace` on another process | `ptrace` attach and seize | a process with a tracer (`TracerPid`) | HG-027 Moderate |
| A new listening port | `listen` | the listening ports (`ss`) against those seen before | HG-028 Low |

Real kernel threads have no program file; a "kworker" that runs from `/usr/local/bin` is a
renamed miner. This closed the red team's last host gap (HOST-4). Any local process can give itself
such a name, so this check never starts a web lockdown on its own; the same program file coming
back is killed again but copied and mailed only once a day, and the quarantine folder stops taking
copies at 512 MiB.

```mermaid
flowchart LR
  subgraph auditd["auditd present"]
    R["/etc/audit/rules.d/host-guard.rules<br/>(fixed text)"] --> LOG[/var/log/audit/audit.log/]
  end
  LOG -->|"every minute, new lines, key hg_*"| P[parse SYSCALL records]
  PROC["/proc every 5 minutes<br/>(always)"] --> C[checks]
  P --> LED[(ledger)]
  C --> LED
  C -->|fake kernel thread| K["kill, copy kept,<br/>P1 mail"]
  LED --> RULES[correlation rules]
```

## auditd

When `auditctl` is installed, `edr on` writes `/etc/audit/rules.d/host-guard.rules` and loads it
with `augenrules --load`; `edr off` removes it the same way, and so do uninstall and a rollback to
before 0.7. The rule text is fixed; nothing in it comes from a setting or a log. The log is read
from its end, only lines with a `hg_` key, never replayed from before. Install auditd for the full
set: `sudo apt install auditd`.

Without auditd (and in containers, where audit does not work), the /proc checks run as they did
before plus the ones above.

## Noise

A container's health check that starts `sh` as uid 999 is a service-user shell too: rule HG-029
alerts the first time a uid starts a given shell, then knows it. The /proc check skips processes
inside containers (another mount namespace; where that cannot be read, a container's cgroup). The service-shell and ptrace events are recorded once
per process. Turn a rule off with `RULES_OFF` (docs/RULES.md).
