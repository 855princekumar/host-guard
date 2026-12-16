# Performance: what host-guard costs a server

host-guard is meant for small servers, so its cost is measured, not guessed. Every number on
this page comes from systemd's own accounting (`CPUUsageNSec`, `MemoryPeak`, `IPIngressBytes`
and the "Consumed ... CPU time" line systemd logs after each run) on two production servers on
**16 December 2026**:

| Server | Machine | Role |
|---|---|---|
| server 1 | OCI VM.Standard.E2.1.Micro: 2 shared vCPU (AMD EPYC 7551, 2.0 GHz), 1 GB RAM, Ubuntu 24.04 | a web app with Docker, the panel, Caddy |
| server 2 | the same shape (AMD EPYC 7J13) | a render worker, no panel |

<p align="center"><img src="assets/footprint.svg" alt="CPU seconds a day by job on server 1: health 634, export 346, watch 308, patch window 184, shield 132, panel 51, scan 27, the rest 17; about 1 percent of the VM; the panel holds 26 MB; 4.4 MB on disk; about 47 MB downloaded a day" width="100%"></p>

## A day on server 1

| Job | When | CPU per run | Runs a day | CPU a day | Memory peak | Network per run |
|---|---|---|---|---|---|---|
| health | every 5 min | 2.2 s | 288 | 634 s | 4 MB | 0 |
| export (panel status) | on every state change | 0.9 s | about 384 | 346 s | under 1 MB | 0 |
| watch | every 5 min | 1.1 s | 288 | 308 s | 4 MB | 0 |
| patch window | every 20 min, 02:00 to 05:40 | 16.7 s (apt) | about 11 | 184 s | 470 MB (apt, once a night) | the updates |
| shield (advisories, bulletins) | every 6 h | 33 s first run, 7 s after (server 2) | 4 | 29 to 132 s | 70 to 195 MB | 11.7 MB in, 0.6 MB out |
| panel | always on | | | 51 s idle | **26 MB resident** | 44 KB per refresh |
| scan (Lynis) | weekly | 187 s | 1/7 | 27 s | 79 MB | 0 |
| backup, report, feeds, restore test | daily or weekly | 1 to 8 s | | 17 s | | small |
| **Total** | | | | **about 1,700 s (28 CPU-min)** | | **about 47 MB in** |

A day has 172,800 CPU-seconds on 2 vCPU: host-guard uses about **1 %** of the machine. Only the
panel stays in memory (26 MB); every other job starts, works and exits. On disk:
4.4 MB (the programs, the panel with Apache ECharts, the state, the bytecode cache).

```mermaid
pie showData
    title CPU seconds a day on server 1, by job
    "health" : 634
    "export" : 346
    "watch" : 308
    "patch window" : 184
    "shield" : 132
    "panel" : 51
    "scan" : 27
    "the rest" : 17
```

## What made it light

Measured before and after on the same server, the same day:

| Change | Before | After |
|---|---|---|
| The 5-minute check asks fail2ban once (`fail2ban-client banned`) instead of once per jail; totals once an hour | 3 `fail2ban-client` processes, 0.4 s CPU each | 1 |
| State files written with the C JSON encoder (compact) instead of the pure-Python one (indented) | health 2.95 s per run | 2.2 s |
| The panel's status export runs when host-guard's state changes (a systemd path unit), not every minute | 1.97 s, 1,440 times a day (47 CPU-min) | 0.9 s, about 384 times (6 CPU-min) |
| The export reads each state file once, without a copy | the advisories file parsed and copied 3 times | once |
| Helper modules compiled once into a root-only cache (`/var/cache/host-guard`), outside the installed files | compiled on every run | once |
| The panel sends root's status file as it is; the browser draws every chart | | 2 ms per request |
| Background jobs (shield, scan, feeds, backup, restore test, report, export) at `CPUWeight=20`, `IOSchedulingClass=idle`, `Nice=10` | | they always yield to the server's own programs |

```mermaid
flowchart LR
    subgraph before["Before: every minute"]
      T1[timer 1 min] --> X1[export 1.97 s]
    end
    subgraph after["After: on change"]
      C[health / watch save state] --> P[path unit] --> X2[export 0.9 s]
      T2[timer 15 min] -. fallback .-> X2
    end
```

## Measure it on your server

```bash
# CPU, memory peak and network of each job's last run
for u in health watch export shield scan backup report; do
  systemctl show host-guard-$u.service -p CPUUsageNSec -p MemoryPeak -p IPIngressBytes -p IPEgressBytes | tr '\n' ' '; echo " $u"
done
# the average over every run systemd still has in its journal
journalctl -u host-guard-health.service -o cat | grep Consumed | tail -5
# the panel's memory
grep VmRSS /proc/$(systemctl show host-guard-panel -p MainPID --value)/status
```

Every host-guard unit has `IPAccounting=yes`, so its network use is counted by the kernel.

## Why Python, and why SQLite

- **Python standard library**, no packages: the jobs are short and mostly wait on the network or
  on other programs (fail2ban, apt, Docker). Most of a run is the interpreter starting (about
  0.15 s) and reading state; a compiled rewrite would save a fraction of a second per run and add
  a build chain and a binary supply chain to a security tool.
- **SQLite in WAL mode** for the panel's sessions, codes and audit log: many small writes, a few
  readers at a time, one file, in the standard library. An analytical database such as DuckDB
  suits large scans, takes one writing process at a time per file, needs a package and more memory.
