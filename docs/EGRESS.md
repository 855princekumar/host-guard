# Outbound blocking and port scans (0.7)

A server that is broken into calls out: to a mining pool, to a command server, to wherever the
data goes. host-guard 0.7 keeps one nftables table, `inet host_guard`, with an allowlist of what
the server legitimately reaches. It starts in **observe** mode (nothing is blocked; every new
destination outside the allowlist is recorded) and an admin switches it to **enforce** after
reading what it would block.

| Mode | What happens | How |
|---|---|---|
| `off` (default) | no table, nothing changes | `sudo hostguard egress off` |
| `observe` | new connections outside the allowlist are recorded for a day and reported | `sudo hostguard egress observe` |
| `enforce` | the same connections are refused (TCP reset, ICMP admin-prohibited) | `sudo hostguard egress enforce` |

`enforce` is refused until the table has observed for `EGRESS_OBSERVE_DAYS` (7) days; `--now`
switches anyway. Every admin is mailed when it is switched on. `egress observe` goes back at once.
`sudo hostguard egress status` lists what would be (or was) blocked, newest last.

```mermaid
flowchart TB
  out["new connection from the host<br/>(output hook)"] --> lo{loopback or<br/>established?}
  ctr["new connection from a container<br/>(forward hook, docker0 and br-*)"] --> lo
  lo -->|yes| ok[allowed]
  lo -->|no| al{address on<br/>the allowlist?}
  al -->|yes| ok
  al -->|no| any{port allowed to any<br/>address? EGRESS_ANY}
  any -->|yes| ok
  any -->|no| rec["recorded: would4 / wouldc4<br/>(destination, port, one day)"]
  rec --> m{mode}
  m -->|observe| ok
  m -->|enforce| no[refused]
  in["TCP SYN to a closed port<br/>(input hook)"] --> probe["probe4: source, port<br/>(15 minutes)"]
  probe --> scan["10 closed ports from one<br/>address in 10 min: HG-024"]
```

## The allowlist

Built from the server's own settings, resolved hourly (a name that stops resolving keeps its
previous addresses), and reloaded only when it changes:

- DNS: the resolvers in `/etc/resolv.conf` and systemd-resolved's upstream list;
- package mirrors: every host in `/etc/apt/sources.list*`;
- Docker Hub, GitHub (with ghcr.io), PyPI, Ubuntu and Debian services, snapcraft;
- the off-site store (`S3_ENDPOINT`, or the bucket's AWS endpoints), the mail server in
  `/etc/msmtprc`, the IMAP server when replies are on;
- host-guard's own sources (CISA, Ubuntu, OSV, NVD, EPSS, endoflife.date, AWS prices) and
  `EDGESHELL_URL`;
- the VPN: Tailscale's own packets (it marks them) and anything over `tailscale0` are always
  allowed, plus the control plane and the tailnet ranges 100.64.0.0/10 and fd7a:115c:a1e0::/48, so
  enforce cannot cut the admins' tailnet SSH;
- cloud metadata (169.254.169.254);
- `EGRESS_ALLOW`: host names, addresses and networks you add (the MQTT brokers, a DERP relay, a
  partner API), separated by spaces or commas;
- `EGRESS_ANY` (default `udp/123`, NTP): ports allowed to any address.

Container-to-container traffic on Docker's bridges is never touched. Run in observe for at least
a week, read `hostguard egress status`, add what is legitimate to `EGRESS_ALLOW`, then enforce.
CDN addresses change; observe mode shows when an allowed name moved.

## Port scans

Whenever the table is loaded (observe or enforce), a TCP connection attempt to a port nothing
listens on (from `ss`) is remembered for 15 minutes per source and port. Each run turns new probes
into one `port_probe` ledger event per source; rule HG-024 mails a scan once one address has tried
10 closed ports in 10 minutes. Nothing is dropped for this; fail2ban stays in charge of bans.

## Notes

- **Docker:** container traffic is filtered in host-guard's own table on the forward hook, ahead
  of Docker's filter rules, which is what the `DOCKER-USER` chain sees; host-guard's rules stay
  out of Docker's chains, so a Docker restart never flushes them.
- The older fixed block of mining-pool ports (`host-guard-firewall`, iptables) stays as it was.
- At boot `host-guard-firewall` runs `hostguard egress apply`, which reloads the table when
  `EGRESS` is on and does nothing while it is off.
- Needs the `nftables` package (`apt install nftables`; Ubuntu and Debian ship it).
- Uninstall, and a rollback to before 0.7, delete the table.
