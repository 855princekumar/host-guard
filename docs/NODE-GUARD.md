# The node guard (0.8)

host-guard's envelope reaches the edge nodes. Each Raspberry Pi-class (aarch64) Linux node runs a
small watcher, installed and updated as an EdgeShell app, that reports what changed on it to the
hub (host-guard on the central server) and takes one kind of order only: a quarantine or its
release, signed by the hub. Off until an admin switches it on: `NODE_GUARD=0`, `NODE_QUARANTINE=0`.

The full design, with what EdgeShell has to do, is in [ENVELOPE.md](ENVELOPE.md#08-in-detail-the-node-guard).

```mermaid
flowchart LR
  subgraph node["Edge node (es-node-guard, no root)"]
    C["checks every 5 min<br/>SSH, accounts, sudoers, ports,<br/>/tmp programs, miners, files"] --> O["outbox: signed reports<br/>(the node's own Ed25519 key)"]
    I["inbox: signed actions"] --> V{"hub key pinned,<br/>this node, fresh,<br/>nonce unseen, end time"}
    V -->|yes| Q["nftables quarantine:<br/>VPN and heartbeat only,<br/>ends by itself"]
    V -->|no| R["action_refused, reported"]
  end
  subgraph es["EdgeShell (uid 10001)"]
    X["carries files both ways<br/>over its SSH connection"]
  end
  subgraph hub["host-guard hub (root)"]
    H["node inbox: strict read,<br/>key pinned, signature,<br/>sequence, age"] --> L[(ledger)]
    L --> RU["rules HG-031 to HG-040"] --> M["mail every admin,<br/>with the quarantine command"]
    A["admin: hostguard nodes quarantine"] --> S["action signed with the<br/>hub's key (NODE_QUARANTINE=1)"]
  end
  O --> X --> H
  S --> X --> I
```

## On the hub

```bash
sudo hostguard nodes on                 # NODE_GUARD=1, the inbox (0700, EdgeShell's uid), the hub's signing key; prints its public key
sudo hostguard nodes package /root/ng   # the node app folder with this hub's public key (a new folder)
#   then, with EdgeShell's tool: esapp pack /root/ng   (gives node-guard-0.8.0.esapp)
sudo hostguard nodes list               # every node: fingerprint, label, EdgeShell id, trusted, last report, quarantine
sudo hostguard nodes trust KEY          # with NODE_TRUST=manual, or a node refused as a second key
sudo hostguard nodes forget KEY         # its old reports are never taken back
# with NODE_QUARANTINE=1 in guard.conf:
sudo hostguard nodes quarantine KEY --hours 4 --reason "miner from /tmp"   # at most 7 days; it ends by itself
sudo hostguard nodes release KEY
```

| Setting | Default | |
|---|---|---|
| `NODE_GUARD` | `0` | `1`: read the nodes' reports (`hostguard nodes on` sets it) |
| `NODE_INBOX`, `NODE_ACTIONS` | `/var/lib/host-guard-nodes/inbox`, `.../actions` | where EdgeShell leaves reports and picks up actions |
| `NODE_TRUST` | `first` | `first`: a node's first key is pinned (at most 20 new nodes an hour, only with its EdgeShell id); `manual`: wait for `hostguard nodes trust` |
| `NODE_QUARANTINE` | `0` | `1`: an admin on the console may send a quarantine |
| `NODE_SIGNING_KEY` | in `.env` only | the hub's Ed25519 private key; only its public key leaves the server |

## On a node

The app (`node/` here) runs as `es-node-guard` in esapp's sandbox with `net_admin` (for the
quarantine table) and the `nftables` package. Its environment (the app's manifest):

| Variable | Default | |
|---|---|---|
| `NODE_EVERY_S` | `300` | seconds between checks |
| `VPN_IFACE` | `tailscale0` | the management VPN's interface, kept open in a quarantine |
| `VPN_ALLOW` | empty | the hub's and admins' tailnet addresses; set, only they are reachable over the VPN in a quarantine (empty: every tailnet peer) |
| `HEARTBEAT_HOSTS` | empty | `host:port` of the heartbeat brokers, kept reachable in a quarantine |

`APP_DATA/status.json` says what it last did, the fingerprint of the hub key it pinned (compare it
with `sudo hostguard nodes pubkey` on the hub) and whether it is quarantined. Root on the node can
always end a quarantine: `sudo nft delete table inet node_guard`.

## What it watches

| Finding | Rule | Level |
|---|---|---|
| `ssh_drift`: PermitRootLogin, PasswordAuthentication and other key SSH settings changed | HG-031 | Moderate |
| `user_new`: a new account that can log in | HG-032 | Moderate |
| `user_root`, `sudoers`: a second UID 0 account, a sudoers change | HG-033 | Critical |
| `port_new`: a new listening port | HG-034 | Low |
| `exec_tmp`, `miner`, `kthread_name`: a program from a temporary folder, a miner, a fake kernel thread | HG-035 | Critical |
| `file_change`: passwd, group, crontab, cron.d, systemd units, ld.so.preload, sshd_config | HG-036 | Low |
| the same finding on three nodes in an hour | HG-037 | Critical |
| `report_refused` at the hub: forged, replayed, too old, an unknown or moved key | HG-038 | Moderate |
| `action_refused` on a node: not the hub's key, replayed, stale, not a fixed action | HG-039 | Critical |
| a finding, then an account change on the same node | HG-040 | Critical |

The first run is the baseline; every finding is reported once. The node guard has no root: files
only root may read (sudoers) are watched by their size, times and inode, and programs by their
command line and name.

## Limits

- EdgeShell deploys the app's code. It is trusted for that, as for every app; the hub key pin stops
  it from changing which hub a node obeys once installed, and the signature stops anyone who can
  only write the inbox.
- Python 3.7+ and nftables with `meta time` (Raspberry Pi OS 11 and later, Debian 11 and later).
- The quarantine keeps Tailscale working through its own packet mark; a node in Tailscale's
  userspace-networking mode, or using an exit node, needs `VPN_ALLOW` and no exit node.
