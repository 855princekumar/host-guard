# The ledger (0.7)

Every event from every source becomes one JSON line in `/var/lib/host-guard/ledger/YYYY-MM-DD.jsonl`
(UTC days, mode 0600 in a 0700 folder): EdgeShell's [security events](EVENTS.md), sshd sign-ins,
fail2ban bans, refused nginx requests, MQTT broker sign-in failures, the [behaviour checks](EDR.md),
what [outbound blocking](EGRESS.md) saw, the [rule matches](RULES.md), and host-guard's own mails
and mode changes.

It is on when `LEDGER=1`, or by itself when `EVENTS`, `RULES` or `EDR` is on or `EGRESS` is not
`off`. Local files are kept `LEDGER_KEEP_DAYS` (90) days.

## The chain

Each line carries `prev`, the SHA-256 of the line before it (the first line of a day carries the
hash of the last line of the day before), and `seq`, its number in the day. Changing, removing or
adding a line breaks the chain from that point on.

```mermaid
flowchart LR
  a["line 1<br/>prev = last of yesterday"] --> b["line 2<br/>prev = sha256(line 1)"] --> c["line 3<br/>prev = sha256(line 2)"] --> d["..."] --> z["line n"]
  z --> seal["seal: sha256(line n), n lines"]
  seal --> mail["daily report mail<br/>(a copy outside the server)"]
  seal --> s3[("object storage<br/>ledger/DAY.jsonl")]
```

The chain alone cannot show that the last lines were cut off. That is what the seal is for: at the
first run after midnight UTC every earlier day is sealed (its final hash and line count go into
`seals.json` and into the next daily report mail) and the day is copied to the off-site store
under the backup prefix (`S3_PREFIX` + `ledger/DAY.jsonl`, with the backup's own credentials and
SHA-256 checksum). Put a write-once (object lock) rule on that prefix and an intruder with root on
the server can change neither the copy nor the mail that is already in the admins' inboxes.

## Commands

```bash
sudo hostguard ledger status            # days kept, seals, off-site copies
sudo hostguard ledger verify            # every day kept
sudo hostguard ledger verify 2026-12-27 # one day: exit 0 when whole, 1 when broken
sudo hostguard ledger seal              # seal finished days now (the envelope job does it after midnight)
```

`verify` checks, for each line: that it is JSON, that `prev` is the hash of the line before (for
line 1 the end of the previous day kept), and that `seq` counts up by one. Then, if the day is
sealed, that it ends with the sealed hash and line count. A sealed day whose file is gone before
its `LEDGER_KEEP_DAYS` are up is reported as broken too. It names the first line that is wrong:

```text
BROKEN 2026-12-27 line 4: the chain is broken (its hash of line 3 does not match: a line was changed, removed or added)
```

A broken day found while sealing is mailed as P1 Critical.

## What a line looks like

```json
{"at":1766830000.123,"ip":"198.51.100.7","kind":"login_fail","logged":1766830001.004,"method":"password","prev":"9f2c...","seq":41,"src":"edgeshell","user":"0123456789abcdef0123456789abcdef"}
```

Values are cut to 300 characters and lose control characters, so one line is always one record.
No secret and no plain user name of EdgeShell is ever written (EdgeShell sends keyed hashes).
