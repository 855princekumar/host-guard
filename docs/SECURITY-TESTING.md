# Security testing with edge-redteam

host-guard is tested two ways:

1. **Its own red team** ([REDTEAM.md](REDTEAM.md), the `Red team` job in `ci.yml`): 79 real
   attacks on an isolated Docker network against a server installed from the built wheel. This
   is the main suite and it stays as it is.
2. **The ecosystem's shared red team**, [edge-redteam](https://github.com/855princekumar/edge-redteam)
   (workflow `redteam.yml`, pinned at v0.2.0): the same generic packs, ZAP rules and release audit
   gate every repository of the edge ecosystem runs, so results are comparable across them.

This page is about the second one. It adds no attack tool to the package: edge-redteam runs only
in CI and on disposable test machines.

## What is tested, and why

| Part | Against | Why |
|---|---|---|
| `web` pack (7 attacks) | the panel, `panel/hgpanel.py`, started on 127.0.0.1 with throwaway state ([ci/redteam/edge_panel.sh](../ci/redteam/edge_panel.sh)) | the panel is the only web surface host-guard ships: headers, cookie flags, CSRF, open redirect, path traversal, error pages, sign-in brute force |
| `ssh` pack (3 attacks) | the hardened test server host-guard's own red team builds ([ci/redteam/target.sh](../ci/redteam/target.sh), started by [ci/redteam/edge_target.sh](../ci/redteam/edge_target.sh)) | host-guard writes the sshd policy: weak key exchange (read live from the server's KEXINIT), password and root login (read from `sshd -T` of that server) |
| `host` pack (5 attacks) | the same server's files, copied out under a root prefix (`--host-root`) | its ids were ported from host-guard's red team (HOST-1, HOST-6, HOST-7, HOST-8, NET-2): extra UID 0, passwordless sudo, cron that downloads and runs a script, `/etc/ld.so.preload`, exposed database and admin ports |
| OWASP ZAP baseline | the panel's sign-in page, `/login` | edge-redteam's shared passive rules (`zap/baseline.conf`); host-guard's own red team also runs ZAP nightly |
| Release audit gate | `docs/audits/X.Y.Z.md` | the shared gate (`release-audit.yml`) checks the same rule as host-guard's own gate: the file exists and has the exact line `Open confirmed findings: 0`. Both must pass before PyPI |

The profiles that adapt the packs to host-guard: [ci/redteam.json](../ci/redteam.json) (panel)
and [ci/redteam-server.json](../ci/redteam-server.json) (server). Two files, because a profile may
only name attacks of the packs in its run, and the panel and the server are separate runs (a URL
and a host:port).

The panel's sign-in is a code mailed to an admin; there is no password. In these runs no mail
goes out: codes stay in the throwaway outbox.

## CI flow

```mermaid
flowchart TD
  pr["Pull request or push to main"] --> rt["redteam.yml"]
  rt --> pw["panel-web job:<br/>start hgpanel.py on 127.0.0.1:8650"]
  rt --> sv["server job:<br/>build the wheel, start the hardened<br/>server on its own Docker network"]
  rt --> zj["zap job:<br/>start hgpanel.py on 127.0.0.1:8650"]
  pw --> wp["web pack + ci/redteam.json"]
  sv --> sp["ssh and host packs + ci/redteam-server.json<br/>(sshd -T dump, copied /etc)"]
  zj --> zs["ZAP baseline, shared rules"]
  wp --> rep["report.md in the job summary,<br/>report.json as an artifact"]
  sp --> rep
  zs --> zr["fails on any FAIL rule"]
  rep --> ok{"any failed defense?"}
  ok -->|yes| block["CI fails, nothing merges"]
  ok -->|no| merge["mergeable (with ci.yml and CodeQL)"]

  tag["Tag vX.Y.Z"] --> rel["release.yml"]
  rel --> ci2["ci.yml (own red team included)"]
  rel --> rt2["redteam.yml"]
  rel --> g1["own gates: on main,<br/>VERSION = tag = changelog,<br/>docs/audits/X.Y.Z.md"]
  rel --> g2["edge-redteam audit gate:<br/>Open confirmed findings: 0"]
  ci2 --> build["build: the tested wheel"]
  rt2 --> build
  g1 --> build
  g2 --> build
  build --> pypi["Publish to PyPI"]
  g2 --> pypi
```

## Results of the local run

Run on 2026-12-28 with edge-redteam 0.2.0 before its v0.2.0 tag, against host-guard 0.8.0 (main
at a641198 plus this change), with the settings the workflow uses: the panel on 127.0.0.1, the
server built by `ci/redteam/edge_target.sh` from the wheel. The panel run used edge-redteam commit
40bae77; the server run used 4fba607, whose ssh and host probes and packs are the same as in
40bae77.

| Run | Stopped or detected | Known gap | Failed | Error | Skipped |
|---|---|---|---|---|---|
| Panel (`web`) | 6 | 0 | 0 | 1 (WEB-AUTH-LOCKOUT, below) | 0 |
| Server (`ssh`, `host`) | 8 | 0 | 0 | 0 | 0 |
| **Total** | **14** | **0** | **0** | **1** | **0** |

| ID | Expected | Result | Evidence | Reason (profile) |
|---|---|---|---|---|
| WEB-HEADERS | stopped | stopped | HTTP 200; all checked security headers present (CSP, nosniff, X-Frame-Options, Referrer-Policy) | |
| WEB-AUTH-LOCKOUT | stopped | error | every try was refused before a password check (403 each) | the probe cannot send the panel's form token; see the open finding below |
| WEB-COOKIE-FLAGS | stopped | stopped | 1 cookie (`hg_pre`), with HttpOnly, Secure and SameSite | |
| WEB-CSRF | stopped | stopped | the sign-in form is protected by a SameSite cookie (it also carries a form token, named `csrf`) | |
| WEB-OPEN-REDIRECT | stopped | stopped | HTTP 200; no off-site redirect through `next` | |
| WEB-PATH-TRAVERSAL | stopped | stopped | HTTP 200; no file contents disclosed | |
| WEB-VERBOSE-ERRORS | stopped | stopped | HTTP 200; no stack trace or framework internals | |
| SSH-WEAK-KEX | stopped | stopped | no weak key exchange offered (12 algorithms) | |
| SSH-PASSWORD-AUTH | stopped | stopped | `passwordauthentication no` | |
| SSH-ROOT-LOGIN | stopped | stopped | `permitrootlogin no` | |
| HOST-1 | stopped | stopped | root is the only UID 0 account | |
| HOST-6 | stopped | stopped | no NOPASSWD:ALL rule in sudoers.d | |
| HOST-7 | stopped | stopped | no cron job downloads and pipes to a shell | |
| HOST-8 | stopped | stopped | `/etc/ld.so.preload` is not set | |
| NET-2 | gap (pack default) | stopped | none of the checked database or admin ports answer | |

OWASP ZAP baseline of `/login`: 0 FAIL, 2 WARN, 65 PASS ([details](#zap-baseline)).

## Open findings

### WEB-AUTH-LOCKOUT: repeated bad sign-ins are never answered 423 or 429

**What the probe saw.** Eight POSTs of a wrong code to `/login/code` were each answered
`403 form expired, reload the page`. The panel has no password: the secret is a 6-digit code
mailed to an admin, and each sign-in form carries a token (the `hg_pre` cookie and the `csrf`
field) that the probe cannot send. So every try is refused before the code is checked, and
edge-redteam reports an error (could not judge), not a verdict. The profile keeps the result as
it is and prints the reason next to it in every report.

**What the panel does with the token** (checked by hand on the same run, with a client that
keeps the cookies and sends the form token like a browser): after a code request, wrong codes
were answered `401 That code is not valid` ten times, then
`401 Too many failed sign-ins. Try again later.` from the eleventh. A code also burns after 5
wrong tries, and one browser can ask for 3 codes per address in 10 minutes. host-guard's own red
team attacks this (code guessing, code flooding, in [REDTEAM.md](REDTEAM.md)).

**Why it is listed as open.** Guessing is limited, but the block is answered with the same 401
as a wrong code, so a client or monitor cannot tell a block from a wrong code by status, and the
pack's rule (423 or 429) is not met. Whether the panel should answer 429 when it blocks is the
maintainer's decision. Even with a 429, this probe would still see 403 until edge-redteam can
fetch a form token before posting.

## ZAP baseline

Run locally on 2026-12-28 with ZAP 2.17.1 (`ghcr.io/zaproxy/zaproxy:stable`) and edge-redteam's
shared rules (`zap/baseline.conf`), against the panel started by `ci/redteam/edge_panel.sh` in
a container, ZAP sharing its network so it reached 127.0.0.1:8650 exactly as in CI. 6 URLs:
**0 FAIL, 2 WARN, 1 IGNORE, 65 PASS** (exit 0).

| Rule | Level | Where | Note |
|---|---|---|---|
| 10112 Session Management Response Identified | WARN | `/`, `/login`, `/robots.txt`, `/sitemap.xml` | informational: ZAP saw the `hg_pre` cookie being set |
| 90004 Cross-Origin-Embedder-Policy header missing | WARN | the same 4 URLs | the panel sends COOP and CORP but not COEP; it embeds nothing cross-origin |
| 10049 Non-Storable Content | IGNORE | 4 URLs | ignored by the shared rules |

CI uses ZAP's GitHub action (edge-redteam's `zap-baseline.yml`), which picks its own ZAP image,
so its version can differ from this run's.

## Run it locally

Docker, Python 3.10 or later, and edge-redteam from its repository (it is not on PyPI):

```bash
python3 -m venv /tmp/er && /tmp/er/bin/pip install "git+https://github.com/855princekumar/edge-redteam@v0.2.0" build==1.3.0

# the panel and the web pack
bash ci/redteam/edge_panel.sh 8650
/tmp/er/bin/edge-redteam run web --target http://127.0.0.1:8650 --profile ci/redteam.json --out redteam-report/panel

# the hardened server and the ssh and host packs (Linux: the runner reaches the container address)
/tmp/er/bin/python ci/build_dist.py
bash ci/redteam/edge_target.sh
/tmp/er/bin/edge-redteam run ssh host --target 172.31.181.10:22 --profile ci/redteam-server.json \
  --ssh-config redteam-target/sshd.conf --host-root redteam-target/root --out redteam-report/server
bash ci/redteam/edge_target.sh stop

# the ZAP baseline of the panel, with edge-redteam's shared rules
docker run --rm --network host -v "$PWD:/zap/wrk" ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://127.0.0.1:8650/login -c baseline.conf -I
```

On Docker Desktop (Windows, macOS) the container address is not reachable from the host: run
edge-redteam in a container on the `hg-edge-redteam` network instead. For ZAP, start the panel
in a container (`bash ci/redteam/edge_panel.sh 8650` inside `python:3.12-slim`) and run ZAP with
`--network container:<that container>`, so it reaches 127.0.0.1:8650 without changing the
panel's bind address.
