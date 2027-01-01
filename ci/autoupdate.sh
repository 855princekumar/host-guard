#!/usr/bin/env bash
# host-guard update, end to end on a clean Ubuntu or Debian, from the built pip package:
#   A. against the real PyPI and GitHub: list, check, go back to real older releases (verified:
#      provenance, GitHub release, hash, RECORD, pre-flight), pinned, forward again, then
#      "rollback --to" the version under test, restored exactly.
#   B. against ci/fake_index.py (made-up newer versions): the manager moves forward through pipx
#      and finishes the update; an unhealthy release is rolled back at once and skipped; a file
#      that does not match PyPI's hash and a version without a GitHub release are refused with
#      nothing changed; automatic updates obey off, pin and delay, and skip the bad version.
# Run: docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist:/dist:ro" ubuntu:24.04 bash /src/ci/autoupdate.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq sudo iptables procps openssh-server python3 pipx ca-certificates >/dev/null 2>&1
# no systemd in the container: a timer "runs" while its unit file is installed, everything else succeeds
printf '#!/bin/sh\nif [ "$1" = is-active ]; then for u; do case "$u" in *.timer) [ -f "/etc/systemd/system/$u" ] || exit 3;; esac; done; fi\nexit 0\n' > /usr/local/bin/systemctl
chmod +x /usr/local/bin/systemctl
mkdir -p /run/sshd
useradd -m -s /bin/bash ops
export PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin
pipx install /dist/host_guard-*.whl >/dev/null
V=$(host-guard version)
IFS=. read -r MAJ MIN PAT <<< "$V"
N() { echo "$MAJ.$MIN.$((PAT + $1))"; }
unset SUDO_USER
ok() { printf '  ok: %s\n' "$*"; }
die() { printf 'AUTOUPDATE FAILED: %s\n' "$*"; exit 1; }
ver() { python3 -c 'import json; print(json.load(open("/opt/host-guard/state.json"))["version"])'; }
st() { python3 -c "import json; s=json.load(open('/opt/host-guard/state.json')); print(s$1)"; }
policy() { grep -q "^AllowUsers ops$" /etc/ssh/sshd_config.d/01-host-guard.conf && sshd -t; }

echo "--- install $V"
printf 'abcdefghijklmnop\n' > /root/pw
host-guard install --mail-to a@gmail.com --profile examples/profiles/plain-vps.conf --login-user ops \
  --smtp-file /root/pw --web-logs /var/log/nginx --with-panel > /root/log0 2>&1 || { cat /root/log0; die install; }
[ "$(ver)" = "$V" ] || die "installed version"
grep -q 'automatic updates: on, 24 h after a release plus' <(host-guard status 2>&1) || die "status shows auto-update"
[ -f /etc/systemd/system/host-guard-update.timer ] || die "update timer installed"
ok "installed, update timer in place, auto-update on by default"

echo "--- A. the real PyPI and GitHub"
ALL=$(host-guard update list 2>/root/logA | awk 'NR>1 && $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ {print $1}' | sort -V) \
  || { cat /root/logA; die "update list"; }
NEWEST=$(printf '%s\n' $ALL | tail -1)
# the two newest releases BELOW the installed version, so going back always goes back (a branch
# cut right after a release has the same version as the newest one on PyPI)
BELOW=$(for x in $ALL; do
  if [ "$x" != "$V" ] && [ "$(printf '%s\n%s\n' "$x" "$V" | sort -V | head -1)" = "$x" ]; then echo "$x"; fi
done)
OLDV=$(printf '%s\n' $BELOW | tail -1)
PREV=$(printf '%s\n' $BELOW | tail -2 | head -1)
[ -n "$OLDV" ] && [ -n "$PREV" ] && [ "$OLDV" != "$PREV" ] || die "two published releases below $V to go back to ($OLDV, $PREV)"
host-guard update check > /root/logA1 2>&1 || { cat /root/logA1; die "update check"; }
grep -q "newest on PyPI: $NEWEST" /root/logA1 || { cat /root/logA1; die "check names the newest"; }
ok "list and check: published $PREV and $OLDV seen"

host-guard update apply "$OLDV" --yes > /root/logA2 2>&1 || { cat /root/logA2; die "back to $OLDV"; }
grep -q "verified: provenance from 855princekumar/host-guard (release.yml), the same SHA-256 on PyPI and on the GitHub release v$OLDV" /root/logA2 \
  || { cat /root/logA2; die "verification line"; }
[ "$(ver)" = "$OLDV" ] && [ "$(st "['pinned']")" = "$OLDV" ] || die "at $OLDV and pinned"
policy || die "SSH policy after going back to $OLDV"
ok "went back to the real $OLDV (verified), pinned"

host-guard update apply "$PREV" --yes > /root/logA3 2>&1 || { cat /root/logA3; die "back to $PREV"; }
[ "$(ver)" = "$PREV" ] || die "at $PREV"
host-guard update run > /root/logA4 2>&1 || { cat /root/logA4; die "run while pinned"; }
grep -q "pinned to $PREV" /root/logA4 && [ "$(ver)" = "$PREV" ] || die "pinned run changed something"
ok "went back further to $PREV; the daily run leaves a pinned version alone"

host-guard update apply "$OLDV" --yes > /root/logA5 2>&1 || { cat /root/logA5; die "forward to $OLDV"; }
[ "$(ver)" = "$OLDV" ] && policy || die "forward at $OLDV"
host-guard update apply "$PREV" --yes > /root/logA5b 2>&1 || { cat /root/logA5b; die "back to $PREV again"; }
grep -q 'restoring it exactly' /root/logA5b && [ "$(ver)" = "$PREV" ] || { cat /root/logA5b; die "$PREV restored from the record"; }
host-guard rollback --to "$V" --yes > /root/logA6 2>&1 || { cat /root/logA6; die "rollback --to $V"; }
[ "$(ver)" = "$V" ] && policy || die "back at $V"
host-guard update unpin >/dev/null
ok "forward to $OLDV, back to $PREV restored exactly from the record, then rollback --to $V"

echo "--- B. made-up newer versions (ci/fake_index.py)"
python3 /src/ci/fake_index.py build /dist/host_guard-"$V"-py3-none-any.whl /root/index > /root/logB0
python3 /src/ci/fake_index.py serve /root/index 8765 & SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
python3 /src/ci/fake_index.py expose /root/index "$V" "$(N 100)" "$(N 101)" "$(N 102)" "$(N 103)"
sleep 1
export HG_PYPI_URL=http://127.0.0.1:8765 HG_GITHUB_API=http://127.0.0.1:8765 HG_TEST_INDEX=1
snapsys() { find /etc/ssh/sshd_config.d /etc/sysctl.d /etc/systemd/system /usr/local/sbin -type f -exec sha256sum {} + | sort > "$1"; }

snapsys /root/b-before
if host-guard update apply --yes > /root/logB1 2>&1; then die "newest without a GitHub release went through"; fi
grep -q "no published GitHub release\|HTTP 404" /root/logB1 || { cat /root/logB1; die "GitHub refusal message"; }
if host-guard update apply "$(N 102)" --yes > /root/logB2 2>&1; then die "a file with the wrong hash went through"; fi
grep -q 'does not match the SHA-256' /root/logB2 || { cat /root/logB2; die "hash refusal message"; }
snapsys /root/b-after
diff /root/b-before /root/b-after >/dev/null && [ "$(ver)" = "$V" ] || die "a refused update changed files"
ok "no GitHub release, and a wrong hash: refused, nothing changed"

host-guard update apply "$(N 100)" --yes > /root/logB3 2>&1 || { cat /root/logB3; die "update to $(N 100)"; }
grep -q 'the manager moves to' /root/logB3 || { cat /root/logB3; die "manager moved forward through pipx"; }
[ "$(ver)" = "$(N 100)" ] && [ "$(host-guard version)" = "$(N 100)" ] || die "installed and manager at $(N 100)"
grep -q "fake release $(N 100)" /etc/sysctl.d/99-host-guard.conf || die "the new files are in place"
policy || die "SSH policy after the update"
ok "updated to $(N 100): manager moved first, new manager finished, healthy"

if host-guard update apply "$(N 101)" --yes > /root/logB4 2>&1; then die "an unhealthy release stayed"; fi
grep -q 'health check failed' /root/logB4 || { cat /root/logB4; die "health message"; }
[ "$(ver)" = "$(N 100)" ] || die "not rolled back to $(N 100)"
grep -q "fake release $(N 100)" /etc/sysctl.d/99-host-guard.conf || die "files of $(N 100) not restored"
[ "$(st "['bad_versions']['$(N 101)']['why'][:6]")" = "health" ] || die "unhealthy version not marked"
ok "unhealthy $(N 101): rolled back at once to $(N 100), marked bad"

python3 /src/ci/fake_index.py expose /root/index "$V" "$(N 100)" "$(N 101)" "$(N 104)"
host-guard update auto off >/dev/null
host-guard update run > /root/logB5 2>&1 || { cat /root/logB5; die "run while off"; }
grep -q 'automatic updates are off' /root/logB5 && [ "$(ver)" = "$(N 100)" ] || die "off was not obeyed"
host-guard update auto on >/dev/null
host-guard update run > /root/logB6 2>&1 || { cat /root/logB6; die "run with the delay"; }
[ "$(ver)" = "$(N 100)" ] || die "the 24 h delay was not obeyed"
host-guard update auto on --delay-hours 0 >/dev/null
host-guard update run > /root/logB7 2>&1 || { cat /root/logB7; die "automatic update"; }
[ "$(ver)" = "$(N 104)" ] || { cat /root/logB7; die "automatic update to $(N 104)"; }
policy || die "SSH policy after the automatic update"
ok "automatic: off obeyed, delay obeyed, then $(N 104) installed with $(N 101) skipped"

host-guard update apply "$V" --yes > /root/logB8 2>&1 || { cat /root/logB8; die "back to $V"; }
[ "$(ver)" = "$V" ] && [ "$(st "['pinned']")" = "$V" ] && policy || die "back at $V, pinned"
ok "chose $V again: restored exactly, pinned"
echo "autoupdate ok"
