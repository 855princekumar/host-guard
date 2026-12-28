#!/usr/bin/env bash
# A disposable host-guard server for edge-redteam's host and ssh packs
# (.github/workflows/redteam.yml). It is the same hardened target host-guard's own red team
# attacks (ci/redteam/target.sh: Ubuntu 24.04, host-guard installed from the built wheel by its
# version manager, sshd, nginx, fail2ban, the firewall), on its own Docker network with a fixed
# address, so the runner reaches it directly. Nothing is published on the runner's ports.
#
#   bash ci/redteam/edge_target.sh          start it; write redteam-target/sshd.conf (sshd -T)
#                                           and redteam-target/root/ (the files the host pack reads)
#   bash ci/redteam/edge_target.sh stop     remove the containers, the network and the volumes
#
# Needs the built wheel in dist/ (python3 ci/build_dist.py). Then, for example:
#   edge-redteam run ssh host --target 172.31.181.10:22 --profile ci/redteam.json \
#     --ssh-config redteam-target/sshd.conf --host-root redteam-target/root
set -euo pipefail
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
OUT="${OUT:-$REPO/redteam-target}"
DIST="${DIST:-$REPO/dist}"
IMG=ubuntu:24.04
FLOCI=floci/floci@sha256:a0fbf944d7f338cc0856f1ef83831ea749ff2be71956eb7a7fce08fc21458e19
NET=hg-edge-redteam
SUBNET="${SUBNET:-172.31.181.0/24}"
TARGET_IP="${TARGET_IP:-172.31.181.10}"

cleanup() {
  for c in hger-target hger-floci; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker volume rm hger-keys >/dev/null 2>&1 || true
}
if [ "${1:-start}" = stop ]; then cleanup; exit 0; fi
ls "$DIST"/host_guard-*.whl >/dev/null 2>&1 || { echo "no wheel in $DIST: python3 ci/build_dist.py first"; exit 1; }
cleanup
mkdir -p "$OUT"

docker network create --subnet "$SUBNET" "$NET" >/dev/null
docker volume create hger-keys >/dev/null
# target.sh installs these keys for its test users (ops is the one allowed SSH user)
docker run --rm -v hger-keys:/keys "$IMG" bash -c 'apt-get -qq update >/dev/null && apt-get -qq install -y openssh-client >/dev/null 2>&1
  for k in ops intruder root; do ssh-keygen -q -t ed25519 -N "" -C "$k@redteam" -f /keys/$k; done; chmod 644 /keys/*'
docker run -d --name hger-floci --network "$NET" --network-alias floci "$FLOCI" >/dev/null
docker run -d --init --name hger-target --hostname target --network "$NET" --ip "$TARGET_IP" \
  --cap-add NET_ADMIN --cap-add NET_RAW -v "$REPO:/src:ro" -v "$DIST:/dist:ro" -v hger-keys:/keys:ro "$IMG" sleep infinity >/dev/null
echo "==> target: host-guard installed from the built wheel (ci/redteam/target.sh)"
if ! docker exec hger-target bash /src/ci/redteam/target.sh > "$OUT/target-setup.log" 2>&1; then
  tail -40 "$OUT/target-setup.log"; echo "TARGET SETUP FAILED"; exit 1
fi

# The ssh pack judges password and root login from the effective sshd config, as sshd sees it
docker exec hger-target sshd -T > "$OUT/sshd.conf"
# The host pack reads these files under a root prefix: copy them out of the hardened target
rm -rf "${OUT:?}/root" && mkdir -p "$OUT/root"
docker exec hger-target bash -c 'cd / && tar -cf - etc/passwd etc/sudoers.d etc/cron.d $(test -e etc/ld.so.preload && echo etc/ld.so.preload)' \
  | tar -xf - -C "$OUT/root"
test -s "$OUT/root/etc/passwd"
echo "target ready at $TARGET_IP (sshd config: $OUT/sshd.conf, host root: $OUT/root)"
