#!/bin/sh
# host-guard: outbound connections to common crypto-mining pool ports are refused,
# from the host and from containers. Idempotent; run at boot after Docker.
PORTS=3333,4444,5555,7777,14433,14444,45560,45700
for chain in OUTPUT DOCKER-USER; do
  iptables -C "$chain" -p tcp -m multiport --dports $PORTS -m comment --comment host-guard-egress -j REJECT 2>/dev/null \
    || iptables -I "$chain" -p tcp -m multiport --dports $PORTS -m comment --comment host-guard-egress -j REJECT 2>/dev/null || true
done
# 0.7: host-guard's own nftables table for outbound blocking and port-scan counting, when
# EGRESS=observe or enforce in guard.conf (nothing happens while it is off)
[ -x /usr/local/sbin/hostguard ] && /usr/local/sbin/hostguard egress apply >/dev/null 2>&1 || true
