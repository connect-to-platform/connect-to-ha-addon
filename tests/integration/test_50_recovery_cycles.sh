#!/usr/bin/env bash
# Fase 6: minimaal 50 opeenvolgende herstelcycli, echte kernel-WireGuard.
# Zelfde opzet als test_real_wireguard_recovery.sh, maar herhaald en met
# gemeten hersteltijden (voor Fase 7: gemiddelde/p95/slechtste geval).
#
# Scope, eerlijk: amd64, geen Supervisor/Docker/HAOS, alleen de kernmechaniek
# (wg_up/wg_down/handshake_age-aanpak uit connect_to.py) tegen echte kernel-
# WireGuard, in geïsoleerde netwerk-namespaces op deze host.
set -euo pipefail

CYCLES="${1:-50}"
NS_CLIENT=ctclient-stab
NS_SERVER=ctserver-stab
VETH_C=vethc-stab
VETH_S=veths-stab
SRV_IP=192.168.51.1
CLI_IP=192.168.51.2
WG_SRV_IP=10.78.0.1
WG_CLI_IP=10.78.0.2
PORT=51821
RESULTS=/tmp/ct-recovery-times.txt
: > "$RESULTS"

cleanup() {
  ip netns del "$NS_CLIENT" 2>/dev/null || true
  ip netns del "$NS_SERVER" 2>/dev/null || true
}
trap cleanup EXIT
cleanup

ip netns add "$NS_SERVER"
ip netns add "$NS_CLIENT"
ip link add "$VETH_S" netns "$NS_SERVER" type veth peer name "$VETH_C" netns "$NS_CLIENT"
ip -n "$NS_SERVER" addr add "$SRV_IP/24" dev "$VETH_S"
ip -n "$NS_SERVER" link set "$VETH_S" up
ip -n "$NS_SERVER" link set lo up
ip -n "$NS_CLIENT" addr add "$CLI_IP/24" dev "$VETH_C"
ip -n "$NS_CLIENT" link set "$VETH_C" up
ip -n "$NS_CLIENT" link set lo up

SRV_PRIV=$(ip netns exec "$NS_SERVER" wg genkey)
SRV_PUB=$(echo "$SRV_PRIV" | wg pubkey)
CLI_PRIV=$(ip netns exec "$NS_CLIENT" wg genkey)
CLI_PUB=$(echo "$CLI_PRIV" | wg pubkey)

ip netns exec "$NS_SERVER" ip link add wg0 type wireguard
ip netns exec "$NS_SERVER" bash -c "cat >/tmp/wg-srv-stab.conf <<EOF
[Interface]
PrivateKey=$SRV_PRIV
ListenPort=$PORT

[Peer]
PublicKey=$CLI_PUB
AllowedIPs=$WG_CLI_IP/32
EOF"
ip netns exec "$NS_SERVER" wg setconf wg0 /tmp/wg-srv-stab.conf
ip netns exec "$NS_SERVER" ip address add "$WG_SRV_IP/24" dev wg0
ip netns exec "$NS_SERVER" ip link set wg0 up

ip netns exec "$NS_CLIENT" bash -c "cat >/tmp/wg-cli-stab.conf <<EOF
[Interface]
PrivateKey=$CLI_PRIV

[Peer]
PublicKey=$SRV_PUB
Endpoint=$SRV_IP:$PORT
AllowedIPs=$WG_SRV_IP/32
PersistentKeepalive=25
EOF"

bring_up_client() {
  ip netns exec "$NS_CLIENT" ip link add wg0 type wireguard
  ip netns exec "$NS_CLIENT" wg setconf wg0 /tmp/wg-cli-stab.conf
  ip netns exec "$NS_CLIENT" ip address replace "$WG_CLI_IP/32" dev wg0
  ip netns exec "$NS_CLIENT" ip link set wg0 mtu 1420 up
  ip netns exec "$NS_CLIENT" ip route replace "$WG_SRV_IP/32" dev wg0
}

wait_fresh_handshake() {
  local deadline=$1 start now ts age
  start=$(date +%s.%N)
  deadline_t=$(date -d "+$deadline seconds" +%s 2>/dev/null || echo 0)
  for i in $(seq 1 100); do
    ts=$(ip netns exec "$NS_CLIENT" wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}')
    if [ -n "$ts" ] && [ "$ts" != "0" ]; then
      age=$(( $(date +%s) - ts ))
      if [ "$age" -lt 4 ]; then
        now=$(date +%s.%N)
        echo "$now $start" | awk '{printf "%.2f", $1-$2}'
        return 0
      fi
    fi
    ip netns exec "$NS_CLIENT" ping -c1 -W1 "$WG_SRV_IP" >/dev/null 2>&1 || true
    sleep 0.3
  done
  echo "-1"
  return 1
}

bring_up_client
t=$(wait_fresh_handshake 15) || { echo "FAIL: initiele handshake mislukt"; exit 1; }
echo "initiele handshake: ${t}s"

fail_count=0
for n in $(seq 1 "$CYCLES"); do
  ip netns exec "$NS_CLIENT" ip link set "$VETH_C" down
  sleep 0.5
  ip netns exec "$NS_CLIENT" ip link del wg0 2>/dev/null || true
  ip netns exec "$NS_CLIENT" ip link set "$VETH_C" up

  t0=$(date +%s.%N)
  bring_up_client
  elapsed=""
  for i in $(seq 1 60); do
    ts=$(ip netns exec "$NS_CLIENT" wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}')
    if [ -n "$ts" ] && [ "$ts" != "0" ]; then
      age=$(( $(date +%s) - ts ))
      if [ "$age" -lt 4 ]; then
        t1=$(date +%s.%N)
        elapsed=$(echo "$t1 $t0" | awk '{printf "%.2f", $1-$2}')
        break
      fi
    fi
    ip netns exec "$NS_CLIENT" ping -c1 -W1 "$WG_SRV_IP" >/dev/null 2>&1 || true
    sleep 0.3
  done

  if [ -z "$elapsed" ]; then
    echo "cyclus $n: FAIL (geen handshake binnen 18s)"
    fail_count=$((fail_count + 1))
  else
    echo "cyclus $n: hersteld in ${elapsed}s"
    echo "$elapsed" >> "$RESULTS"
  fi
done

echo "== samenvatting =="
echo "cycli: $CYCLES, mislukt: $fail_count"
if [ -s "$RESULTS" ]; then
  python3 - "$RESULTS" <<'PYEOF'
import sys, statistics as st
vals = [float(x) for x in open(sys.argv[1])]
vals.sort()
def pct(p):
    idx = min(len(vals) - 1, int(len(vals) * p))
    return vals[idx]
print(f"n={len(vals)} gemiddelde={st.mean(vals):.2f}s p95={pct(0.95):.2f}s max={max(vals):.2f}s min={min(vals):.2f}s")
PYEOF
fi
if [ "$fail_count" -eq 0 ]; then echo "RESULT: OK"; else echo "RESULT: FAILURES"; fi
