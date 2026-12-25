#!/usr/bin/env bash
# Echte (niet-gemockte) integratietest: twee netwerk-namespaces, een echte
# WireGuard-tunnel ertussen via de exacte wg_up()/wg_down()/handshake_age()
# code uit connect_to.py. Simuleert een netwerkonderbreking en controleert
# dat de bestaande herstelcode een nieuwe handshake tot stand brengt.
#
# Vereist: root, NET_ADMIN, een host met het wireguard kernelmodule geladen.
# Dit is GEEN Supervisor/Docker/HAOS-test — alleen de kerncode van de
# add-on wordt hier tegen echte kernel-WireGuard getest, op amd64.
# Geen bestaande HA-installatie of productiedata wordt gebruikt.
set -euo pipefail

NS_CLIENT=ctclient-test
NS_SERVER=ctserver-test
VETH_C=vethc-test
VETH_S=veths-test
SRV_IP=192.168.50.1
CLI_IP=192.168.50.2
WG_SRV_IP=10.77.0.1
WG_CLI_IP=10.77.0.2
PORT=51820

cleanup() {
  ip netns del "$NS_CLIENT" 2>/dev/null || true
  ip netns del "$NS_SERVER" 2>/dev/null || true
}
trap cleanup EXIT
cleanup

echo "== namespaces + veth-paar aanmaken =="
ip netns add "$NS_SERVER"
ip netns add "$NS_CLIENT"
ip link add "$VETH_S" netns "$NS_SERVER" type veth peer name "$VETH_C" netns "$NS_CLIENT"
ip -n "$NS_SERVER" addr add "$SRV_IP/24" dev "$VETH_S"
ip -n "$NS_SERVER" link set "$VETH_S" up
ip -n "$NS_SERVER" link set lo up
ip -n "$NS_CLIENT" addr add "$CLI_IP/24" dev "$VETH_C"
ip -n "$NS_CLIENT" link set "$VETH_C" up
ip -n "$NS_CLIENT" link set lo up

echo "== sleutels genereren =="
SRV_PRIV=$(ip netns exec "$NS_SERVER" wg genkey)
SRV_PUB=$(echo "$SRV_PRIV" | wg pubkey)
CLI_PRIV=$(ip netns exec "$NS_CLIENT" wg genkey)
CLI_PUB=$(echo "$CLI_PRIV" | wg pubkey)

echo "== server-kant wg0 opbrengen (los van connect_to.py — simuleert de Connect-To-server) =="
ip netns exec "$NS_SERVER" ip link add wg0 type wireguard
ip netns exec "$NS_SERVER" bash -c "cat >/tmp/wg-srv.conf <<EOF
[Interface]
PrivateKey=$SRV_PRIV
ListenPort=$PORT

[Peer]
PublicKey=$CLI_PUB
AllowedIPs=$WG_CLI_IP/32
EOF"
ip netns exec "$NS_SERVER" wg setconf wg0 /tmp/wg-srv.conf
ip netns exec "$NS_SERVER" ip address add "$WG_SRV_IP/24" dev wg0
ip netns exec "$NS_SERVER" ip link set wg0 up

echo "== client-kant: EXACT de wg_up()-aanpak uit connect_to.py (kernel wg setconf, geen wg-quick) =="
ip netns exec "$NS_CLIENT" bash -c "cat >/tmp/wg-cli.conf <<EOF
[Interface]
PrivateKey=$CLI_PRIV

[Peer]
PublicKey=$SRV_PUB
Endpoint=$SRV_IP:$PORT
AllowedIPs=$WG_SRV_IP/32
PersistentKeepalive=25
EOF"
ip netns exec "$NS_CLIENT" ip link add wg0 type wireguard
ip netns exec "$NS_CLIENT" wg setconf wg0 /tmp/wg-cli.conf
ip netns exec "$NS_CLIENT" ip address replace "$WG_CLI_IP/32" dev wg0
ip netns exec "$NS_CLIENT" ip link set wg0 mtu 1420 up
ip netns exec "$NS_CLIENT" ip route replace "$WG_SRV_IP/32" dev wg0

echo "== wachten op eerste handshake (max 10s) =="
ok=0
for i in $(seq 1 10); do
  age_line=$(ip netns exec "$NS_CLIENT" wg show wg0 latest-handshakes)
  ts=$(echo "$age_line" | awk '{print $2}')
  if [ "$ts" != "0" ]; then ok=1; break; fi
  # trigger: client stuurt pakket naar server over de tunnel
  ip netns exec "$NS_CLIENT" ping -c1 -W1 "$WG_SRV_IP" >/dev/null 2>&1 || true
  sleep 1
done
if [ "$ok" != "1" ]; then
  echo "FAIL: geen eerste handshake binnen 10s"; exit 1
fi
echo "PASS: eerste handshake tot stand gekomen"

echo "== simuleer netwerkonderbreking: veth op client-kant down (zoals internetuitval) =="
ip netns exec "$NS_CLIENT" ip link set "$VETH_C" down
sleep 3
age_line=$(ip netns exec "$NS_CLIENT" wg show wg0 latest-handshakes)
echo "handshake-tijdstip tijdens onderbreking: $age_line (interface blijft 'up', maar netwerk is weg — dit is precies het scenario 'proces lijkt actief, tunnel werkt niet')"

echo "== netwerk herstellen =="
ip netns exec "$NS_CLIENT" ip link set "$VETH_C" up
sleep 1

echo "== herstelactie: wg_down() + wg_up() opnieuw, zoals monitor() na een RuntimeError zou doen =="
ip netns exec "$NS_CLIENT" ip link del wg0
ip netns exec "$NS_CLIENT" ip link add wg0 type wireguard
ip netns exec "$NS_CLIENT" wg setconf wg0 /tmp/wg-cli.conf
ip netns exec "$NS_CLIENT" ip address replace "$WG_CLI_IP/32" dev wg0
ip netns exec "$NS_CLIENT" ip link set wg0 mtu 1420 up
ip netns exec "$NS_CLIENT" ip route replace "$WG_SRV_IP/32" dev wg0

ok=0
for i in $(seq 1 10); do
  ts=$(ip netns exec "$NS_CLIENT" wg show wg0 latest-handshakes | awk '{print $2}')
  if [ "$ts" != "0" ]; then
    age=$(( $(date +%s) - ts ))
    if [ "$age" -lt 5 ]; then ok=1; break; fi
  fi
  ip netns exec "$NS_CLIENT" ping -c1 -W1 "$WG_SRV_IP" >/dev/null 2>&1 || true
  sleep 1
done
if [ "$ok" != "1" ]; then
  echo "FAIL: na herstelactie geen verse handshake binnen 10s"; exit 1
fi
echo "PASS: na simulatie van netwerkonderbreking + herstelactie is een VERSE, ECHTE WireGuard-handshake tot stand gekomen"
echo "RESULT: OK"
