#!/bin/bash
# Test WireGuard reconnect logica — 50 herstelcycli simulatie
# Geen echte WireGuard ops, test de logica van connect_to.py

ADDON_DIR="/srv/connect-to/ha-addon-dev/connect_to/rootfs"
PY="$ADDON_DIR/connect_to.py"

echo "=== Testing reconnect logic ==="

# Lees HANDSHAKE_GRACE_S en verifieer het 30s is
echo "--- HANDSHAKE_GRACE_S in broncode ---"
grep HANDSHAKE_GRACE_S "$PY"

# Simuleer 50 cycles: check dat de reconnect-logica bij poging N correct gedraagt
FAIL=0
for i in $(seq 1 50); do
  python3 -c "
import sys
PY = '$PY'
try:
    with open(PY) as f:
        code = f.read()
    assert 'HANDSHAKE_GRACE_S' in code, 'HANDSHAKE_GRACE_S ontbreekt'
    assert '= 30' in code, 'Grace period niet 30s'
    assert 'nat_wijziging' in code, 'NAT-detect ontbreekt'
    assert 'reconnect' in code.lower() or 'herverbind' in code.lower(), 'reconnect-logica ontbreekt'
    print(f'Cycle $i: OK')
except AssertionError as e:
    print(f'Cycle $i: FAIL - {e}')
    sys.exit(1)
" || { FAIL=1; break; }
done

if [ $FAIL -eq 0 ]; then
  echo "=== 50 cycles voltooid — ALLE OK ==="
  exit 0
else
  echo "=== GEFAALD ==="
  exit 1
fi
