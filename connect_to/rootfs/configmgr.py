"""
configmgr.py - Connect-To configuratiebeheer

Werkt MET de hc-apply architectuur:
  hcdash schrijft naar /var/lib/hcdash/render/ (als hcadmin)
  hc-apply.path detecteert wijziging en triggert hc-apply.service (als root)
  hc-apply.sh valideert en past atomair toe: WG, nft, Caddy

Dit module biedt:
  pre_validate_caddy()  - valideer vóór schrijven naar render-dir
  _check_consistency()  - controleer DB ↔ WireGuard ↔ Caddy consistentie
"""
import subprocess, logging, sqlite3, re, tempfile, os
from pathlib import Path

_log = logging.getLogger("hcdash.configmgr")

RENDER_DIR  = Path("/var/lib/hcdash/render")
CADDY_CONF  = Path("/etc/caddy/Caddyfile")   # door hc-apply.sh geïnstalleerd
WG_CONF     = Path("/etc/wireguard/wg-hc.conf")
DB_PATH     = Path("/var/lib/hcdash/hcdash.db")


class ConfigError(Exception):
    pass


def pre_validate_caddy(content: str) -> tuple[bool, str]:
    """
    Valideer een Caddyfile-string vóór schrijven naar render-dir.
    Schrijft naar een tijdelijk bestand; hc-apply.sh valideert nogmaals bij toepassen.
    Returns (ok: bool, error_msg: str)
    """
    with tempfile.NamedTemporaryFile(mode='w', suffix='.Caddyfile', delete=False) as f:
        f.write(content)
        tmp = f.name
    try:
        r = subprocess.run(
            ["caddy", "validate", "--config", tmp, "--adapter", "caddyfile"],
            capture_output=True, text=True, timeout=10
        )
        errors = [l for l in r.stderr.splitlines()
                  if '"level":"error"' in l and 'XDG_CONFIG_HOME' not in l and 'HOME' not in l]
        if errors:
            return False, "; ".join(errors)
        return True, ""
    except Exception as e:
        return False, str(e)
    finally:
        os.unlink(tmp)


def _check_consistency() -> dict:
    """
    Controleer consistentie tussen DB, WireGuard en Caddyfile.
    Retourneert dict met bevindingen.
    """
    issues = []

    # DB-peers (enabled)
    try:
        db = sqlite3.connect(str(DB_PATH))
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT slug, tunnel_ip, wg_public, enabled FROM customers").fetchall()
        db_peers = {r["tunnel_ip"].split("/")[0]: dict(r) for r in rows if r["enabled"]}
    except Exception as e:
        return {"ok": False, "issues": [f"DB-fout: {e}"]}

    # WireGuard-peers
    r = subprocess.run(["wg", "show", "wg-hc", "allowed-ips"],
                       capture_output=True, text=True)
    wg_peers = {}
    for line in r.stdout.strip().splitlines():
        parts = line.split("\t")
        if len(parts) == 2:
            ip = parts[1].strip().split("/")[0]
            wg_peers[ip] = parts[0].strip()

    # Caddyfile-slugs (live /etc/caddy/ én render-dir)
    caddy_slugs = set()
    for path in [CADDY_CONF, RENDER_DIR / "Caddyfile"]:
        if path.exists():
            caddy_slugs.update(re.findall(r'^(\S+)\.connect-to\.nl\s*\{', path.read_text(), re.M))

    # Vergelijk
    for ip, row in db_peers.items():
        slug = row["slug"]
        pub  = row["wg_public"]
        if ip not in wg_peers:
            issues.append(f"MISSEND WG-peer voor {slug} ({ip})")
        elif wg_peers[ip] != pub:
            issues.append(f"WG public key mismatch voor {slug}: DB={pub[:16]}... WG={wg_peers[ip][:16]}...")
        if slug not in caddy_slugs:
            issues.append(f"MISSEND Caddy-blok voor {slug}")

    for ip, pub in wg_peers.items():
        if ip not in db_peers:
            issues.append(f"WG-peer {ip} ({pub[:16]}...) heeft geen DB-entry")

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "db_count": len(db_peers),
        "wg_count": len(wg_peers),
        "caddy_slugs": sorted(caddy_slugs),
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    result = _check_consistency()
    print(f"Consistentiecontrole: {'OK' if result['ok'] else 'PROBLEMEN GEVONDEN'}")
    print(f"  DB-klanten:  {result['db_count']}")
    print(f"  WG-peers:    {result['wg_count']}")
    print(f"  Caddy-slugs: {result['caddy_slugs']}")
    if result['issues']:
        for issue in result['issues']:
            print(f"  ⚠  {issue}")
    else:
        print("  ✅ Alles consistent")
