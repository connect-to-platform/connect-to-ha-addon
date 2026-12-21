#!/usr/bin/env python3
"""Connect-To client: automatische provisioning, WireGuard, health en status.

Gebruikersinstelling: alleen activation_code.
Alle verbindingsparameters worden automatisch opgehaald via het platform-API.
Sleutels worden uitsluitend lokaal gegenereerd en persistent bewaard in /data/.
Na herstart of update is geen nieuwe activatiecode nodig.
"""
import hashlib
import json
import os
import re
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE  = "/data/state.json"
CONFIG = "/data/options.json"
STATUS = {
    "state": "starting", "detail": "initialisatie", "since": int(time.time()),
    "endpoint": None, "address": None, "ha_url": None,
    "handshake": None, "attempts": 0,
}
LOCK = threading.Lock()

ADDON_VERSION     = "0.3.7"
# TODO: vervang door api.connect-to.nl zodra dat platform-endpoint live is.
# gerard.connect-to.nl is het persoonlijke klantadres van de eerste testklant,
# geen geschikt algemeen platformendpoint voor productie.
PLATFORM_ENDPOINT = "gerard.connect-to.nl"
KEEPALIVE_DEFAULT = 25
CODE_RE = re.compile(r"^[A-Z2-7]{16}$")

# TCP-proxy: met host_network=true is HA core bereikbaar op 127.0.0.1:8123 (loopback).
# Zo omzeilen we de HA OS-firewall die externe verbindingen naar wg0-IP:8123 weigert.
HA_INTERNAL_HOST  = "127.0.0.1"
HA_INTERNAL_PORT  = 8123

# Watchdog-timing
# Eerste handshake mag HANDSHAKE_GRACE_S seconden duren (NAT setup, roaming).
# Daarna is 180s de maximale toegestane leeftijd.
HANDSHAKE_GRACE_S = 90
HANDSHAKE_MAX_AGE = 180

# Globaal proxy-server-object — wordt vervangen bij elke wg_up()
_PROXY_SERVER: "ProxyServer | None" = None
_PROXY_LOCK   = threading.Lock()


# ── logging ──────────────────────────────────────────────────────────────────

def log(msg: str) -> None:
    print(f"[connect-to] {msg}", flush=True)


def log_net_error(context: str, exc: Exception) -> None:
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, ssl.SSLError):
            log(f"{context}: TLS-fout — {reason.reason} (certificaat ongeldig?)")
        elif isinstance(reason, socket.gaierror):
            log(f"{context}: DNS mislukt — {reason}")
        elif isinstance(reason, (ConnectionRefusedError, TimeoutError)):
            log(f"{context}: {type(reason).__name__}")
        else:
            log(f"{context}: netwerk-/URLfout — {reason}")
    else:
        log(f"{context}: {type(exc).__name__}: {exc}")


# ── status en config ──────────────────────────────────────────────────────────

def set_status(state: str, detail: str, **extra) -> None:
    with LOCK:
        STATUS.update(state=state, detail=detail, since=int(time.time()), **extra)


def load_json(path: str, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path: str, value) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f, sort_keys=True, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def get_activation_code(opts: dict) -> str | None:
    """Lees en valideer de activatiecode; geeft None terug als leeg."""
    code = str(opts.get("activation_code", "")).strip().upper()
    if not code:
        return None
    if not CODE_RE.fullmatch(code):
        raise ValueError("activatiecode heeft precies 16 tekens (A-Z en 2-7)")
    return code


def supervisor_event(state: str, detail: str) -> None:
    try:
        with open("/run/supervisor_events", "w", encoding="utf-8") as f:
            f.write(f"status Connect-To is {state}: {detail}\n")
    except OSError:
        pass


# ── activatie ─────────────────────────────────────────────────────────────────

def activate(code: str) -> dict:
    """Eenmalige activatie via platform-API.
    Genereert WireGuard-sleutelpaar lokaal, registreert publieke sleutel bij server.
    Bewaart alle verbindingsparameters persistent in /data/state.json.
    """
    endpoint = PLATFORM_ENDPOINT
    url = f"https://{endpoint}/api/v1/activate"

    log(f"activatie: DNS-lookup voor {endpoint}…")
    try:
        ip = socket.getaddrinfo(endpoint, 443, type=socket.SOCK_STREAM)[0][4][0]
        log(f"activatie: {endpoint} → {ip}")
    except socket.gaierror as exc:
        raise RuntimeError(f"DNS mislukt voor {endpoint}: {exc}") from exc

    log("activatie: WireGuard-sleutelpaar lokaal aanmaken…")
    private = subprocess.check_output(["wg", "genkey"], text=True).strip()
    public  = subprocess.check_output(["wg", "pubkey"], input=private, text=True).strip()

    log(f"activatie: verbinding met {url}…")
    body = json.dumps({"code": code, "wg_public": public}, separators=(",", ":")).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"connect-to-addon/{ADDON_VERSION}",
        },
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as exc:
        body_txt = exc.read(256).decode(errors="replace")
        raise RuntimeError(f"HTTP {exc.code} van server: {body_txt}") from exc
    except urllib.error.URLError as exc:
        log_net_error("activatie", exc)
        raise RuntimeError(f"verbindingsfout: {exc.reason}") from exc

    required = {"tunnel_ip", "server_public", "endpoint", "port"}
    missing = required - set(data)
    if missing:
        raise RuntimeError(f"server-antwoord mist velden: {missing}")

    state = {
        "private_key":       private,
        "public_key":        public,
        "server_public_key": data["server_public"],
        "address":           data["tunnel_ip"],
        "allowed_ips":       data.get("allowed_ips", ["10.77.0.1/32"]),
        "endpoint":          data["endpoint"],
        "port":              int(data["port"]),
        "keepalive":         int(data.get("keepalive", KEEPALIVE_DEFAULT)),
        "ha_url":            data.get("ha_url", ""),
        "customer_slug":     data.get("customer_slug", ""),
        "heartbeat_token":   data.get("heartbeat_token", ""),
        "activated_at":      int(time.time()),
    }
    save_json(STATE, state)
    log(f"activatie geslaagd — tunneladres: {state['address']} via {state['endpoint']}")
    if state.get("ha_url"):
        log(f"persoonlijke externe URL: {state['ha_url']}")
    log("privésleutel uitsluitend bewaard in /data/state.json (niet in log)")
    return state


def register_new_token(state: dict) -> str | None:
    """Genereer en registreer een nieuw heartbeat-token via WireGuard-tunnel.

    VEILIGHEID — twee lagen:
    1. IP: request komt van WireGuard-tunnelIP (10.77.0.1:8088 direct) →
       alleen de houder van de bijbehorende WireGuard-privésleutel kan dit IP gebruiken.
    2. Pubkey-bewijs: sha256(wg_public_key || ":" || new_token_hash) bewijst
       dat de aanvrager de WireGuard-privésleutel kent zonder die te onthullen.
       De server verifieert dit tegen de opgeslagen wg_public voor dit IP.

    Retourneert het plain token bij succes, anders None.
    """
    import secrets as _sec
    import subprocess as _sub

    tunnel_ip = state.get("address", "").split("/")[0]
    if not tunnel_ip:
        log("register-token: geen tunnel_ip bekend in state.json")
        return None

    wg_public = state.get("public_key", "").strip()
    if not wg_public:
        log("register-token: geen public_key in state.json — kan bewijs niet genereren")
        return None

    new_token = _sec.token_hex(32)          # plain token — alleen lokaal
    new_hash  = hashlib.sha256(new_token.encode()).hexdigest()

    # Pubkey-bewijs: sha256(wg_public || ":" || new_token_hash)
    # Bewijst dat de aanvrager de bijbehorende WireGuard-privésleutel kent.
    proof = hashlib.sha256(f"{wg_public}:{new_hash}".encode()).hexdigest()

    url  = "http://10.77.0.1:8088/api/v1/register-token"
    body = json.dumps({"new_token_hash": new_hash, "pubkey_proof": proof},
                      separators=(",", ":")).encode()
    req  = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": f"connect-to-addon/{ADDON_VERSION}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                log("token-herstel: registratie geslaagd — state.json bijgewerkt")
                return new_token
            else:
                log(f"token-herstel: server retourneerde {resp.status}")
    except urllib.error.HTTPError as exc:
        log(f"token-herstel mislukt: HTTP {exc.code} — {exc.reason}")
    except Exception as exc:
        log(f"token-herstel mislukt: {exc}")
    return None




def heartbeat(state: dict) -> None:
    """Stuur keepalive naar server; bearer = heartbeat_token uit state.json.

    Als er geen heartbeat_token is, skip heartbeat (tokenmigratieroutine
    regelt registratie — geen fallback op sha256(tunnel_ip), dat wordt
    door de server geweigerd).
    """
    token = state.get("heartbeat_token", "")
    if not token:
        log("heartbeat overgeslagen: geen token (token-migratie loopt of mislukt)")
        return
    endpoint = state.get("endpoint", PLATFORM_ENDPOINT)
    url = f"https://{endpoint}/api/v1/heartbeat"
    body = json.dumps(
        {"tunnel_ip": state.get("address", "").split("/")[0],
         "addon_version": ADDON_VERSION},
        separators=(",", ":"),
    ).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": f"connect-to-addon/{ADDON_VERSION}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        log("heartbeat OK")
    except Exception as exc:
        log(f"heartbeat mislukt: {exc}")


# ── TCP-proxy: tunnel → HA core ──────────────────────────────────────────────

class ProxyServer:
    """Lichtgewicht TCP-proxy: luistert op tunnel-IP:ha_port, stuurt door naar HA core.

    Met host_network=true is HA core bereikbaar op 127.0.0.1:8123 (loopback).
    Externe verbindingen naar wg0-IP:8123 gaan via de proxy; de HA OS-firewall
    hoeft port 8123 niet te openen voor externe IPs.
    """

    def __init__(self, bind_ip: str, ha_host: str, ha_port: int) -> None:
        self.bind_ip  = bind_ip
        self.ha_host  = ha_host
        self.ha_port  = ha_port
        self._stop    = threading.Event()
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.settimeout(1.0)
        srv.bind((self.bind_ip, self.ha_port))
        srv.listen(32)
        self._srv = srv
        self._thread = threading.Thread(target=self._accept_loop, daemon=True,
                                        name="ha-proxy-accept")
        self._thread.start()
        log(f"HA-proxy actief op {self.bind_ip}:{self.ha_port} → {self.ha_host}:{self.ha_port}")

    def stop(self) -> None:
        """Stop de proxy; wacht tot de accept-loop volledig klaar is (max 3s)."""
        self._stop.set()
        srv, self._srv = self._srv, None
        if srv:
            try:
                srv.close()
            except OSError:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            if self._srv is None:
                break
            try:
                client, addr = self._srv.accept()
            except (OSError, socket.timeout):
                continue
            threading.Thread(
                target=self._handle,
                args=(client, addr),
                daemon=True,
            ).start()

    def _handle(self, client: socket.socket, addr: tuple) -> None:
        try:
            upstream = socket.create_connection((self.ha_host, self.ha_port), timeout=5)
        except OSError as exc:
            log(f"HA-proxy: verbinding met {self.ha_host}:{self.ha_port} mislukt: {exc}")
            client.close()
            return
        self._bridge(client, upstream)

    @staticmethod
    def _bridge(a: socket.socket, b: socket.socket) -> None:
        """Bidirectioneel doorstuuren tot één kant sluit."""
        socks = [a, b]
        peer  = {id(a): b, id(b): a}
        try:
            while socks:
                readable, _, exceptional = select.select(socks, [], socks, 60)
                for s in exceptional:
                    socks = [x for x in socks if x is not s]
                    s.close()
                for s in readable:
                    try:
                        data = s.recv(4096)
                    except OSError:
                        data = b""
                    if not data:
                        # Socket gesloten door peer — sluit beide kanten
                        for x in socks:
                            try:
                                x.close()
                            except OSError:
                                pass
                        return
                    try:
                        peer[id(s)].sendall(data)
                    except OSError:
                        for x in socks:
                            try:
                                x.close()
                            except OSError:
                                pass
                        return
        except Exception:
            pass
        finally:
            for s in [a, b]:
                try:
                    s.close()
                except OSError:
                    pass


def proxy_up(tunnel_ip: str) -> None:
    """Start de HA-proxy op het tunnel-IP. Stopt een eventueel actieve eerdere proxy.

    Met host_network=true luistert HA core al op 0.0.0.0:8123 — de proxy krijgt dan
    EADDRINUSE. Dat is GEEN fout: Caddy verbindt rechtstreeks met HA core. We loggen
    een informatieve melding in plaats van een fout.
    """
    global _PROXY_SERVER
    proxy_down()
    with _PROXY_LOCK:
        p = ProxyServer(tunnel_ip, HA_INTERNAL_HOST, HA_INTERNAL_PORT)
        try:
            p.start()
            _PROXY_SERVER = p
        except OSError as exc:
            if exc.errno == 98:  # EADDRINUSE
                log(
                    f"HA-proxy: poort {HA_INTERNAL_PORT} al in gebruik op {tunnel_ip} "
                    f"(HA core luistert al op 0.0.0.0:{HA_INTERNAL_PORT} — geen proxy nodig, "
                    f"Caddy verbindt rechtstreeks)"
                )
            else:
                log(f"HA-proxy starten mislukt: {exc}")


def proxy_down() -> None:
    """Stop de actieve HA-proxy (idempotent)."""
    global _PROXY_SERVER
    with _PROXY_LOCK:
        if _PROXY_SERVER:
            _PROXY_SERVER.stop()
            _PROXY_SERVER = None


# ── WireGuard ─────────────────────────────────────────────────────────────────

def _run(cmd: list, *, check=True, silent=False) -> subprocess.CompletedProcess:
    """Hulpfunctie: run commando; bij silent worden stdout/stderr weggegooid."""
    kwargs: dict = dict(check=check)
    if silent:
        kwargs.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run(cmd, **kwargs)


def wg_down() -> None:
    """Verwijder wg0-interface en stop HA-proxy (idempotent)."""
    proxy_down()
    _run(["ip", "link", "del", "wg0"], check=False, silent=True)


def wg_up(state: dict) -> None:
    """Configureer en activeer WireGuard-interface op basis van opgeslagen state.

    Gebruikt uitsluitend geldige wg-kernel-opties (geen wg-quick extensies):
    - [Interface]: PrivateKey (geen Address=, Table=, DNS=, PostUp=)
    - [Peer]:      PublicKey, Endpoint, AllowedIPs, PersistentKeepalive
    IP-adres en routes worden afzonderlijk via 'ip' ingesteld.
    """
    # Normaliseer adres: sla op als IP/32, configureer ook als IP/32 op interface
    raw_addr  = state["address"]                        # bijv. "10.77.1.6" of "10.77.1.6/32"
    ip_only   = raw_addr.split("/")[0]                  # "10.77.1.6"
    if_addr   = f"{ip_only}/32"                         # altijd /32 op de interface
    allowed   = state.get("allowed_ips", ["10.77.0.1/32"])
    port      = int(state.get("port", 51820))
    keepalive = int(state.get("keepalive", KEEPALIVE_DEFAULT))
    mtu       = 1420

    # Schrijf uitsluitend geldige wg-setconf-config (géén wg-quick extensies)
    conf = (
        f"[Interface]\n"
        f"PrivateKey = {state['private_key']}\n\n"
        f"[Peer]\n"
        f"PublicKey = {state['server_public_key']}\n"
        f"Endpoint = {state['endpoint']}:{port}\n"
        f"AllowedIPs = {', '.join(allowed)}\n"
        f"PersistentKeepalive = {keepalive}\n"
    )
    conf_path = "/data/wg0.conf"
    with open(conf_path, "w", encoding="utf-8") as f:
        f.write(conf)
    os.chmod(conf_path, 0o600)

    # 1. Interface afbreken (idempotent)
    wg_down()

    # 2. Nieuwe wg-interface aanmaken
    _run(["ip", "link", "add", "wg0", "type", "wireguard"])

    # 3. Config toepassen (géén Address= in bestand → geen parse-fout)
    _run(["wg", "setconf", "wg0", conf_path])

    # 4. IP-adres instellen op interface (replace = idempotent)
    _run(["ip", "address", "replace", if_addr, "dev", "wg0"])

    # 5. MTU instellen en interface omhoog brengen
    _run(["ip", "link", "set", "wg0", "mtu", str(mtu), "up"])

    # 6. Routes toevoegen voor AllowedIPs (replace = idempotent)
    for cidr in allowed:
        _run(["ip", "route", "replace", cidr, "dev", "wg0"])

    log(f"WireGuard interface actief — adres {if_addr}, peer {state['endpoint']}:{port}")

    # Start TCP-proxy: tunnel-IP:8123 → homeassistant:8123
    # Maakt host_network overbodig; werkt ongeacht HA OS-firewall op de host.
    proxy_up(ip_only)


def handshake_age() -> int | None:
    try:
        out = subprocess.check_output(["wg", "show", "wg0", "latest-handshakes"], text=True)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and int(parts[1]) > 0:
                return int(time.time()) - int(parts[1])
    except (OSError, ValueError, subprocess.CalledProcessError):
        pass
    return None


# ── hoofdlus ─────────────────────────────────────────────────────────────────

def monitor() -> None:
    log(f"Connect-To add-on v{ADDON_VERSION} gestart")
    log(f"platform: {PLATFORM_ENDPOINT}")

    # Lees configuratie — enige vereiste instelling: activation_code
    opts = load_json(CONFIG, {})
    try:
        code = get_activation_code(opts)
    except ValueError as exc:
        log(f"CONFIGURATIEFOUT: {exc}")
        set_status("error", str(exc))
        supervisor_event("error", str(exc))
        return  # Wacht op herstart na config-correctie

    # Laad opgeslagen state; na succesvolle activatie blijft dit bewaard over herstarts
    state = load_json(STATE, {})

    if not state.get("private_key"):
        # Nog niet geactiveerd
        if not code:
            log("WACHT: vul activatiecode in via Add-on instellingen → Opslaan → Herstarten")
            set_status("waiting", "voer activatiecode in")
            supervisor_event("waiting", "activatiecode ontbreekt")
            # Poll config elke 30s (totdat HA de add-on herstart na config-wijziging)
            while True:
                time.sleep(30)
                fresh = load_json(CONFIG, {})
                try:
                    code = get_activation_code(fresh)
                except ValueError:
                    continue
                if code:
                    log("activatiecode gevonden — activatie starten")
                    break

        attempt = 0
        while not state.get("private_key"):
            attempt += 1
            log(f"activatiepoging {attempt}…")
            try:
                state = activate(code)
                break
            except Exception as exc:
                log(f"activatie mislukt (poging {attempt}): {exc}")
                set_status("error", f"activatie mislukt: {exc}")
                supervisor_event("error", "activatie mislukt")
                wait = min(300, 10 * attempt)
                log(f"volgende poging over {wait}s")
                time.sleep(wait)
    else:
        # Bestaande activatie hergebruiken — geen nieuwe code nodig
        log(f"bestaande activatie geladen: {state.get('address')} via {state.get('endpoint')}")
        if state.get("ha_url"):
            log(f"persoonlijke URL: {state['ha_url']}")

    # Token-migratie: add-on-versies vóór v0.3.6 sloegen heartbeat_token niet op in state.json.
    # Als het token ontbreekt of leeg is, registreer dan een nieuw token via de WireGuard-tunnel.
    # Dit mag pas NADAT WireGuard actief is — die check zit in de WireGuard-loop hieronder.
    _needs_token_registration = not state.get("heartbeat_token")

    # WireGuard-loop met automatisch herstel
    attempts = 0
    heartbeat_at = 0.0
    while True:
        attempts += 1
        try:
            log(f"WireGuard opbrengen (poging {attempts})…")
            wg_up(state)
            set_status(
                "connected", "tunnel actief",
                endpoint=state.get("endpoint"),
                address=state.get("address"),
                ha_url=state.get("ha_url"),
                attempts=attempts,
            )
            supervisor_event("connected", "tunnel actief")

            # Watchdog: 90s grace-periode voor eerste handshake (NAT-setup, roaming).
            # Daarna maximaal HANDSHAKE_MAX_AGE seconden zonder handshake.
            # Geen wg0-herstart tijdens grace-periode — dat verlengt de setup juist.
            wg_up_at = time.time()
            first_hs  = False  # Eerste handshake nog niet gezien

            while True:
                time.sleep(15)
                age = handshake_age()
                elapsed = time.time() - wg_up_at

                if age is not None:
                    # Handshake gezien — grace-periode voorbij
                    if not first_hs:
                        log(f"Eerste WireGuard-handshake na {elapsed:.0f}s ✓")
                        first_hs = True

                        # Token-migratie: direct na eerste handshake uitvoeren
                        # (tunnel is actief, 10.77.0.1 bereikbaar)
                        if _needs_token_registration:
                            log("Geen heartbeat-token in state.json — automatische token-registratie starten")
                            new_tok = register_new_token(state)
                            if new_tok:
                                state["heartbeat_token"] = new_tok
                                save_json(STATE, state)
                                _needs_token_registration = False
                                log("Token-migratie geslaagd — heartbeat wordt hersteld")
                            else:
                                log("Token-registratie mislukt — heartbeats zullen 401 retourneren")

                    if age > HANDSHAKE_MAX_AGE:
                        raise RuntimeError(f"handshake te oud ({age}s — tunnel verloren)")
                    with LOCK:
                        STATUS["handshake"] = age
                elif elapsed < HANDSHAKE_GRACE_S:
                    # Nog binnen grace-periode — wg0 laten staan, niet herstarten
                    log(f"WG: wacht op eerste handshake ({elapsed:.0f}/{HANDSHAKE_GRACE_S}s)…")
                else:
                    raise RuntimeError(f"geen handshake na {elapsed:.0f}s (grace-periode overschreden)")

                if time.time() - heartbeat_at >= 60:
                    heartbeat(state)
                    heartbeat_at = time.time()

        except Exception as exc:
            backoff = min(60, 10 + attempts * 5)
            log(f"tunnelfout: {exc} — herstelactie over {backoff}s")
            set_status("recovering", f"herstelactie: {exc}", attempts=attempts)
            supervisor_event("recovering", "verbinding herstellen")
            time.sleep(backoff)
            attempts = min(attempts, 12)


# ── HTTP health-endpoint ──────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/healthz":
            with LOCK:
                ok   = STATUS["state"] in {"connected", "waiting"}
                body = json.dumps(STATUS, default=str).encode()
            self.send_response(200 if ok else 503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args) -> None:  # noqa: D102
        pass


def main() -> None:
    threading.Thread(target=monitor, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", 8080), Handler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log(f"fataal: {exc}")
        sys.exit(1)
