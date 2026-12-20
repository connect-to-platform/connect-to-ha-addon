#!/usr/bin/env python3
"""Zelfstandige Connect-To client: activatie, WireGuard, health en status."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE = "/data/state.json"
CONFIG = "/data/options.json"
STATUS = {"state": "starting", "detail": "initialisatie", "since": int(time.time()),
          "endpoint": None, "address": None, "handshake": None, "attempts": 0}
LOCK = threading.Lock()
CODE_RE = re.compile(r"^[A-Z2-7]{16}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
KEY_RE  = re.compile(r"^[A-Za-z0-9+/]{42}=$")

ADDON_VERSION = "0.2.2"


def log(msg):
    print(f"[connect-to] {msg}", flush=True)


def log_exc(context, exc):
    """Log een uitzondering met type en detail."""
    import urllib.error, ssl
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, ssl.SSLError):
            log(f"{context}: TLS/SSL fout — {reason.reason} (is het certificaat geldig?)")
        elif isinstance(reason, socket.gaierror):
            log(f"{context}: DNS-resolutie mislukt voor {reason}")
        elif isinstance(reason, ConnectionRefusedError):
            log(f"{context}: verbinding geweigerd (is de server bereikbaar op poort 443?)")
        elif isinstance(reason, TimeoutError):
            log(f"{context}: verbindingstimeout")
        else:
            log(f"{context}: netwerk-/URLfout — {reason}")
    elif isinstance(exc, socket.timeout):
        log(f"{context}: socket-timeout")
    else:
        log(f"{context}: {type(exc).__name__}: {exc}")


def set_status(state, detail, **extra):
    with LOCK:
        STATUS.update(state=state, detail=detail, since=int(time.time()), **extra)


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f, sort_keys=True, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def validate_options(opts):
    endpoint = str(opts.get("endpoint", "")).strip().lower()
    key = str(opts.get("server_public_key", "")).strip()
    code = str(opts.get("activation_code", "")).strip().upper()
    if not HOST_RE.fullmatch(endpoint):
        raise ValueError("endpoint moet een hostnaam zijn, zonder poort of URL")
    if key and not KEY_RE.fullmatch(key):
        raise ValueError("server_public_key is geen geldige WireGuard-sleutel")
    if code and not CODE_RE.fullmatch(code):
        raise ValueError("activatiecode heeft 16 tekens uit A-Z en 2-7")
    allowed = opts.get("allowed_ips") or []
    if not isinstance(allowed, list) or not all(isinstance(x, str) and "/" in x for x in allowed):
        raise ValueError("allowed_ips moet een lijst van CIDR's zijn")
    return endpoint, key, code, list(allowed)


def activate(code, endpoint):
    """Eenmalige activatie: eigen WireGuard-keypair lokaal aanmaken, registreren bij server."""
    import urllib.request, urllib.error, ssl
    # DNS-resolutie vooraf checken
    url = f"https://{endpoint}/api/v1/activate"
    log(f"activatie: DNS-lookup voor {endpoint}…")
    try:
        ip = socket.getaddrinfo(endpoint, 443, type=socket.SOCK_STREAM)[0][4][0]
        log(f"activatie: {endpoint} → {ip}")
    except socket.gaierror as exc:
        raise RuntimeError(f"DNS mislukt voor {endpoint}: {exc}") from exc

    log(f"activatie: verbinding met {url}…")
    private = subprocess.check_output(["wg", "genkey"], text=True).strip()
    public  = subprocess.check_output(["wg", "pubkey"], input=private.encode(), text=True).strip()
    payload = {"code": code, "wg_public": public}
    body    = json.dumps(payload, separators=(",", ":")).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": f"connect-to-addon/{ADDON_VERSION}"})
    # Gebruik standaard SSL-verificatie (self-signed certs worden geweigerd)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            if resp.status != 200:
                raise RuntimeError(f"activatie HTTP {resp.status}")
            data = json.load(resp)
    except urllib.error.HTTPError as exc:
        body_txt = exc.read(256).decode(errors="replace")
        raise RuntimeError(f"HTTP {exc.code} van server: {body_txt}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"verbindingsfout: {exc.reason}") from exc
    # Server retourneert: tunnel_ip, server_public, endpoint, port, ha_url, allowed_ips
    required = {"tunnel_ip", "server_public", "endpoint", "port"}
    missing = required - set(data)
    if missing:
        raise RuntimeError(f"server-antwoord mist velden: {missing}")
    state = {
        "private_key":        private,
        "public_key":         public,
        "server_public_key":  data["server_public"],
        "address":            data["tunnel_ip"],
        "allowed_ips":        data.get("allowed_ips", ["10.77.0.1/32"]),
        "endpoint":           data["endpoint"],
        "port":               data["port"],
        "ha_url":             data.get("ha_url", ""),
        "activated_at":       int(time.time()),
    }
    save_json(STATE, state)
    log(f"activatie voltooid; tunnel {state['address']} via {state['endpoint']}; privésleutel uitsluitend in /data")
    return state


def heartbeat(state):
    """Stuur heartbeat naar de server; bearer = sha256(tunnel_ip)."""
    tunnel_ip = state.get("address", "").split("/")[0]  # strip /30 prefix if present
    if not tunnel_ip:
        return
    endpoint  = state.get("endpoint", "")
    token     = hashlib.sha256(tunnel_ip.encode()).hexdigest()
    payload   = {"tunnel_ip": tunnel_ip, "addon_version": ADDON_VERSION}
    body      = json.dumps(payload, separators=(",", ":")).encode()
    url = f"https://{endpoint}/api/v1/heartbeat"
    import urllib.request
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {token}",
                                          "User-Agent": f"connect-to-addon/{ADDON_VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
    except Exception as exc:
        log(f"heartbeat mislukt: {exc}")


def wg_up(state, opts):
    address = state.get("address")
    allowed = state.get("allowed_ips") or opts.get("allowed_ips") or []
    port    = state.get("port", 51820)
    if not address or not allowed:
        raise RuntimeError("geen tunneladres of allowed_ips")
    conf = f"""[Interface]
PrivateKey = {state['private_key']}
Address = {address}
Table = off

[Peer]
PublicKey = {state['server_public_key']}
Endpoint = {state['endpoint']}:{port}
AllowedIPs = {', '.join(allowed)}
PersistentKeepalive = {int(opts.get('keepalive', 25))}
"""
    with open("/data/wg0.conf", "w", encoding="utf-8") as f:
        f.write(conf)
    os.chmod("/data/wg0.conf", 0o600)
    subprocess.run(["ip", "link", "del", "wg0"], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["wg", "setconf", "wg0", "/data/wg0.conf"], check=True)
    subprocess.run(["ip", "link", "set", "wg0", "up"], check=True)
    subprocess.run(["ip", "route", "flush", "table", "51820"], check=False)
    for cidr in allowed:
        subprocess.run(["ip", "route", "add", cidr, "dev", "wg0", "table", "51820"], check=False)
    subprocess.run(["ip", "rule", "add", "fwmark", "0x51820", "table", "51820"], check=False)
    log("WireGuard interface actief")


def handshake_age():
    try:
        out = subprocess.check_output(["wg", "show", "wg0", "latest-handshakes"], text=True)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and int(parts[1]) > 0:
                return int(time.time()) - int(parts[1])
    except (OSError, ValueError, subprocess.CalledProcessError):
        pass
    return None


def supervisor_event(state, detail):
    msg = f"Connect-To is {state}: {detail}"
    try:
        with open("/run/supervisor_events", "w", encoding="utf-8") as f:
            f.write(f"status {msg}\n")
    except OSError:
        pass


def monitor():
    opts = load_json(CONFIG, {})
    log(f"Connect-To add-on v{ADDON_VERSION} gestart")
    log(f"configuratiebestand: {CONFIG}, statusbestand: {STATE}")

    # Validatie
    try:
        endpoint, server_key, code, allowed = validate_options(opts)
    except ValueError as exc:
        log(f"CONFIGURATIEFOUT: {exc}")
        set_status("error", str(exc))
        supervisor_event("error", str(exc))
        return  # configuratiefout is permanent; wacht op herstart

    log(f"endpoint: {endpoint}, activatiecode: {'aanwezig' if code else 'ONTBREEKT'}")

    # Activatie (eenmalig)
    state = load_json(STATE, {})
    if not state.get("private_key"):
        if not code:
            log("WACHT: geen activatiecode ingesteld — vul deze in via de add-on configuratie")
            set_status("waiting", "voer een eenmalige activatiecode in")
            supervisor_event("waiting", "activatiecode ontbreekt")
            # Wacht tot HA de add-on herstart na config-wijziging
            while True:
                time.sleep(30)
                fresh = load_json(CONFIG, {})
                fresh_code = str(fresh.get("activation_code", "")).strip().upper()
                if fresh_code and CODE_RE.fullmatch(fresh_code):
                    log("activatiecode gedetecteerd — herstart activatieproces")
                    code = fresh_code
                    break
        attempts_act = 0
        while not state.get("private_key"):
            attempts_act += 1
            log(f"activatiepoging {attempts_act}…")
            try:
                state = activate(code, endpoint)
                break
            except Exception as exc:
                log(f"activatie mislukt (poging {attempts_act}): {exc}")
                set_status("error", f"activatie mislukt: {exc}")
                supervisor_event("error", "activatie mislukt")
                wait = min(300, 10 * attempts_act)
                log(f"volgende poging over {wait}s")
                time.sleep(wait)

    # Server-sleutelcontrole
    if server_key and not hmac.compare_digest(state.get("server_public_key", ""), server_key):
        log(f"FOUT: server_public_key in configuratie wijkt af van geactiveerde sleutel")
        set_status("error", "server-sleutel wijkt af van configuratie")
        supervisor_event("error", "server-sleutel wijkt af")
        return

    log(f"activatie OK; tunneladres: {state.get('address')}, peer: {state.get('endpoint')}")

    attempts = 0
    heartbeat_at = 0
    while True:
        attempts += 1
        try:
            log(f"WireGuard opbrengen (poging {attempts})…")
            wg_up(state, opts)
            log("WireGuard actief; wacht op eerste handshake…")
            set_status("connected", "tunnel actief", endpoint=state["endpoint"],
                       address=state.get("address"), attempts=attempts)
            supervisor_event("connected", "tunnel actief")
            while True:
                time.sleep(15)
                age = handshake_age()
                if age is None or age > 180:
                    raise RuntimeError(f"geen recente handshake (leeftijd: {age}s)")
                with LOCK:
                    STATUS["handshake"] = age
                # Heartbeat elke 60 seconden
                if time.time() - heartbeat_at >= 60:
                    heartbeat(state)
                    heartbeat_at = time.time()
        except Exception as exc:
            log(f"tunnelfout: {exc} — herstelactie over {min(60, 5 + attempts)}s")
            set_status("recovering", f"herstelactie: {exc}", attempts=attempts)
            supervisor_event("recovering", "verbinding herstellen")
            time.sleep(min(60, 5 + attempts))
            attempts = min(attempts, 12)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            with LOCK:
                ok = STATUS["state"] in {"connected", "waiting"}
            self.send_response(200 if ok else 503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            with LOCK:
                self.wfile.write(json.dumps(STATUS).encode())
        else:
            self.send_response(404); self.end_headers()

    def log_message(self, format, *args):
        pass


def main():
    threading.Thread(target=monitor, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", 8080), Handler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log(f"fataal: {exc}")
        sys.exit(1)
