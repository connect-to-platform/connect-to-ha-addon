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
import random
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
    # "last_tick": ververst door de monitor-lus bij elke controle, onafhankelijk
    # van "state" — zo kan /healthz zien of de lus zelf nog vooruitkomt, ook als
    # "state" om wat voor reden dan ook niet meer bijgewerkt zou worden.
    "last_tick": int(time.time()),
}
LOCK = threading.Lock()

ADDON_VERSION     = "0.4.17"
# Bevinding 23-12-2026 (zie docs/HERMES_INTEGRATION_FINDINGS.md §3,
# bevestigd nog openstaand op 27-12-2026): deze waarde was een harde
# constante op gerard.connect-to.nl — zijn PERSOONLIJKE klantadres, niet
# een algemeen platformendpoint. Een nieuwe klant die dezelfde add-on
# installeert zou daardoor ALTIJD tegen Gerards eigen adres proberen te
# activeren, wat alleen kan werken als dat adres toevallig ook een voor
# hem geldige activatiecode herkent — dat is nooit het geval.
#
# Eerste fix (27-12-2026, zonder zelf te gokken welke productiehost/
# -contract correct is): instelbaar gemaakt via de add-on-configuratie
# (`platform_endpoint`, optioneel) i.p.v. de standaardwaarde zelf meteen
# te wijzigen.
#
# 28-12-2026: Gerard heeft de openstaande vraag zelf beantwoord ("gebruik
# api.connect-to.nl als standaard productie-activatieserver", CONN-0018) —
# de standaardwaarde hieronder is nu bijgewerkt. Achterwaartse compatibiliteit
# geverifieerd (zie tests/test_connect_to.py::
# test_existing_installation_heartbeat_unaffected_by_default_endpoint_change):
# heartbeat()/reconnect lezen altijd het al in state.json opgeslagen
# `endpoint` (vastgelegd bij activate(), zie resolve_platform_endpoint()
# wordt alleen bij een NIEUWE activatie aangeroepen) — een bestaande
# installatie (zoals Gerards eigen, nooit expliciet `platform_endpoint`
# ingevuld) blijft dus gewoon zijn eigen, al bestaande endpoint gebruiken
# en merkt niets van deze wijziging. Reikwijdte vóór publicatie van déze
# nieuwe standaardwaarde zelf niet vanaf dit (interne, geen publieke
# netwerktoegang) ontwikkelsysteem bevestigd — zie CONN-0018-update.
PLATFORM_ENDPOINT_DEFAULT = "api.connect-to.nl"
KEEPALIVE_DEFAULT = 25
# CONN-0043 (2027-01-01): een optioneel, extra vertrouwd CA-certificaat
# voor interne/acceptatieomgevingen die geen publiek vertrouwd certificaat
# kunnen krijgen (bv. VM160). Laadt uitsluitend EXTRA naast de normale
# systeem-CA's (load_verify_locations voegt toe, vervangt niets) -- een
# productie-installatie heeft nooit een /ssl/connect_to_ca.pem en merkt
# hier dus niets van. Vereist `map: ["ssl:ro"]` in config.yaml.
EXTRA_CA_PATH = "/ssl/connect_to_ca.pem"


def build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if os.path.isfile(EXTRA_CA_PATH):
        try:
            ctx.load_verify_locations(cafile=EXTRA_CA_PATH)
            log(f"extra vertrouwd CA-certificaat geladen: {EXTRA_CA_PATH}")
        except ssl.SSLError as exc:
            log(f"WAARSCHUWING: extra CA-certificaat {EXTRA_CA_PATH} kon niet geladen worden: {exc}")
    return ctx
# Bevinding 30-12-2026 (praktijktest VM155, eerste echte apparaat-niveau-test
# van een hcdash-geprovisioneerde code): deze client-zijde validatie stond nog
# op het OUDE, enige bekende formaat (16 tekens, A-Z2-7, gen_activation_code()
# in api-v2) en wees daardoor een ECHTE, geldige hcdash-activatiecode (32
# lowercase hex-tekens) meteen lokaal af, nog vóór er ooit contact met de
# server was -- exact dezelfde fout die eerder al op de server zelf gevonden
# en gefixt is (zie app/services/activation.py::_CODE_RE, V1-nachtronde
# 25-12-2026), hier nooit meegenomen. Zelfde verbreding hier toegepast.
CODE_RE = re.compile(r"^[A-Z0-9]{8,64}$")

# TCP-proxy: met host_network=true is HA core bereikbaar op 127.0.0.1:8123 (loopback).
# Zo omzeilen we de HA OS-firewall die externe verbindingen naar wg0-IP:8123 weigert.
HA_INTERNAL_HOST  = "127.0.0.1"
# Fallback als de Supervisor-poort niet kan worden opgevraagd (zie
# resolve_ha_core_port() hieronder) — bevinding 29-12-2026: deze was hiervoor
# een harde constante, terwijl HA core zelf een andere, door de beheerder
# instelbare poort kan gebruiken (bv. 80 i.p.v. 8123). Op een testomgeving
# waar dit zo was ingesteld, gaf dat "Connection refused" ondanks een
# geslaagde WireGuard-verbinding.
HA_INTERNAL_PORT  = 8123


def resolve_ha_core_port() -> int:
    """Vraagt HA core's echte, door de beheerder ingestelde poort op via de
    Supervisor-API (altijd lokaal bereikbaar vanuit een add-on, met de door
    HA zelf geïnjecteerde SUPERVISOR_TOKEN) i.p.v. 8123 te blijven aannemen.
    Valt terug op HA_INTERNAL_PORT bij elke fout (ontbrekend token,
    netwerkfout, onverwacht antwoord) — nooit een reden om te crashen."""
    token = os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        return HA_INTERNAL_PORT
    try:
        req = urllib.request.Request(
            "http://supervisor/core/info",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        port = int(payload.get("data", {}).get("port", HA_INTERNAL_PORT))
        return port if 1 <= port <= 65535 else HA_INTERNAL_PORT
    except Exception as exc:
        log(f"HA core-poort opvragen bij Supervisor mislukt, val terug op {HA_INTERNAL_PORT}: {exc}")
        return HA_INTERNAL_PORT

# Watchdog-timing
# Eerste handshake mag HANDSHAKE_GRACE_S seconden duren (NAT setup, roaming).
# Daarna is 180s de maximale toegestane leeftijd.
HANDSHAKE_GRACE_S = 30
HANDSHAKE_MAX_AGE = 180

# Timeout voor elk wg/ip-subprocesaanroep. Zonder dit kan de hele monitor-lus
# voor altijd vastlopen op een enkel kernel-/netlinkprobleem, terwijl de
# container en het healthcheck-eindpunt een oude status blijven tonen alsof
# er niets aan de hand is.
SUBPROCESS_TIMEOUT_S = 5

# Reconnect-strategie:
# - NAT-wijziging: directe herverbinding (0s wachten)
# - Overige fouten: max 3 retries met 15s, daarna 60s pauze, dan opnieuw
# Dit voorkomt zowel te agressieve reconnects als te lange onderbrekingen.
BACKOFF_RETRY_S  = 15   # wachttijd per retry (1–3)
BACKOFF_PAUSE_S  = 60   # pauze na BACKOFF_CYCLE mislukte pogingen
BACKOFF_CYCLE    = 3    # aantal retries vóór de langere pauze
BACKOFF_JITTER_FRACTION = 0.2  # ±20%

# Nacht-sprint-audit 26-12-2026 (sectie 7, "backoff/jitter"): zonder jitter
# retryt elke klant die door dezelfde gedeelde storing getroffen wordt
# (serverherstart, WireGuard-server-outage) in exact dezelfde seconde
# opnieuw — bij honderden/duizenden klanten een "thundering herd" op het
# moment dat de server net weer bereikbaar is. Jitter decorreleert dat
# zonder de bedoelde 15s/60s-ritmiek structureel te veranderen.


def _with_jitter(seconds: float) -> float:
    if seconds <= 0:
        return seconds
    spread = seconds * BACKOFF_JITTER_FRACTION
    return seconds + random.uniform(-spread, spread)

# Hoeveel opeenvolgende volledige cycli zónder ooit een handshake te zien
# voordat we concluderen dat dit waarschijnlijk geen tijdelijk probleem is,
# maar een hardnekkige blokkade (bijv. UDP uitgaand geblokkeerd door een
# firewall/router) waarbij blind herhalen alleen niet zal helpen.
MANUAL_ACTION_CYCLES = 5

# Als de monitor-lus langer dan dit niet heeft "getikt", beschouwen we het
# proces als vastgelopen, ongeacht de laatst bekende "state".
LOOP_STALE_THRESHOLD_S = 120

# Timeout voor de lichte TCP-bereikbaarheidscontrole naar het platform
# (poort 443) — gebruikt om onderscheid te maken tussen "geen internet",
# "platform onbereikbaar" en "specifiek de WireGuard-UDP-poort werkt niet".
PLATFORM_TCP_CHECK_TIMEOUT_S = 5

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
        now = int(time.time())
        STATUS.update(state=state, detail=detail, since=now, last_tick=now, **extra)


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


def resolve_platform_endpoint(opts: dict) -> str:
    """Leeg/ontbrekend `platform_endpoint` → PLATFORM_ENDPOINT_DEFAULT (zie
    daar voor de achtergrond); een ingevulde waarde wint altijd.

    VEILIGHEIDSGRENS (27-12-2026, zie docs/HERMES_INTEGRATION_FINDINGS.md):
    activate()/heartbeat() ondersteunen sinds vandaag ook een expliciete
    http://-URL, puur om Hermes' geïsoleerde acceptatietest zonder DNS/TLS
    mogelijk te maken. Dat mag NOOIT onbedoeld in een echte, commerciële
    installatie terechtkomen — een klant die per ongeluk "http://..." typt
    in plaats van een hostnaam zou anders zijn activatiecode in platte
    tekst versturen. Daarom wordt een http://-endpoint hier altijd
    teruggezet naar een kale hostnaam (→ activate() valt dan terug op zijn
    eigen, altijd-https-standaardgedrag) TENZIJ ALLE DRIE gezet zijn:
    insecure_test_mode=true, een niet-lege insecure_test_token, ÉN de
    container-omgevingsvariabele CT_ALLOW_INSECURE_TEST=1.

    28-12-2026 (Gerards nachtopdracht, "controleer dat insecure_test_mode
    in productie onmogelijk actief kan zijn"): de eerdere code-opmerking
    beweerde dat `insecure_test_mode`/`insecure_test_token` "bewust
    verborgen, alleen via schema, niet in de standaard-UI" waren. Dat
    klopt niet — Home Assistant kent geen mechanisme om losse optionele
    schemavelden te verbergen in de Configuratie-tab; beide velden zijn
    gewoon zichtbaar/instelbaar voor iedere installateur, ook een echte
    klant. De tweevoudige vlag bood dus wel een bewuste-handeling-
    drempel, maar geen harde onmogelijkheid in productie. Derde vereiste
    toegevoegd: CT_ALLOW_INSECURE_TEST=1 als OMGEVINGSVARIABELE van de
    container zelf — dat is NIET instelbaar via de Supervisor-UI/
    `options`/`schema` (alleen via een eigen, apart gebouwde image of
    expliciete `environment:`-sectie in config.yaml, dus uitsluitend
    door wie de image zelf bouwt/draait, nooit door een klant die de
    publieke add-on installeert). Token wordt nergens tegen
    gevalideerd — het doel is uitsluitend bewuste, aparte handelingen
    vereisen, geen echte authenticatie."""
    endpoint = str(opts.get("platform_endpoint") or "").strip() or PLATFORM_ENDPOINT_DEFAULT
    if endpoint.startswith("http://"):
        authorized = (
            bool(opts.get("insecure_test_mode"))
            and bool(str(opts.get("insecure_test_token") or "").strip())
            and os.environ.get("CT_ALLOW_INSECURE_TEST") == "1"
        )
        if not authorized:
            log(
                "WAARSCHUWING: platform_endpoint begint met http://, maar "
                "insecure_test_mode+insecure_test_token+CT_ALLOW_INSECURE_TEST "
                "zijn niet alle drie gezet — onbeveiligde verbindingen worden "
                "nooit impliciet toegestaan. Val terug op https voor dezelfde "
                "hostnaam."
            )
            endpoint = endpoint[len("http://"):]
        else:
            log("insecure_test_mode actief — platform_endpoint gebruikt http:// zonder TLS (uitsluitend voor geïsoleerde acceptatietests)")
    return endpoint


def supervisor_event(state: str, detail: str) -> None:
    try:
        with open("/run/supervisor_events", "w", encoding="utf-8") as f:
            f.write(f"status Connect-To is {state}: {detail}\n")
    except OSError:
        pass


# ── activatie ─────────────────────────────────────────────────────────────────

def activate(code: str, endpoint: str = PLATFORM_ENDPOINT_DEFAULT) -> dict:
    """Eenmalige activatie via platform-API.
    Genereert WireGuard-sleutelpaar lokaal, registreert publieke sleutel bij server.
    Bewaart alle verbindingsparameters persistent in /data/state.json.
    """
    # platform_endpoint mag ook een volledige URL zijn (http:// of https://)
    # voor acceptance-tests zonder DNS-wijzigingen of interne certificaten.
    if endpoint.startswith(("http://", "https://")):
        base = endpoint.rstrip("/")
        url = f"{base}/api/v1/activate"
        _host = endpoint.split("//", 1)[1].split("/")[0].split(":")[0]
        ctx_insecure = endpoint.startswith("http://")
    else:
        base = f"https://{endpoint}"
        url = f"{base}/api/v1/activate"
        # Bevinding 29-12-2026: resolve_platform_endpoint() strip een niet-
        # geautoriseerde "http://host:poort" terug tot kaal "host:poort"
        # (zonder schema), dat hier dus met poort binnenkomt. Zonder deze
        # split ging getaddrinfo() stuk op "host:poort" als hostnaam (zelfde
        # soort fout als eerder al gefixt in het hcdash-contract hierboven,
        # nu hier in de activatie-DNS-precheck zelf). Voor een kale hostnaam
        # zonder poort is dit een no-op.
        _host = endpoint.split(":")[0]
        ctx_insecure = False

    log(f"activatie: DNS-lookup voor {_host}…")
    try:
        _port = 80 if ctx_insecure else 443
        ip = socket.getaddrinfo(_host, _port, type=socket.SOCK_STREAM)[0][4][0]
        log(f"activatie: {_host} → {ip}")
    except socket.gaierror as exc:
        raise RuntimeError(f"DNS mislukt voor {_host}: {exc}") from exc

    log("activatie: WireGuard-sleutelpaar lokaal aanmaken…")
    private = subprocess.check_output(["wg", "genkey"], text=True).strip()
    public  = subprocess.check_output(["wg", "pubkey"], input=private, text=True).strip()

    log(f"activatie: verbinding met {url}…")
    # Bevinding 27-12-2026 (docs/HERMES_INTEGRATION_FINDINGS.md §7/§8):
    # dit platform kent nu twee activatiecontracten — hcdash's eigen
    # {code, wg_public} en api-v2's {activation_code, public_key} — zonder
    # vooraf te weten welke server dit verzoek daadwerkelijk ontvangt
    # (bepaald door `endpoint`, niet door deze code). Beide veldnamen in
    # hetzelfde verzoek sturen: een server die het ene paar niet kent,
    # negeert onbekende JSON-velden (standaardgedrag van zowel hcdash als
    # FastAPI/Pydantic hier, geverifieerd voor api-v2 in app/routers/
    # customers.py::ActivateRequest — geen `extra="forbid"`). `ha_url`
    # bewust NIET meegestuurd: geverifieerd dat app/services/activation.py
    # ::activate_customer() dat veld ontvangt maar nergens gebruikt — de
    # HA-poort wordt al server-zijdig vastgelegd bij het aanmaken van de
    # klant (hcdash_client.create_customer(slug, ha_port=8123)).
    body = json.dumps({
        "code": code, "wg_public": public,
        "activation_code": code, "public_key": public,
    }, separators=(",", ":")).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"connect-to-addon/{ADDON_VERSION}",
        },
    )
    ctx = None if ctx_insecure else build_ssl_context()
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as exc:
        body_txt = exc.read(256).decode(errors="replace")
        raise RuntimeError(f"HTTP {exc.code} van server: {body_txt}") from exc
    except urllib.error.URLError as exc:
        log_net_error("activatie", exc)
        raise RuntimeError(f"verbindingsfout: {exc.reason}") from exc

    # Twee bekende, reële responsvormen (zie de toelichting bij de
    # requestopbouw hierboven) — hcdash's `server_public`+losse `port`, of
    # api-v2's `server_public_key`+samengevoegde "host:port"-`endpoint`.
    # Op de aanwezigheid van `server_public_key` onderscheiden, niet op
    # welk `endpoint` is aangeroepen: dat zegt niets over wélke server
    # feitelijk antwoordt (bv. een reverse proxy/toekomstige migratie).
    if "server_public_key" in data:
        required = {"tunnel_ip", "server_public_key", "endpoint"}
        missing = required - set(data)
        if missing:
            raise RuntimeError(f"server-antwoord (api-v2-vorm) mist velden: {missing}")
        host, sep, port_txt = str(data["endpoint"]).rpartition(":")
        if not sep or not port_txt.isdigit():
            raise RuntimeError(f"onverwacht endpoint-formaat van server: {data['endpoint']!r}")
        server_public, endpoint_host, endpoint_port = data["server_public_key"], host, int(port_txt)
        customer_slug = data.get("slug", "")
        contract = "api-v2"
    else:
        required = {"tunnel_ip", "server_public", "endpoint", "port"}
        missing = required - set(data)
        if missing:
            raise RuntimeError(f"server-antwoord mist velden: {missing}")
        server_public, endpoint_port = data["server_public"], int(data["port"])
        endpoint_host = str(data["endpoint"])
        if ":" in endpoint_host:
            # Dit veld hoort een kale hostnaam te zijn (de poort komt apart
            # via `port` hierboven) — maar als de server hem toch met een
            # ingebakken poort stuurt (bv. een verkeerd ingestelde
            # HCDASH_ENDPOINT_HOST), slaat elke latere DNS-lookup
            # (check_dns()/diagnose()) structureel stuk, want "host:poort"
            # is geen geldige hostnaam voor getaddrinfo(). Zelfde defensieve
            # strip als bij de api-v2-vorm hierboven.
            log(f"WAARSCHUWING: server-endpoint '{endpoint_host}' bevat een poort — gestript naar hostnaam.")
            endpoint_host = endpoint_host.rsplit(":", 1)[0]
        customer_slug = data.get("customer_slug", "")
        contract = "hcdash"

    state = {
        "private_key":       private,
        "public_key":        public,
        "server_public_key": server_public,
        "address":           data["tunnel_ip"],
        "allowed_ips":       data.get("allowed_ips", ["10.77.0.1/32"]),
        "endpoint":          endpoint_host,
        "port":              endpoint_port,
        "keepalive":         int(data.get("keepalive", KEEPALIVE_DEFAULT)),
        "ha_url":            data.get("ha_url", ""),
        "customer_slug":     customer_slug,
        "heartbeat_token":   data.get("heartbeat_token", ""),
        # Welk contract tijdens activatie is herkend (zie hierboven) — nodig
        # zodat heartbeat() hieronder weet welke server-URL/-body-vorm te
        # gebruiken. Oude state.json-bestanden (vóór deze wijziging, v0.4.4-)
        # hebben dit veld niet: heartbeat() valt dan terug op "hcdash",
        # exact het gedrag van vóór deze fix.
        "contract":          contract,
        # Onthoud het http(s)-onderscheid van hierboven zodat heartbeat()
        # hieronder dezelfde keuze maakt — anders zou een geslaagde
        # onbeveiligde testactivatie alsnog bij elke heartbeat stuklopen op
        # een https-verzoek naar een server die alleen http aanbiedt. Oude
        # state.json-bestanden hebben dit veld niet: valt dan terug op
        # https, exact het gedrag van vóór deze fix.
        "insecure":          ctx_insecure,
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

    VEILIGHEIDSMODEL:
    De request bereikt hcdash via de WireGuard-tunnel (10.77.0.1:8088).
    De WireGuard-kernel heeft cryptografisch geverifieerd (Noise_IKpsk2) dat
    het pakket afkomstig is van de peer met AllowedIPs voor dit tunnel-IP.
    IP-isolatie is daarmee equivalent aan private-key-authenticatie — er is
    geen aanvullend 'bewijs' nodig (een hash van de publieke sleutel zou
    overigens géén bewijs van private-key-bezit zijn).

    Retourneert het plain token bij succes, anders None.

    BEKENDE BEPERKING (27-12-2026, zie docs/HERMES_INTEGRATION_FINDINGS.md
    §7/§8): dit roept altijd hcdash's eigen interne adres aan
    (10.77.0.1:8088), ongeacht `state["contract"]` — er bestaat nog geen
    equivalent herstelmechanisme bij api-v2. Voor een api-v2-klant die dit
    nodig heeft (zeldzaam: alleen als heartbeat_token ná een succesvolle
    activatie alsnog ontbreekt/corrupt raakt) faalt dit dus altijd — bewust
    niet zelf een nieuw, ongetest api-v2-endpoint hiervoor verzonnen.
    """
    import secrets as _sec

    if state.get("contract") == "api-v2":
        log("token-herstel overgeslagen: nog geen equivalent mechanisme bij api-v2 (zie connect_to.py::register_new_token)")
        return None

    tunnel_ip = state.get("address", "").split("/")[0]
    if not tunnel_ip:
        log("register-token: geen tunnel_ip bekend in state.json")
        return None

    new_token = _sec.token_hex(32)          # plain token — alleen lokaal
    new_hash  = hashlib.sha256(new_token.encode()).hexdigest()

    # Roep hcdash rechtstreeks aan via WireGuard server-IP (bypass Caddy)
    url  = "http://10.77.0.1:8088/api/v1/register-token"
    body = json.dumps({"new_token_hash": new_hash}, separators=(",", ":")).encode()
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




def heartbeat(state: dict) -> bool:
    """Stuur keepalive naar server; bearer = heartbeat_token uit state.json.

    Als er geen heartbeat_token is, skip heartbeat (tokenmigratieroutine
    regelt registratie — geen fallback op sha256(tunnel_ip), dat wordt
    door de server geweigerd).
    """
    token = state.get("heartbeat_token", "")
    if not token:
        log("heartbeat overgeslagen: geen token (token-migratie loopt of mislukt)")
        return False
    endpoint = state.get("endpoint", PLATFORM_ENDPOINT_DEFAULT)
    # 28-12-2026, gecorrigeerd (Gerards nachtopdracht — "verificatie van de
    # heartbeat-fix zonder afhankelijkheid van de tijdelijke poort-80-
    # oplossing" bracht dit aan het licht): state["port"] betekent NIET
    # hetzelfde voor elk contract. Bij het "api-v2"-contract komt het uit
    # een samengevoegde "host:port"-endpointstring die door die server
    # bewust als HTTP(S)-contactadres bedoeld is — daar hoort het wél in
    # de heartbeat-URL. Bij het "hcdash"-contract (VM160-acceptatie,
    # productie) is het DEZELFDE waarde als hcdash's eigen HCDASH_WG_PORT
    # (standaard 51820) — de WireGuard-UDP-poort voor de peerconfig, nooit
    # een HTTP-poort. Een eerdere versie van deze fix (commit f3b6fff)
    # voegde state["port"] voor BEIDE contracten toe aan de heartbeat-URL;
    # voor "hcdash" gaf dat een kapotte URL als https://host:51820/... —
    # een TCP/HTTPS-verbinding naar een UDP-WireGuard-poort, die altijd
    # faalt. hcdash's eigen architectuur verwacht hier juist GEEN
    # expliciete poort: Caddy front steeds de standaardpoorten (443 voor
    # https, 80 voor de bewuste insecure_test_mode-uitzondering) — de
    # kale hostnaam met het schema-standaardgedrag is hier correct, zoals
    # vóór f3b6fff.
    port = state.get("port") if state.get("contract") == "api-v2" else None
    netloc = f"{endpoint}:{port}" if port else endpoint
    # Zelfde http(s)-keuze als bij activate() hierboven onthouden (zie de
    # toelichting bij "insecure" in de state-opbouw) — anders zou een
    # geslaagde onbeveiligde testactivatie bij elke heartbeat alsnog een
    # https-verzoek sturen naar een server die alleen http aanbiedt.
    scheme = "http" if state.get("insecure") else "https"
    ctx = None if state.get("insecure") else build_ssl_context()
    # Zelfde onderscheid als in activate() hierboven — welk contract bij
    # deze activatie is herkend (ontbrekend bij een state.json van vóór
    # v0.4.4: valt dan terug op "hcdash", het oude, enige gedrag).
    if state.get("contract") == "api-v2":
        slug = state.get("customer_slug", "")
        url = f"{scheme}://{netloc}/api/v2/customers/{slug}/heartbeat"
        body = json.dumps({"heartbeat_token": token}, separators=(",", ":")).encode()
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"connect-to-addon/{ADDON_VERSION}",
        }
    else:
        url = f"{scheme}://{netloc}/api/v1/heartbeat"
        body = json.dumps(
            {"tunnel_ip": state.get("address", "").split("/")[0],
             "addon_version": ADDON_VERSION},
            separators=(",", ":"),
        ).encode()
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": f"connect-to-addon/{ADDON_VERSION}",
        }
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            resp.read()
        log("heartbeat OK")
        return True
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            log("heartbeat mislukt: 401 (token ongeldig/verlopen)")
            return "unauthorized"
        log(f"heartbeat mislukt: HTTP {exc.code}")
        return False
    except Exception as exc:
        log(f"heartbeat mislukt: {exc}")
        return False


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
    ha_port = resolve_ha_core_port()
    with _PROXY_LOCK:
        p = ProxyServer(tunnel_ip, HA_INTERNAL_HOST, ha_port)
        try:
            p.start()
            _PROXY_SERVER = p
        except OSError as exc:
            if exc.errno == 98:  # EADDRINUSE
                log(
                    f"HA-proxy: poort {ha_port} al in gebruik op {tunnel_ip} "
                    f"(HA core luistert al op 0.0.0.0:{ha_port} — geen proxy nodig, "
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

def _run(cmd: list, *, check=True, silent=False, timeout=SUBPROCESS_TIMEOUT_S) -> subprocess.CompletedProcess:
    """Hulpfunctie: run commando met begrensde timeout.

    Zonder timeout kan één vastgelopen 'ip'/'wg'-aanroep (zeldzaam, maar
    mogelijk bij netlink-problemen) de hele monitor-thread voor altijd
    blokkeren — de container blijft dan draaien, maar herstelt nooit meer.
    """
    kwargs: dict = dict(check=check, timeout=timeout)
    if silent:
        kwargs.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run(cmd, **kwargs)


def wg_down() -> None:
    """Verwijder wg0-interface en stop HA-proxy (idempotent)."""
    proxy_down()
    try:
        _run(["ip", "link", "del", "wg0"], check=False, silent=True)
    except subprocess.TimeoutExpired:
        log("wg_down: 'ip link del wg0' reageerde niet binnen de timeout")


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
    # Log de lokale UDP-poort (NAT-binding) direct na interface-activatie.
    try:
        _lp = subprocess.run(
            ["wg", "show", "wg0", "listen-port"],
            capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT_S,
        )
        listen_port = _lp.stdout.strip() or "onbekend"
        log(f"WireGuard NAT-binding — lokale UDP-poort: {listen_port}, endpoint: {state['endpoint']}:{port}")
    except Exception as _exc:
        log(f"WireGuard NAT-binding — listen-port opvragen mislukt: {_exc}")

    # Start TCP-proxy: tunnel-IP:8123 → homeassistant:8123
    # Maakt host_network overbodig; werkt ongeacht HA OS-firewall op de host.
    proxy_up(ip_only)


def handshake_age() -> int | None:
    try:
        out = subprocess.check_output(
            ["wg", "show", "wg0", "latest-handshakes"],
            text=True, timeout=SUBPROCESS_TIMEOUT_S,
        )
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and int(parts[1]) > 0:
                return int(time.time()) - int(parts[1])
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        pass
    return None


# ── diagnose: onderscheid tussen oorzaken van verbindingsverlies ─────────────

def check_dns(host: str) -> bool:
    """True als host oplosbaar is. Geen netwerktoegang nodig om dit te weten."""
    try:
        socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return True
    except socket.gaierror:
        return False


def check_platform_tcp(host: str, timeout: float = PLATFORM_TCP_CHECK_TIMEOUT_S) -> bool:
    """True als een kale TCP-verbinding naar host:443 lukt.

    Dit zegt niets over WireGuard zelf (ander protocol, andere poort) —
    het isoleert alleen of er in elk geval basis-internet/TLS-bereikbaarheid
    naar het platform is. Als dit werkt maar de WireGuard-handshake
    structureel niet, wijst dat specifiek richting een probleem met de
    UDP-poort (firewall/NAT) in plaats van "geen internet" of "server down".
    """
    try:
        with socket.create_connection((host, 443), timeout=timeout):
            return True
    except OSError:
        return False


def diagnose(state: dict, *, had_connection: bool, ever_handshake_this_cycle: bool,
             consecutive_full_failures: int) -> tuple[str, str]:
    """Bepaal een begrijpelijke status + diagnose na een mislukte cyclus.

    Onderscheidt (zie Fase 3 statusmodel):
    - internetverbinding_ontbreekt: DNS lukt niet.
    - server_onbereikbaar: DNS lukt, TCP:443 naar het platform niet.
    - handmatige_actie_vereist: platform wél bereikbaar via TCP:443, maar
      meerdere volledige cycli op rij geen enkele WireGuard-handshake —
      dat wijst op iets dat blind herhalen niet kan oplossen (bijv. UDP
      uitgaand geblokkeerd), dus tijd om dit duidelijk te melden in plaats
      van stilzwijgend te blijven "herstellen".
    - automatisch_herstellen: normale, verwachte tussentoestand.
    """
    host = state.get("endpoint") or PLATFORM_ENDPOINT_DEFAULT

    if not check_dns(host):
        return (
            "internetverbinding_ontbreekt",
            f"DNS-lookup voor {host} mislukt — controleer de internetverbinding van Home Assistant.",
        )

    if not check_platform_tcp(host):
        return (
            "server_onbereikbaar",
            f"{host} is niet bereikbaar via HTTPS — mogelijk een storing bij Connect-To. "
            f"Automatisch herstel blijft actief proberen.",
        )

    # NAT-wijziging: had eerder een werkende verbinding + platform bereikbaar →
    # waarschijnlijk een NAT/IP-adreswijziging (bijv. DHCP-herstart bij provider).
    # Directe herverbinding; geen wachttijd.
    if had_connection and ever_handshake_this_cycle:
        return (
            "nat_wijziging",
            "NAT-wijziging gedetecteerd — WireGuard-endpoint bijwerken en direct herverbinden.",
        )

    if not ever_handshake_this_cycle and consecutive_full_failures >= MANUAL_ACTION_CYCLES:
        return (
            "handmatige_actie_vereist",
            f"Internet en {host} zijn bereikbaar, maar er komt geen WireGuard-verbinding tot "
            f"stand na {consecutive_full_failures} pogingen. Dit wijst vaak op een firewall of "
            f"router die uitgaand UDP-verkeer blokkeert. Controleer de routerinstellingen of "
            f"neem contact op met support — automatisch herstel blijft ondertussen actief proberen.",
        )

    return ("automatisch_herstellen", "verbinding herstellen")


# ── hoofdlus ─────────────────────────────────────────────────────────────────

def monitor() -> None:
    log(f"Connect-To add-on v{ADDON_VERSION} gestart")

    # Lees configuratie — verplicht: activation_code. Optioneel:
    # platform_endpoint (zie PLATFORM_ENDPOINT_DEFAULT hierboven voor de
    # reden) — leeg/ontbrekend = ongewijzigd gedrag t.o.v. voorheen.
    opts = load_json(CONFIG, {})
    platform_endpoint = resolve_platform_endpoint(opts)
    log(f"platform: {platform_endpoint}")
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
                state = activate(code, platform_endpoint)
                break
            except Exception as exc:
                log(f"activatie mislukt (poging {attempt}): {exc}")
                set_status("error", f"activatie mislukt: {exc}")
                supervisor_event("error", "activatie mislukt")
                wait = _with_jitter(min(300, 10 * attempt))
                log(f"volgende poging over {wait:.0f}s")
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
    # Opeenvolgende volledige cycli zónder ooit een handshake — reset zodra
    # een handshake wél lukt. Onderscheidt "nooit verbonden gekregen" van
    # "was verbonden, nu tijdelijk kwijt" (zie diagnose()).
    consecutive_full_failures = 0
    consecutive_unauthorized  = 0

    while True:
        attempts += 1
        first_hs = False  # Eerste handshake nog niet gezien deze cyclus
        try:
            log(f"WireGuard opbrengen (poging {attempts})…")
            wg_up(state)
            # Nog geen handshake bevestigd — expliciet onderscheiden van "online",
            # zodat status niet "tunnel actief" claimt vóórdat dat ook zo is.
            set_status(
                "verbinding_instellen", "wireguard-interface actief, wacht op handshake",
                endpoint=state.get("endpoint"),
                address=state.get("address"),
                ha_url=state.get("ha_url"),
                attempts=attempts,
            )
            supervisor_event("verbinding_instellen", "handshake afwachten")

            # Watchdog: 90s grace-periode voor eerste handshake (NAT-setup, roaming).
            # Daarna maximaal HANDSHAKE_MAX_AGE seconden zonder handshake.
            # Geen wg0-herstart tijdens grace-periode — dat verlengt de setup juist.
            wg_up_at = time.time()

            while True:
                time.sleep(15)
                with LOCK:
                    STATUS["last_tick"] = int(time.time())
                age = handshake_age()
                elapsed = time.time() - wg_up_at

                if age is not None:
                    # Handshake gezien — grace-periode voorbij
                    if not first_hs:
                        if attempts > 1:
                            log(f"Herverbinding geslaagd na {elapsed:.0f}s ✓ (poging {attempts})")
                        else:
                            log(f"Eerste WireGuard-handshake na {elapsed:.0f}s ✓")
                        first_hs = True
                        consecutive_full_failures = 0
                        set_status(
                            "online", "tunnel actief",
                            endpoint=state.get("endpoint"),
                            address=state.get("address"),
                            ha_url=state.get("ha_url"),
                            attempts=attempts,
                        )
                        supervisor_event("online", "tunnel actief")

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
                    result = heartbeat(state)
                    heartbeat_at = time.time()
                    if result == "unauthorized":
                        consecutive_unauthorized += 1
                        if consecutive_unauthorized >= 3:
                            set_status(
                                "authenticatieprobleem",
                                "heartbeat-token wordt geweigerd door de server — "
                                "tunnel blijft actief, maar status wordt mogelijk niet bijgewerkt",
                                attempts=attempts,
                            )
                    elif result is True:
                        consecutive_unauthorized = 0
                        if STATUS["state"] != "online":
                            set_status(
                                "online", "tunnel actief",
                                endpoint=state.get("endpoint"), address=state.get("address"),
                                ha_url=state.get("ha_url"), attempts=attempts,
                            )

        except Exception as exc:
            if not first_hs:
                consecutive_full_failures += 1
            else:
                consecutive_full_failures = 0

            new_state, detail = diagnose(
                state,
                had_connection=first_hs,
                ever_handshake_this_cycle=first_hs,
                consecutive_full_failures=consecutive_full_failures,
            )
            # Bij een verbinding die eerder al werkte en nu kortstondig wegvalt,
            # is "tijdelijk offline" eerlijker dan meteen "automatisch herstellen"
            # te claimen vóórdat er ook maar één hersteller poging is gedaan.
            if new_state == "automatisch_herstellen" and first_hs:
                new_state = "tijdelijk_offline"

            if new_state == "nat_wijziging":
                backoff = 0
                log(f"NAT-wijziging gedetecteerd — directe herverbinding (geen wachttijd)")
            else:
                cycle_pos = (attempts - 1) % (BACKOFF_CYCLE + 1)
                if cycle_pos < BACKOFF_CYCLE:
                    backoff = _with_jitter(BACKOFF_RETRY_S)
                else:
                    backoff = _with_jitter(BACKOFF_PAUSE_S)
                log(f"tunnelfout: {exc} — {detail} — herstelactie over {backoff:.0f}s")
            set_status(new_state, detail, attempts=attempts)
            supervisor_event(new_state, detail)
            with LOCK:
                STATUS["last_tick"] = int(time.time())
            if backoff > 0:
                time.sleep(backoff)
            attempts = min(attempts, 12)


# ── HTTP health-endpoint ──────────────────────────────────────────────────────

#: Altijd gezond, ongeacht hoelang de add-on er al in zit — normale
#: rusttoestanden, of een toestand waarin de tunnel zelf nog werkt.
_HEALTHY_STATES = {"starting", "waiting", "verbinding_instellen", "online", "authenticatieprobleem"}
#: Verwachte tussentoestanden tijdens zelfherstel — pas na lange tijd in
#: dezelfde toestand concluderen we "unhealthy", zodat Docker/Supervisor
#: niet ingrijpt terwijl onze eigen herstellus nog netjes bezig is.
_RECOVERING_GRACE_S = 600


def is_healthy(status: dict, now: float) -> bool:
    if now - status.get("last_tick", 0) > LOOP_STALE_THRESHOLD_S:
        # De monitor-lus zelf is te lang niet bijgewerkt — mogelijk
        # vastgelopen, ook al toont "state" nog een oude, gezonde waarde.
        return False
    if status["state"] in _HEALTHY_STATES:
        return True
    if status["state"] == "error":
        return False
    # tijdelijk_offline / automatisch_herstellen / internetverbinding_ontbreekt /
    # server_onbereikbaar / handmatige_actie_vereist: geef het zelfherstel
    # eerst de kans, pas daarna "unhealthy" melden.
    return (now - status.get("since", 0)) < _RECOVERING_GRACE_S


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/healthz":
            with LOCK:
                ok   = is_healthy(STATUS, time.time())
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
