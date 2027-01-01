import importlib.util
import json
import pathlib
import re
import socket
import time

ROOT = pathlib.Path(__file__).parents[1] / "connect_to" / "rootfs" / "connect_to.py"
spec = importlib.util.spec_from_file_location("connect_to", ROOT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_state_is_private_and_atomic(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    state = {"private_key": "PRIV", "public_key": "PUB", "address": "10.77.1.6/32"}
    mod.save_json(mod.STATE, state)
    assert mod.load_json(mod.STATE, {}) == state
    assert not list(tmp_path.glob("*.tmp"))


def test_status_health_contract():
    assert set(mod.STATUS) == {
        "state", "detail", "since", "endpoint", "address", "ha_url",
        "handshake", "attempts", "last_tick",
    }
    assert mod.CODE_RE.fullmatch("ABCDEFGH234567AB")
    # Verbreed 30-12-2026 (praktijktest VM155): ook een echte, 32-tekens
    # hcdash-geprovisioneerde code (lowercase hex, na .upper() hier getest)
    # moet lokaal geaccepteerd worden -- vóór deze fix weigerde de add-on
    # zelf zo'n geldige code al, nog vóór enig serververzoek.
    assert mod.CODE_RE.fullmatch("86861FDD40F3F20BABCCE06301284E22")
    assert not mod.CODE_RE.fullmatch("SHORT")
    assert not mod.CODE_RE.fullmatch("HEEFT-EEN-ONGELDIG-TEKEN-ERIN!!")


def test_get_activation_code_accepts_real_hcdash_format():
    """Reproductie van de daadwerkelijke praktijktest-fout (VM155, 30-12-2026):
    een echte, bij een echte proefklant uitgegeven hcdash-activatiecode werd
    door deze functie geweigerd vóór er ooit contact met de server was."""
    assert mod.get_activation_code({"activation_code": "86861fdd40f3f20babcce06301284e22"}) == "86861FDD40F3F20BABCCE06301284E22"
    assert mod.get_activation_code({"activation_code": ""}) is None
    try:
        mod.get_activation_code({"activation_code": "TE-KORT"})
        assert False, "had ValueError moeten geven"
    except ValueError:
        pass


# ── diagnose(): onderscheid tussen oorzaken van verbindingsverlies ──────────

def test_diagnose_no_dns_means_no_internet(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: False)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: False)
    state, detail = mod.diagnose({}, had_connection=False, ever_handshake_this_cycle=False, consecutive_full_failures=1)
    assert state == "internetverbinding_ontbreekt"


def test_diagnose_dns_ok_tcp_fails_means_server_unreachable(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: True)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: False)
    state, detail = mod.diagnose({}, had_connection=False, ever_handshake_this_cycle=False, consecutive_full_failures=1)
    assert state == "server_onbereikbaar"


def test_diagnose_reachable_but_never_handshaked_eventually_needs_manual_action(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: True)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: True)

    # Onder de drempel: gewoon "automatisch herstellen", geen escalatie.
    state, _ = mod.diagnose(
        {}, had_connection=False, ever_handshake_this_cycle=False,
        consecutive_full_failures=mod.MANUAL_ACTION_CYCLES - 1,
    )
    assert state == "automatisch_herstellen"

    # Op/boven de drempel, ondanks dat internet en platform bereikbaar zijn
    # (zoals bij een firewall/NAT die alleen UDP blokkeert): duidelijke melding.
    state, detail = mod.diagnose(
        {}, had_connection=False, ever_handshake_this_cycle=False,
        consecutive_full_failures=mod.MANUAL_ACTION_CYCLES,
    )
    assert state == "handmatige_actie_vereist"
    assert "UDP" in detail or "firewall" in detail or "router" in detail


def test_diagnose_reachable_and_handshaked_before_is_just_recovering(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: True)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: True)
    state, _ = mod.diagnose(
        {}, had_connection=False, ever_handshake_this_cycle=True, consecutive_full_failures=0,
    )
    assert state == "automatisch_herstellen"


# ── is_healthy(): /healthz mag geen oude status eindeloos als gezond tonen ──

def _status(**over):
    now = int(time.time())
    base = dict(state="online", detail="", since=now, endpoint=None, address=None,
                ha_url=None, handshake=1, attempts=1, last_tick=now)
    base.update(over)
    return base


def test_is_healthy_true_for_normal_states():
    now = time.time()
    assert mod.is_healthy(_status(state="online", since=now, last_tick=now), now)
    assert mod.is_healthy(_status(state="waiting", since=now, last_tick=now), now)
    assert mod.is_healthy(_status(state="verbinding_instellen", since=now, last_tick=now), now)


def test_is_healthy_false_when_loop_is_stale_even_if_state_looks_fine():
    now = time.time()
    stale_tick = now - mod.LOOP_STALE_THRESHOLD_S - 1
    assert not mod.is_healthy(_status(state="online", since=now, last_tick=stale_tick), now)


def test_is_healthy_gives_grace_period_before_flagging_recovery_states():
    now = time.time()
    just_started = now - 5
    assert mod.is_healthy(
        _status(state="automatisch_herstellen", since=just_started, last_tick=now), now,
    )


def test_is_healthy_false_after_long_unresolved_recovery():
    now = time.time()
    long_ago = now - mod._RECOVERING_GRACE_S - 1
    assert not mod.is_healthy(
        _status(state="handmatige_actie_vereist", since=long_ago, last_tick=now), now,
    )


def test_is_healthy_false_for_config_error():
    now = time.time()
    assert not mod.is_healthy(_status(state="error", since=now, last_tick=now), now)


# ── check_dns / check_platform_tcp: moeten nooit crashen op een slechte host ─

def test_check_dns_false_for_unresolvable_host():
    assert mod.check_dns("this-host-does-not-exist.invalid") is False


def test_check_platform_tcp_false_when_nothing_listens():
    # 192.0.2.0/24 is TEST-NET-1 (RFC 5737): gegarandeerd niet routeerbaar/bereikbaar.
    assert mod.check_platform_tcp("192.0.2.1", timeout=1) is False


def test_check_platform_tcp_true_against_local_listener(monkeypatch):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    real_create_connection = socket.create_connection
    monkeypatch.setattr(
        mod.socket, "create_connection",
        lambda addr, timeout: real_create_connection(("127.0.0.1", port), timeout=timeout),
    )
    try:
        assert mod.check_platform_tcp("ignored", timeout=1) is True
    finally:
        srv.close()


def test_backoff_jitter_stays_within_configured_fraction():
    """
    Nacht-sprint-audit 26-12-2026 (sectie 7): zonder jitter retryen alle
    klanten die door dezelfde gedeelde storing getroffen zijn in exact
    dezelfde seconde — een thundering herd zodra de server weer bereikbaar
    is. _with_jitter() moet rond de basiswaarde spreiden, nooit negatief
    worden, en de basiswaarde zelf nooit exact teruggeven bij voldoende
    herhaling (anders was de jitter zelf kapot/een no-op).
    """
    base = mod.BACKOFF_RETRY_S
    spread = base * mod.BACKOFF_JITTER_FRACTION
    samples = [mod._with_jitter(base) for _ in range(200)]
    assert all(base - spread <= s <= base + spread for s in samples)
    assert len(set(samples)) > 1


def test_backoff_jitter_zero_stays_zero():
    # NAT-wijziging: bewust 0s wachten (directe herverbinding) — jitter mag
    # daar nooit per ongeluk een wachttijd van introduceren.
    assert mod._with_jitter(0) == 0


def test_resolve_platform_endpoint_falls_back_to_default_when_empty():
    assert mod.resolve_platform_endpoint({}) == mod.PLATFORM_ENDPOINT_DEFAULT
    assert mod.resolve_platform_endpoint({"platform_endpoint": ""}) == mod.PLATFORM_ENDPOINT_DEFAULT
    assert mod.resolve_platform_endpoint({"platform_endpoint": "   "}) == mod.PLATFORM_ENDPOINT_DEFAULT


def test_resolve_platform_endpoint_uses_configured_value_when_set():
    assert mod.resolve_platform_endpoint({"platform_endpoint": "api.connect-to.nl"}) == "api.connect-to.nl"
    # Omringende spaties (kopieer/plakfout in de add-on-configuratie) mogen niet
    # een subtiel andere host opleveren dan bedoeld.
    assert mod.resolve_platform_endpoint({"platform_endpoint": "  api.connect-to.nl  "}) == "api.connect-to.nl"


def test_resolve_platform_endpoint_never_honors_plain_http_without_both_test_flags(monkeypatch):
    """VEILIGHEIDSGRENS (27-12-2026): een commerciële klant die per ongeluk
    'http://...' invult, mag nooit zijn activatiecode in platte tekst
    versturen — zonder insecure_test_mode+insecure_test_token wordt dit
    altijd teruggezet naar de kale hostnaam (activate() valt dan terug op
    https). CT_ALLOW_INSECURE_TEST hier ook gezet, om specifiek alleen de
    twee OPTIONS-vlaggen te testen (de env-var-eis heeft zijn eigen test
    hieronder)."""
    monkeypatch.setenv("CT_ALLOW_INSECURE_TEST", "1")
    assert mod.resolve_platform_endpoint({"platform_endpoint": "http://evil.example.com"}) == "evil.example.com"
    assert mod.resolve_platform_endpoint({"platform_endpoint": "http://127.0.0.1:9000", "insecure_test_mode": True}) == "127.0.0.1:9000"
    assert mod.resolve_platform_endpoint({"platform_endpoint": "http://127.0.0.1:9000", "insecure_test_token": "abc"}) == "127.0.0.1:9000"
    assert mod.resolve_platform_endpoint({"platform_endpoint": "http://127.0.0.1:9000", "insecure_test_mode": True, "insecure_test_token": ""}) == "127.0.0.1:9000"


def test_resolve_platform_endpoint_never_honors_plain_http_without_the_env_var(monkeypatch):
    """28-12-2026 (Gerards nachtopdracht): Home Assistant kan losse
    optionele schemavelden niet voor een klant verbergen in de
    Configuratie-tab — insecure_test_mode/insecure_test_token zijn dus
    gewoon zichtbaar/instelbaar voor iedere installateur. De derde eis
    (CT_ALLOW_INSECURE_TEST=1 als container-omgevingsvariabele) is het
    enige deel dat een klant via de Supervisor-UI structureel niet kan
    zetten. Zonder deze env-var moet http:// altijd worden geweigerd,
    ook als BEIDE options-vlaggen correct gezet zijn."""
    monkeypatch.delenv("CT_ALLOW_INSECURE_TEST", raising=False)
    result = mod.resolve_platform_endpoint({
        "platform_endpoint": "http://127.0.0.1:9000",
        "insecure_test_mode": True,
        "insecure_test_token": "hermes-isolated-test-2026",
    })
    assert result == "127.0.0.1:9000"


def test_resolve_platform_endpoint_honors_plain_http_only_with_all_three_flags_set(monkeypatch):
    monkeypatch.setenv("CT_ALLOW_INSECURE_TEST", "1")
    result = mod.resolve_platform_endpoint({
        "platform_endpoint": "http://127.0.0.1:9000",
        "insecure_test_mode": True,
        "insecure_test_token": "hermes-isolated-test-2026",
    })
    assert result == "http://127.0.0.1:9000"


def test_resolve_platform_endpoint_always_honors_explicit_https():
    """https:// moet altijd werken, ongeacht de test-vlaggen — dit is nooit
    het onveilige pad."""
    assert mod.resolve_platform_endpoint({"platform_endpoint": "https://api.connect-to.nl:8443"}) == "https://api.connect-to.nl:8443"


def test_existing_installation_heartbeat_unaffected_by_default_endpoint_change(monkeypatch):
    """Achterwaartse compatibiliteit (Gerards expliciete aandachtspunt bij
    CONN-0018, 28-12-2026): PLATFORM_ENDPOINT_DEFAULT is gewijzigd van zijn
    persoonlijke domein naar het algemene platform-adres. heartbeat() leest
    altijd het al-opgeslagen `state["endpoint"]` (vastgelegd bij activatie,
    zie activate()) en roept resolve_platform_endpoint()/PLATFORM_ENDPOINT_
    DEFAULT nooit opnieuw aan -- een bestaande, al geactiveerde installatie
    (zoals Gerards eigen) blijft dus altijd zijn eigen, oorspronkelijke
    endpoint gebruiken, ongeacht wat de standaardwaarde later wordt."""
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(mod, "PLATFORM_ENDPOINT_DEFAULT", "een-heel-ander-adres.example.invalid")

    ok = mod.heartbeat({"heartbeat_token": "TOK-OLD", "endpoint": "gerard.connect-to.nl", "address": "10.77.1.6/32", "contract": "hcdash"})
    assert ok is True
    assert captured["url"] == "https://gerard.connect-to.nl/api/v1/heartbeat"


# ── activate(): twee reële, onderling verschillende servercontracten ───────
# (bevinding 27-12-2026, docs/HERMES_INTEGRATION_FINDINGS.md §7/§8) ─────────

class _FakeUrlopenResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _patch_activate_plumbing(monkeypatch, response_payload, captured_requests=None):
    monkeypatch.setattr(mod.socket, "getaddrinfo", lambda host, port, type=None: [(None, None, None, None, ("1.2.3.4", 443))])

    def fake_check_output(args, text=False, input=None):
        if args[:2] == ["wg", "genkey"]:
            return "PRIVATEKEY\n"
        if args[:2] == ["wg", "pubkey"]:
            return "PUBLICKEY\n"
        raise AssertionError(f"onverwachte subprocess-aanroep: {args}")

    monkeypatch.setattr(mod.subprocess, "check_output", fake_check_output)

    def fake_urlopen(req, timeout=None, context=None):
        if captured_requests is not None:
            captured_requests.append(json.loads(req.data.decode()))
        return _FakeUrlopenResponse(response_payload)

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)


def test_activate_request_sends_both_known_field_name_sets(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    requests = []
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.1.6", "server_public": "SRVPUB", "endpoint": "tunnel.connect-to.nl", "port": 51820,
    }, captured_requests=requests)

    mod.activate("ABCDEFGH234567AB", endpoint="tunnel.connect-to.nl")

    assert requests == [{
        "code": "ABCDEFGH234567AB", "wg_public": "PUBLICKEY",
        "activation_code": "ABCDEFGH234567AB", "public_key": "PUBLICKEY",
    }]


def test_activate_parses_hcdash_style_response(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.1.6", "server_public": "SRVPUBHC", "endpoint": "gerard.connect-to.nl", "port": 51820,
        "customer_slug": "gerard",
    })

    state = mod.activate("ABCDEFGH234567AB", endpoint="gerard.connect-to.nl")

    assert state["server_public_key"] == "SRVPUBHC"
    assert state["endpoint"] == "gerard.connect-to.nl"
    assert state["port"] == 51820
    assert state["customer_slug"] == "gerard"
    assert state["address"] == "10.77.1.6"


def test_activate_strips_port_from_hcdash_endpoint_if_server_misconfigured(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.1.6", "server_public": "SRVPUBHC",
        "endpoint": "10.250.0.160:8188", "port": 51820,
        "customer_slug": "gerard",
    })

    state = mod.activate("ABCDEFGH234567AB", endpoint="gerard.connect-to.nl")

    assert state["endpoint"] == "10.250.0.160"
    assert state["port"] == 51820
    assert mod.check_dns(state["endpoint"]) in (True, False)  # geen crash op "host:poort"


def test_activate_parses_api_v2_style_response(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.9.20", "server_public_key": "SRVPUBV2",
        "endpoint": "tunnel.connect-to.nl:51820", "heartbeat_token": "HBTOKEN",
        "slug": "klant-abc", "domain": "klant-abc.connect-to.nl",
    })

    state = mod.activate("ABCDEFGH234567AB", endpoint="api.connect-to.nl")

    assert state["server_public_key"] == "SRVPUBV2"
    assert state["endpoint"] == "tunnel.connect-to.nl"
    assert state["port"] == 51820
    assert state["customer_slug"] == "klant-abc"
    assert state["heartbeat_token"] == "HBTOKEN"
    assert state["address"] == "10.77.9.20"


def test_activate_rejects_api_v2_response_with_malformed_endpoint(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.9.20", "server_public_key": "SRVPUBV2", "endpoint": "geen-poort-hier",
    })

    try:
        mod.activate("ABCDEFGH234567AB", endpoint="api.connect-to.nl")
        assert False, "had moeten falen op het ontbrekende poortnummer"
    except RuntimeError as exc:
        assert "endpoint-formaat" in str(exc)


def test_activate_marks_contract_for_later_heartbeat_routing(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.9.20", "server_public_key": "SRVPUBV2", "endpoint": "api.connect-to.nl:51820",
    })
    state = mod.activate("ABCDEFGH234567AB", endpoint="api.connect-to.nl")
    assert state["contract"] == "api-v2"

    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state2.json"))
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.1.6", "server_public": "SRVPUBHC", "endpoint": "gerard.connect-to.nl", "port": 51820,
    })
    state2 = mod.activate("ABCDEFGH234567AB", endpoint="gerard.connect-to.nl")
    assert state2["contract"] == "hcdash"


# ── heartbeat(): zelfde contractonderscheid als activate() ─────────────────

def test_heartbeat_uses_hcdash_bearer_contract_when_marked_hcdash(monkeypatch):
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        captured["headers"] = {k.lower(): v for k, v in req.headers.items()}
        captured["body"] = json.loads(req.data.decode())
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    ok = mod.heartbeat({"heartbeat_token": "TOK1", "endpoint": "gerard.connect-to.nl", "address": "10.77.1.6/32", "contract": "hcdash"})
    assert ok is True
    assert captured["url"] == "https://gerard.connect-to.nl/api/v1/heartbeat"
    assert captured["headers"]["authorization"] == "Bearer TOK1"
    assert captured["body"] == {"tunnel_ip": "10.77.1.6", "addon_version": mod.ADDON_VERSION}


def test_heartbeat_uses_api_v2_token_in_body_when_marked_api_v2(monkeypatch):
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        captured["headers"] = {k.lower(): v for k, v in req.headers.items()}
        captured["body"] = json.loads(req.data.decode())
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    ok = mod.heartbeat({"heartbeat_token": "TOK2", "endpoint": "api.connect-to.nl", "address": "10.77.9.20/32", "customer_slug": "klant-xyz", "contract": "api-v2"})
    assert ok is True
    assert captured["url"] == "https://api.connect-to.nl/api/v2/customers/klant-xyz/heartbeat"
    assert "authorization" not in captured["headers"]
    assert captured["body"] == {"heartbeat_token": "TOK2"}


def test_heartbeat_defaults_to_hcdash_contract_for_old_state_without_the_field(monkeypatch):
    """Een state.json van vóór v0.4.4 (geen "contract"-sleutel) mag niet
    plots een andere URL/body-vorm gebruiken — exact het oude gedrag."""
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    mod.heartbeat({"heartbeat_token": "TOK3", "endpoint": "gerard.connect-to.nl", "address": "10.77.1.6/32"})
    assert captured["url"] == "https://gerard.connect-to.nl/api/v1/heartbeat"


def test_heartbeat_ignores_wg_port_for_hcdash_contract(monkeypatch):
    """28-12-2026, gecorrigeerd: bij het "hcdash"-contract is state["port"]
    hcdash's eigen HCDASH_WG_PORT (de WireGuard-UDP-poort voor de
    peerconfig, standaard 51820) — géén HTTP-poort. Een eerdere versie van
    deze fix (f3b6fff) voegde dat getal toch aan de heartbeat-URL toe,
    wat een kapotte https://host:51820/... zou opleveren (een TCP/HTTPS-
    verbinding naar een UDP-poort, altijd mislukt). hcdash front altijd
    standaardpoorten via Caddy (443/80) — hier hoort dus GEEN expliciete
    poort in de URL te staan, ongeacht wat state["port"] toevallig bevat."""
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    mod.heartbeat({"heartbeat_token": "TOK-ACC", "endpoint": "10.250.0.160",
                   "port": 51820, "address": "10.78.1.2/32", "contract": "hcdash"})
    assert captured["url"] == "https://10.250.0.160/api/v1/heartbeat"


def test_heartbeat_keeps_configured_port_api_v2_contract(monkeypatch):
    """Zelfde fix, maar voor de api-v2-contractvorm van de heartbeat-URL."""
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    mod.heartbeat({"heartbeat_token": "TOK-ACC2", "endpoint": "10.250.0.160", "port": 8189,
                   "address": "10.78.1.6/32", "customer_slug": "klant-acc", "contract": "api-v2"})
    assert captured["url"] == "https://10.250.0.160:8189/api/v2/customers/klant-acc/heartbeat"


def test_heartbeat_without_port_field_keeps_old_behaviour(monkeypatch):
    """Een state.json van vóór deze fix heeft geen "port"-sleutel — moet
    exact het oude gedrag houden (geen poort in de URL, standaardpoort van
    het schema)."""
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    mod.heartbeat({"heartbeat_token": "TOK-OLD2", "endpoint": "gerard.connect-to.nl",
                   "address": "10.77.1.6/32", "contract": "hcdash"})
    assert captured["url"] == "https://gerard.connect-to.nl/api/v1/heartbeat"


def test_register_new_token_skips_for_api_v2_contract(monkeypatch):
    """Nog geen equivalent herstelmechanisme bij api-v2 — mag nooit
    hcdash's interne 10.77.0.1:8088-adres aanroepen voor zo'n klant."""
    def fail_if_called(req, timeout=None):
        raise AssertionError("mag niet aangeroepen worden voor een api-v2-klant")

    monkeypatch.setattr(mod.urllib.request, "urlopen", fail_if_called)
    result = mod.register_new_token({"contract": "api-v2", "address": "10.77.9.20/32"})
    assert result is None


# ── endpoint als volledige http(s)-URL (acceptance-tests zonder DNS/TLS) ───

def test_activate_accepts_a_plain_http_url_as_endpoint_for_insecure_testing(monkeypatch, tmp_path):
    """platform_endpoint mag een volledige http://host:poort-URL zijn,
    zodat een isolatietest zonder DNS-wijzigingen of interne certificaten
    kan — de DNS-lookup/TCP-verbinding moet dan de kale host gebruiken,
    niet de hele URL, en er mag geen TLS-context meegegeven worden."""
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    captured_hosts = []

    def fake_getaddrinfo(host, port, type=None):
        captured_hosts.append((host, port))
        return [(None, None, None, None, ("1.2.3.4", port))]

    monkeypatch.setattr(mod.socket, "getaddrinfo", fake_getaddrinfo)
    captured_requests = []
    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.9.20", "server_public_key": "SRVPUBV2", "endpoint": "127.0.0.1:51820",
    }, captured_requests=captured_requests)
    # _patch_activate_plumbing herstelt socket.getaddrinfo naar een vaste
    # lambda — opnieuw overschrijven na die aanroep zodat de host/poort
    # bruikbaar vastgelegd worden voor deze test.
    monkeypatch.setattr(mod.socket, "getaddrinfo", fake_getaddrinfo)
    captured_ctx = {}
    real_urlopen = mod.urllib.request.urlopen

    def fake_urlopen_capture_ctx(req, timeout=None, context=None):
        captured_ctx["context"] = context
        captured_ctx["url"] = req.full_url
        return real_urlopen(req, timeout=timeout, context=context)

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen_capture_ctx)

    state = mod.activate("ABCDEFGH234567AB", endpoint="http://127.0.0.1:9000")

    assert captured_hosts == [("127.0.0.1", 80)]
    assert captured_ctx["url"] == "http://127.0.0.1:9000/api/v1/activate"
    assert captured_ctx["context"] is None
    assert state["insecure"] is True


def test_activate_strips_port_from_bare_host_port_endpoint_no_scheme(monkeypatch, tmp_path):
    """Bevinding 29-12-2026 (live reproductie op VM155, v0.4.7): wanneer
    resolve_platform_endpoint() een niet-geautoriseerde "http://host:poort"
    terugzet, levert dat een kale "host:poort"-string op (zonder schema).
    activate()'s else-tak (geen http(s)://-prefix) gebruikte die string
    toen ongewijzigd als hostnaam voor getaddrinfo(), wat altijd stukliep
    ("host:poort" is geen geldige hostnaam). Moet nu de poort negeren voor
    de DNS-host, maar 'm wel gebruiken in de https://-basis-URL zelf."""
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    captured_hosts = []

    def fake_getaddrinfo(host, port, type=None):
        if ":" in host:
            raise mod.socket.gaierror(-2, "Name does not resolve")
        captured_hosts.append((host, port))
        return [(None, None, None, None, ("1.2.3.4", port))]

    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.78.1.6", "server_public_key": "SRVPUBV2", "endpoint": "10.250.0.160:8188",
    })
    monkeypatch.setattr(mod.socket, "getaddrinfo", fake_getaddrinfo)
    captured_ctx = {}
    real_urlopen = mod.urllib.request.urlopen

    def fake_urlopen_capture(req, timeout=None, context=None):
        captured_ctx["url"] = req.full_url
        return real_urlopen(req, timeout=timeout, context=context)

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen_capture)

    state = mod.activate("ABCDEFGH234567AB", endpoint="10.250.0.160:8188")

    assert captured_hosts == [("10.250.0.160", 443)]
    assert captured_ctx["url"] == "https://10.250.0.160:8188/api/v1/activate"
    assert state["insecure"] is False


def test_activate_accepts_a_full_https_url_as_endpoint(monkeypatch, tmp_path):
    """Een expliciete https://-URL werkt ook (niet alleen kale hostnamen)
    en blijft gewoon de echte TLS-context gebruiken."""
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))

    def fake_getaddrinfo(host, port, type=None):
        return [(None, None, None, None, ("1.2.3.4", port))]

    _patch_activate_plumbing(monkeypatch, {
        "tunnel_ip": "10.77.9.20", "server_public_key": "SRVPUBV2", "endpoint": "127.0.0.1:51820",
    })
    monkeypatch.setattr(mod.socket, "getaddrinfo", fake_getaddrinfo)
    captured_ctx = {}
    real_urlopen = mod.urllib.request.urlopen

    def fake_urlopen_capture_ctx(req, timeout=None, context=None):
        captured_ctx["context"] = context
        captured_ctx["url"] = req.full_url
        return real_urlopen(req, timeout=timeout, context=context)

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen_capture_ctx)

    state = mod.activate("ABCDEFGH234567AB", endpoint="https://test.connect-to.nl:8443")

    assert captured_ctx["url"] == "https://test.connect-to.nl:8443/api/v1/activate"
    assert captured_ctx["context"] is not None
    assert state["insecure"] is False


def test_heartbeat_uses_http_without_tls_when_state_marked_insecure(monkeypatch):
    """Na een geslaagde onbeveiligde testactivatie moet heartbeat() ook
    http gebruiken — anders loopt elke heartbeat na een geslaagde
    testactivatie alsnog vast op een https-verzoek naar een server die
    alleen http aanbiedt."""
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        captured["context"] = context
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    ok = mod.heartbeat({
        "heartbeat_token": "TOK4", "endpoint": "127.0.0.1:9000", "address": "10.77.9.20/32",
        "customer_slug": "klant-test", "contract": "api-v2", "insecure": True,
    })
    assert ok is True
    assert captured["url"] == "http://127.0.0.1:9000/api/v2/customers/klant-test/heartbeat"
    assert captured["context"] is None


def test_heartbeat_defaults_to_https_when_insecure_field_is_absent(monkeypatch):
    """Een state.json van vóór deze wijziging heeft geen 'insecure'-veld —
    moet gewoon https blijven gebruiken, exact het oude gedrag."""
    captured = {}

    class _Resp:
        def read(self):
            return b"{}"
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        captured["context"] = context
        return _Resp()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)

    mod.heartbeat({"heartbeat_token": "TOK5", "endpoint": "gerard.connect-to.nl", "address": "10.77.1.6/32"})
    assert captured["url"] == "https://gerard.connect-to.nl/api/v1/heartbeat"
    assert captured["context"] is not None


def test_config_yaml_watchdog_port_matches_healthz_server_port():
    """Regressietest (28-12-2026, gevonden bij reconciliatie met de parallelle
    v0.4.0/v0.4.1-tak): config.yaml's 'watchdog:' URL wees naar poort 8099,
    terwijl de /healthz-server in connect_to.py (main()) op 8080 luistert --
    Supervisor's watchdog-check zou hierdoor nooit verbinding krijgen en de
    add-on continu als 'unhealthy' herstarten. config.yaml en de main()-
    broncode moeten dus altijd dezelfde poort gebruiken."""
    config_path = pathlib.Path(__file__).parents[1] / "connect_to" / "config.yaml"
    config_text = config_path.read_text()
    m = re.search(r"^watchdog:\s*http://\[HOST\]:(\d+)/healthz\s*$", config_text, re.M)
    assert m, "verwacht 'watchdog: http://[HOST]:<poort>/healthz' in config.yaml"
    config_port = int(m.group(1))

    source_text = ROOT.read_text()
    m2 = re.search(r'ThreadingHTTPServer\(\("127\.0\.0\.1",\s*(\d+)\),\s*Handler\)', source_text)
    assert m2, 'verwacht ThreadingHTTPServer(("127.0.0.1", <poort>), Handler) in connect_to.py'
    server_port = int(m2.group(1))

    assert config_port == server_port, (
        f"config.yaml watchdog-poort ({config_port}) komt niet overeen met de "
        f"/healthz-serverpoort in connect_to.py ({server_port})"
    )


def test_resolve_ha_core_port_falls_back_without_supervisor_token(monkeypatch):
    monkeypatch.delenv("SUPERVISOR_TOKEN", raising=False)
    assert mod.resolve_ha_core_port() == mod.HA_INTERNAL_PORT


def test_resolve_ha_core_port_uses_supervisor_api_value(monkeypatch):
    """Bevinding 29-12-2026 (acceptatie-VM155): HA core kan door de beheerder
    op een andere poort dan 8123 gezet zijn (bv. 80). Een hardgecodeerde
    8123 leidt dan tot 'Connection refused' ondanks een geslaagde
    WireGuard-verbinding. De add-on moet de echte poort bij de Supervisor
    opvragen i.p.v. 8123 aan te nemen."""
    monkeypatch.setenv("SUPERVISOR_TOKEN", "test-token")

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return json.dumps({"data": {"port": 80}}).encode("utf-8")

    def fake_urlopen(req, timeout=5):
        assert req.full_url == "http://supervisor/core/info"
        assert req.headers.get("Authorization") == "Bearer test-token"
        return FakeResponse()

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)
    assert mod.resolve_ha_core_port() == 80


def test_resolve_ha_core_port_falls_back_on_supervisor_error(monkeypatch):
    monkeypatch.setenv("SUPERVISOR_TOKEN", "test-token")

    def fake_urlopen(req, timeout=5):
        raise OSError("unreachable")

    monkeypatch.setattr(mod.urllib.request, "urlopen", fake_urlopen)
    assert mod.resolve_ha_core_port() == mod.HA_INTERNAL_PORT


def test_build_ssl_context_without_extra_ca_uses_only_system_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "EXTRA_CA_PATH", str(tmp_path / "absent.pem"))
    ctx = mod.build_ssl_context()
    assert ctx.verify_mode == mod.ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_build_ssl_context_loads_extra_ca_when_present(monkeypatch, tmp_path):
    import subprocess
    key = tmp_path / "ca.key"
    cert = tmp_path / "ca.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=test-extra-ca"],
        check=True, capture_output=True,
    )
    monkeypatch.setattr(mod, "EXTRA_CA_PATH", str(cert))
    ctx = mod.build_ssl_context()
    # load_verify_locations slaagt zonder exception == certificaat geaccepteerd
    # als extra trust anchor, bovenop (niet i.p.v.) de systeem-CA's.
    assert ctx.verify_mode == mod.ssl.CERT_REQUIRED


def test_build_ssl_context_warns_but_does_not_crash_on_invalid_extra_ca(monkeypatch, tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_text("dit is geen certificaat")
    monkeypatch.setattr(mod, "EXTRA_CA_PATH", str(bad))
    ctx = mod.build_ssl_context()  # mag niet raisen
    assert ctx.verify_mode == mod.ssl.CERT_REQUIRED
