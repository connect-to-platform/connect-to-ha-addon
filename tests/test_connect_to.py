import importlib.util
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
    assert not mod.CODE_RE.fullmatch("ABCDEFGH234567A")


# ── diagnose(): onderscheid tussen oorzaken van verbindingsverlies ──────────

def test_diagnose_no_dns_means_no_internet(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: False)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: False)
    state, detail = mod.diagnose({}, ever_handshake_this_cycle=False, consecutive_full_failures=1)
    assert state == "internetverbinding_ontbreekt"


def test_diagnose_dns_ok_tcp_fails_means_server_unreachable(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: True)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: False)
    state, detail = mod.diagnose({}, ever_handshake_this_cycle=False, consecutive_full_failures=1)
    assert state == "server_onbereikbaar"


def test_diagnose_reachable_but_never_handshaked_eventually_needs_manual_action(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: True)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: True)

    # Onder de drempel: gewoon "automatisch herstellen", geen escalatie.
    state, _ = mod.diagnose(
        {}, ever_handshake_this_cycle=False,
        consecutive_full_failures=mod.MANUAL_ACTION_CYCLES - 1,
    )
    assert state == "automatisch_herstellen"

    # Op/boven de drempel, ondanks dat internet en platform bereikbaar zijn
    # (zoals bij een firewall/NAT die alleen UDP blokkeert): duidelijke melding.
    state, detail = mod.diagnose(
        {}, ever_handshake_this_cycle=False,
        consecutive_full_failures=mod.MANUAL_ACTION_CYCLES,
    )
    assert state == "handmatige_actie_vereist"
    assert "UDP" in detail or "firewall" in detail or "router" in detail


def test_diagnose_reachable_and_handshaked_before_is_just_recovering(monkeypatch):
    monkeypatch.setattr(mod, "check_dns", lambda host: True)
    monkeypatch.setattr(mod, "check_platform_tcp", lambda host, timeout=5: True)
    state, _ = mod.diagnose(
        {}, ever_handshake_this_cycle=True, consecutive_full_failures=0,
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


def test_config_yaml_watchdog_port_matches_healthz_server_port():
    """Regressietest (28-12-2026, v0.4.0): config.yaml's 'watchdog:' URL had
    een ander poortnummer (8099) dan de daadwerkelijke /healthz-server in
    connect_to.py (8080, zie main()) -- Supervisor's watchdog-check had
    hierdoor nooit verbinding gekregen en de add-on continu als
    'unhealthy' herstart. config.yaml en de main()-broncode moeten dus
    altijd dezelfde poort gebruiken."""
    config_path = pathlib.Path(__file__).parents[1] / "connect_to" / "config.yaml"
    config_text = config_path.read_text()
    m = re.search(r"^watchdog:\s*http://\[HOST\]:(\d+)/healthz\s*$", config_text, re.M)
    assert m, "verwacht 'watchdog: http://[HOST]:<poort>/healthz' in config.yaml"
    config_port = int(m.group(1))

    source_text = ROOT.read_text()
    m2 = re.search(r'ThreadingHTTPServer\(\("127\.0\.0\.1",\s*(\d+)\),\s*Handler\)', source_text)
    assert m2, "verwacht ThreadingHTTPServer((\"127.0.0.1\", <poort>), Handler) in connect_to.py"
    server_port = int(m2.group(1))

    assert config_port == server_port, (
        f"config.yaml watchdog-poort ({config_port}) komt niet overeen met de "
        f"/healthz-serverpoort in connect_to.py ({server_port})"
    )
