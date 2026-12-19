import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).parents[1] / "connect_to" / "rootfs" / "connect_to.py"
spec = importlib.util.spec_from_file_location("connect_to", ROOT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def test_options_validate_and_reject_unsafe_values():
    good = {"endpoint": "edge.connect-to.nl", "server_public_key": "A" * 42 + "=",
            "activation_code": "ABCDEFGH234567AB", "allowed_ips": ["10.77.1.6/32"]}
    assert mod.validate_options(good)[0] == "edge.connect-to.nl"
    for bad in [
        {**good, "endpoint": "https://edge.connect-to.nl:443"},
        {**good, "endpoint": "edge.connect-to.nl/../../etc"},
        {**good, "server_public_key": "short"},
        {**good, "activation_code": "abc"},
        {**good, "allowed_ips": "10.0.0.0/8"},
    ]:
        try:
            mod.validate_options(bad)
        except ValueError:
            continue
        raise AssertionError(f"onveilige optie geaccepteerd: {bad}")


def test_state_is_private_and_atomic(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "STATE", str(tmp_path / "state.json"))
    state = {"private_key": "PRIV", "public_key": "PUB", "address": "10.77.1.6/32"}
    mod.save_json(mod.STATE, state)
    assert mod.load_json(mod.STATE, {}) == state
    assert not list(tmp_path.glob("*.tmp"))


def test_status_health_contract():
    assert set(mod.STATUS) == {"state", "detail", "since", "endpoint", "address", "handshake", "attempts"}
    assert mod.CODE_RE.fullmatch("ABCDEFGH234567AB")
    assert not mod.CODE_RE.fullmatch("ABCDEFGH234567A")
    assert not mod.HOST_RE.fullmatch("edge.connect-to.nl:443")
