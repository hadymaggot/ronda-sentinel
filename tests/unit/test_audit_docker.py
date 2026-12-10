"""Unit tests for the docker_network option of audit.py; Docker is never run (run is stubbed)."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load():
    spec = importlib.util.spec_from_file_location("audit_t", ROOT / "audit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AU = _load()


def test_net_args_empty_when_unset():
    assert AU.docker_net_args({}) == []
    assert AU.docker_net_args({"docker_network": ""}) == []
    assert AU.docker_net_args({"docker_network": "   "}) == []
    assert AU.docker_net_args(None) == []


def test_net_args_value_passed_through():
    assert AU.docker_net_args({"docker_network": "host"}) == ["--network", "host"]
    assert AU.docker_net_args({"docker_network": "container:app-traefik-1"}) == \
        ["--network", "container:app-traefik-1"]
    assert AU.docker_net_args({"docker_network": "app_net_public"}) == \
        ["--network", "app_net_public"]


def _capture(monkeypatch):
    calls = []
    monkeypatch.setattr(AU, "have_docker", lambda: True)
    monkeypatch.setattr(AU, "run", lambda cmd: calls.append(cmd) or 0)
    return calls


def test_zap_baseline_uses_network(monkeypatch):
    calls = _capture(monkeypatch)
    tgt = {"base_url": "http://localhost:8080", "docker_network": "container:gw"}
    AU.mod_zap(tgt, "baseline")
    cmd = calls[0]
    i = cmd.index("--network")
    assert cmd[i + 1] == "container:gw"
    assert cmd[:3] == ["docker", "run", "--rm"]          # --network must precede the image
    assert cmd.index("--network") < cmd.index("zap-baseline.py")


def test_zap_full_and_api_use_network(monkeypatch):
    # Active (full) and API scans use the same network as baseline.
    calls = _capture(monkeypatch)
    tgt = {"base_url": "http://localhost:8080", "openapi": "http://localhost:8080/o.json",
           "docker_network": "container:gw"}
    AU.mod_zap(tgt, "full")
    AU.mod_zap(tgt, "api")
    for cmd in calls:
        assert cmd[cmd.index("--network") + 1] == "container:gw"
    assert "zap-full-scan.py" in calls[0] and "zap-api-scan.py" in calls[1]


def test_zap_baseline_no_network_when_unset(monkeypatch):
    calls = _capture(monkeypatch)
    AU.mod_zap({"base_url": "http://x.example"}, "baseline")
    assert "--network" not in calls[0]


def test_zap_baseline_gets_options_and_named_container(monkeypatch):
    calls = _capture(monkeypatch)
    AU.mod_zap({"base_url": "http://x.example", "zap_spider_minutes": 2, "zap_timeout_minutes": 15},
               "baseline")
    cmd = calls[0]
    assert cmd[cmd.index("--name") + 1].startswith("sak-zap-baseline-")
    assert cmd.index("--name") < cmd.index("zap-baseline.py")
    assert cmd[cmd.index("-m") + 1] == "2" and cmd[cmd.index("-T") + 1] == "15"


def test_zap_wall_minutes():
    assert AU.zap_wall_minutes({}, "baseline") == AU.ZAP_BASELINE_MAX_MINUTES
    assert AU.zap_wall_minutes({}, "full") is None
    assert AU.zap_wall_minutes({"zap_timeout_minutes": 20, "zap_spider_minutes": 3}, "full") == \
        20 + 3 + AU.ZAP_DEADLINE_GRACE_MINUTES
    assert AU.zap_wall_minutes({"zap_max_minutes": 45, "zap_timeout_minutes": 20}, "baseline") == 45


def test_run_with_deadline_kills_hung_container(monkeypatch):
    killed = []

    class InstantTimer:
        def __init__(self, _secs, fn):
            self.fn = fn
            self.daemon = False

        def start(self):
            self.fn()                       # deadline reached while the scan "runs"

        def cancel(self):
            pass

    monkeypatch.setattr(AU.threading, "Timer", InstantTimer)
    monkeypatch.setattr(AU.subprocess, "call", lambda cmd, **kw: killed.append(cmd) or 0)
    monkeypatch.setattr(AU, "run", lambda cmd: 137)
    assert AU.run_with_deadline(["docker", "run"], "sak-zap-x", 1) == 3
    assert killed == [["docker", "kill", "sak-zap-x"]]


def test_run_with_deadline_passes_rc_when_in_time(monkeypatch):
    monkeypatch.setattr(AU, "run", lambda cmd: 2)
    assert AU.run_with_deadline(["docker", "run"], "sak-zap-x", 60) == 2
    assert AU.run_with_deadline(["docker", "run"], "sak-zap-x", None) == 2


def test_tls_uses_network(monkeypatch):
    calls = _capture(monkeypatch)
    AU.mod_tls({"tls_host": "x.example", "docker_network": "host"})
    cmd = calls[0]
    assert cmd[cmd.index("--network") + 1] == "host"
    assert cmd[-1] == "x.example"                          # host stays the last argument
