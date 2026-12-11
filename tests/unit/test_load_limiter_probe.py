"""Unit tests for the rate limiter phase: one run measures the capacity and then loads above the limit."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LD = _load("run_load_probe", "tests/load/run_load.py")
import capacity_report as CAP  # noqa: E402

PROBE_CFG = {"model": "open", "max_rps": 50, "plan": {"max_load": 180}, "max_workers": 800, "settle_seconds": 5,
             "endpoints": [{"name": "Home", "path": "/"}, {"name": "Stats", "path": "/api/public/stats"}],
             "rate_limit": {"expected": True, "expected_requests": 100, "window_seconds": 1,
                            "probe": {"enabled": True, "multiplier": 1.5, "seconds": 20,
                                      "endpoints": ["/api/public/stats"]}}}


def probe_stage(level=150.0, sent=150.0, limited=0.3, error=0.0, **extra):
    s = {"level": level, "offered_rps": level, "seconds": 15.0, "requests": 2250, "rps": sent, "sent_rps": sent,
         "error_rate": error, "limited_rate": limited, "p50": 20.0, "p95": 80.0, "p99": 120.0, "service_p95": 80.0,
         "lag_p95": 0.0, "classes": {"2xx": 1500, "429": 750}, "first_limited": {"request": 9001, "level": level},
         "endpoint_names": ["Stats"], "multiplier": 1.5, "limit_rps": 100.0}
    s.update(extra)
    return s


class FakeRunner(LD.Runner):
    def __init__(self, cfg):
        super().__init__(cfg, "http://t", lambda: None)
        self.calls = []

    def stage(self, level, seconds, settle):
        self.calls.append((level, seconds, settle, [e["path"] for e in self.endpoints]))
        self.stage_first_limited = {"request": 42, "level": level}
        return probe_stage(level)


def test_the_phase_loads_above_the_limit_on_the_chosen_endpoints_within_the_agreed_maximum():
    # max_rps 50 bounds the ramp only; the phase is bounded by the agreed maximum (180).
    runner = FakeRunner(PROBE_CFG)
    stage = runner.limiter_probe()
    assert runner.calls == [(150.0, 20.0, 5.0, ["/api/public/stats"])]
    assert stage["first_limited"] == {"request": 42, "level": 150.0} and stage["endpoint_names"] == ["Stats"]
    assert [e["path"] for e in runner.endpoints] == ["/", "/api/public/stats"]   # the mix is restored


def test_the_phase_is_skipped_with_a_reason():
    low = dict(PROBE_CFG, plan={"max_load": 100})
    assert FakeRunner(low).limiter_probe() == {"skipped": "cap", "level": 100.0, "limit_rps": 100.0}
    no_agreed = dict(PROBE_CFG, plan={})
    assert FakeRunner(no_agreed).limiter_probe()["skipped"] == "cap"     # max_rps 50 is the bound then
    off = dict(PROBE_CFG, rate_limit={"expected_requests": 100})
    assert FakeRunner(off).limiter_probe() is None
    no_limit = dict(PROBE_CFG, max_rps=500, rate_limit={"probe": {"enabled": True}})
    assert FakeRunner(no_limit).limiter_probe() == {"skipped": "limit"}
    closed = dict(PROBE_CFG, model="closed")
    assert FakeRunner(closed).limiter_probe() == {"skipped": "model"}
    nomatch = dict(PROBE_CFG, max_rps=500, rate_limit=dict(PROBE_CFG["rate_limit"], probe={"enabled": True,
                                                                                          "endpoints": ["/x"]}))
    assert FakeRunner(nomatch).limiter_probe() == {"skipped": "endpoints"}


def _status(stage, capacity=37.5, cfg=PROBE_CFG):
    runner = LD.Runner(cfg, "http://t", lambda: None)
    runner.sent = 20000
    return LD.limiter_status(cfg, runner, [], "errors", stage, capacity)


def test_a_limiter_that_holds_while_the_service_stays_healthy_passes():
    st = _status(probe_stage(limited=0.33, error=0.0))
    assert st["phase"] == "probe" and st["engaged"] and st["healthy"] and st["exercised"] is True
    row = LD.limiter_row(st, [], "errors", PROBE_CFG, "u")
    assert row["ok"] is True and "HTTP 429 untuk 33.0% request" in row["note"] and "Rate limiter menahan" in row["note"]
    run = {"stages": [], "capacity": {"stop_reason": "errors", "rate_limit": st}}
    assert CAP.limiter_short(run) == CAP.tx("v_held") and CAP.limiter_ok(st) is True


def test_a_limit_above_the_capacity_is_a_finding_with_the_measured_values():
    st = _status(probe_stage(limited=0.3, error=0.45, sent=148.0))
    assert st["engaged"] and not st["healthy"]
    row = LD.limiter_row(st, [], "errors", PROBE_CFG, "u")
    assert row["ok"] is False and "laju kirim 148" in row["note"]
    assert "di atas kapasitas terukur (37.5 RPS)" in row["note"]
    data = {"capacity": {"model": "open"}}
    run = {"stages": [], "capacity": {"stop_reason": "errors", "rate_limit": st}}
    line = CAP.limiter_line(data, run)
    assert "148" in line and "30.0%" in line and "45.0%" in line and "37.5" in line


def test_429_far_below_the_excess_with_errors_is_an_overrun():
    st = _status(probe_stage(limited=0.02, error=0.6))
    assert not st["engaged"] and CAP.overrun(st)
    assert LD.limiter_row(st, [], "errors", PROBE_CFG, "u")["ok"] is False


def test_a_rate_that_never_reached_the_limit_is_not_exercised():
    st = _status(probe_stage(limited=0.0, error=0.0, sent=90.0, first_limited=None))
    assert st["exercised"] is False and CAP.untested(st)
    assert LD.limiter_row(st, [], "errors", PROBE_CFG, "u")["ok"] is True


def test_report_shows_the_phase_values_and_the_parameter():
    st = _status(probe_stage(limited=0.3, error=0.45))
    data = {"capacity": {"model": "open", "rate_limit": st, "condition": "without-allowlist", "stop_reason": "errors",
                         "parameters": {"rate_limit": {"expected_requests": 100, "window_seconds": 1,
                                                       "probe": {"enabled": True, "multiplier": 1.5,
                                                                 "seconds": 20}}}},
            "stages": [], "stop_reason": "errors"}
    rows = dict(CAP.probe_table(data))
    assert rows[CAP.tx("rlp_sent")] == "150 RPS" and rows[CAP.tx("rlp_429")] == "30.0%"
    assert rows[CAP.tx("rlp_eps")] == "Stats" and "37.5 RPS" in rows[CAP.tx("rlp_limit")]
    assert "-" not in rows.values()
    assert CAP.probe_parameter(data["capacity"]["parameters"]["rate_limit"]) == CAP.tx(
        "p_probe_on", mult="1.5", limit="100", s="20")
    assert CAP.probe_parameter({"probe": {}}) == CAP.tx("p_probe_off")


def test_a_skipped_phase_is_explained_in_the_verdict():
    cfg = dict(PROBE_CFG)
    runner = LD.Runner(cfg, "http://t", lambda: None)
    st = LD.limiter_status(cfg, runner, [], "errors", {"skipped": "cap"}, 37.5)
    assert st.get("phase") is None and st["probe_skipped"] == "cap"
    assert "Fase uji rate limiter tidak dijalankan" in LD.limiter_row(st, [], "errors", cfg, "u")["note"]
    run = {"stages": [], "capacity": {"stop_reason": "errors", "rate_limit": st}}
    assert "plan.max_load" in CAP.limiter_line({"capacity": {"model": "open"}}, run)


def test_texts_follow_what_actually_ran():
    params = {"warmup_seconds": 0, "step_seconds": 30, "settle_seconds": 5, "growth": 1.2, "max_error_rate": 0.01,
              "max_p95_ms": 3000, "confirm_runs": 0, "confirm_seconds": 30}
    data = {"capacity": {"model": "open", "parameters": params, "best": None}, "stages": []}
    steps = CAP.approach_lines(data)[1]
    assert "diulang 0 kali" not in steps and CAP.tx("ap_no_confirm").strip() in steps
    params["confirm_runs"] = 3
    assert "diulang 3 kali" in CAP.approach_lines(data)[1]
    assert "*" not in CAP.stage_notes(data)
    data["capacity"]["best"] = {"level": 10}
    assert "*" in CAP.stage_notes(data)
