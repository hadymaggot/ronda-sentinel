"""Unit tests for the load module (capacity test), its SVG charts and the capacity report section."""
import importlib.util
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))
import report_files as RFN  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LD = _load("run_load_t", "tests/load/run_load.py")
import capacity_report as CAP  # noqa: E402
import charts as CH  # noqa: E402
import remediation  # noqa: E402


def sample(status=200, latency=10.0, name="Home", intended=1.0, done=None, service=None):
    return (status, latency, name, intended, intended + latency / 1000.0 if done is None else done,
            latency if service is None else service)


def stage(level, rps, p95=50.0, error_rate=0.0, limited_rate=0.0, offered=None, **extra):
    base = {"level": level, "offered_rps": level if offered is None else offered, "rps": rps, "p95": p95,
            "p50": p95 / 2, "p90": p95 * 0.9, "p99": p95 * 1.2, "max": p95 * 1.5, "mean": p95 / 2,
            "error_rate": error_rate, "limited_rate": limited_rate, "apdex": 0.95, "requests": int(rps * 10),
            "service_p95": p95, "lag_p95": 0.0, "effective_concurrency": 1.0,
            "classes": {"2xx": int(rps * 10), "3xx": 0, "4xx": 0, "429": 0, "5xx": 0, "timeout": 0},
            "endpoints": [{"name": "Home", "requests": 10, "rps": rps, "p50": 10.0, "p95": p95, "error_rate": 0.0}]}
    base.update(extra)
    return base


# ── statistics ──────────────────────────────────────────────────────────────
def test_percentile_uses_nearest_rank():
    assert LD.percentile([], 95) == 0.0
    assert LD.percentile(list(range(1, 101)), 95) == 95.0
    assert LD.percentile([5.0], 99) == 5.0


def test_apdex_counts_tolerating_as_half():
    assert LD.apdex([100, 100, 1000, 5000], 500) == pytest.approx((2 + 0.5) / 4, abs=0.001)


def test_summarize_skips_settle_and_counts_completions_in_window():
    samples = [sample(intended=0.5, latency=10),               # inside the settle window: not measured
               sample(intended=1.5, latency=20),
               sample(intended=2.0, latency=30, status=503),
               sample(intended=2.5, latency=40, status=429),
               sample(intended=3.5, latency=900, done=4.4)]   # completed after the stage: not in throughput
    s = LD.summarize(samples, total_seconds=4.0, level=2.0, t_ms=500, offered=2.0, settle=1.0)
    assert s["requests"] == 4
    assert s["rps"] == pytest.approx(3 / 3.0, abs=0.01)
    assert s["error_rate"] == 0.25 and s["limited_rate"] == 0.25
    assert s["classes"]["5xx"] == 1 and s["classes"]["429"] == 1
    assert s["offered_rps"] == 2.0


def test_open_model_latency_includes_queueing_lag():
    s = LD.summarize([sample(latency=800, service=50)], 2.0, 1.0)
    assert s["p95"] == 800 and s["service_p95"] == 50 and s["lag_p95"] == 750


@pytest.mark.parametrize("history,cfg,reason", [
    ([stage(5, 5, error_rate=0.2)], {}, "errors"),
    ([stage(5, 5, p95=9000)], {}, "latency"),
    ([stage(50, 30)], {}, "behind"),
    ([stage(5, 5, limited_rate=0.9)], {}, "limited"),
    ([stage(5, 5), stage(7.5, 5.1, offered=5.1), stage(11.2, 5.2, offered=5.2)], {}, "plateau"),
    ([stage(500, 500)], {}, "cap"),
    ([stage(100, 100)], {"plan": {"max_load": 100}}, "agreed_cap"),
    ([stage(5, 5)], {}, None),
])
def test_decide_stop(history, cfg, reason):
    assert LD.decide_stop(history, cfg) == reason


def test_agreed_ceiling_lowers_the_cap_and_never_raises_it():
    assert LD.effective_cap({"plan": {"max_load": 80}}) == 80
    assert LD.effective_cap({"max_rps": 50, "plan": {"max_load": 80}}) == 50
    assert not LD.agreed_cap_binding({"max_rps": 50, "plan": {"max_load": 80}})
    assert LD.effective_cap({"model": "closed", "plan": {"max_load": 10}}) == 10


def test_best_stage_ignores_stages_over_a_limit_or_behind():
    hist = [stage(5, 5), stage(10, 10), stage(20, 12), stage(30, 30, error_rate=0.5)]
    assert LD.best_stage(hist, {})["level"] == 10
    assert LD.best_stage([stage(5, 5, error_rate=0.5)], {}) is None


def test_client_bound_ignores_overload_far_above_the_capacity():
    # Server saturated above 38 rps: answers take seconds, every worker waits, so requests start late. That lag is
    # the server's queue reaching the generator, not a weak generator.
    hist = [stage(25, 25, p95=80), stage(38, 38, p95=400, lag_p95=38),
            stage(41, 38.8, p95=4000, service_p95=3970, lag_p95=110),
            stage(50, 39.9, p95=15000, service_p95=5040, lag_p95=11000)]
    assert LD.client_bound(hist, "open", {"max_workers": 128}) is False


def test_client_bound_when_the_generator_lags_with_a_fast_server():
    # Server answers in 40 ms but requests start 300 ms late at the stage that stopped the ramp: the generator.
    hist = [stage(25, 25, p95=40), stage(38, 30, p95=340, service_p95=40, lag_p95=300)]
    assert LD.client_bound(hist, "open", {"max_workers": 128}) is True
    # The same lag where offered rate x service time needs the whole pool is overload, not the generator.
    slow = [stage(25, 25, p95=40), stage(38, 30, p95=9000, service_p95=4000, lag_p95=5000)]
    assert LD.client_bound(slow, "open", {"max_workers": 128}) is False
    # Without a passing stage the lowest stage decides.
    assert LD.client_bound([stage(5, 3, p95=500, service_p95=20, lag_p95=480)], "open", {}) is True
    assert LD.client_bound([], "open", {}) is False


def test_client_bound_closed_model_uses_littles_law_at_the_capacity_stage():
    starved = [stage(8, 8, effective_concurrency=3.0), stage(16, 8, p95=5000, effective_concurrency=16.0)]
    assert LD.client_bound(starved, "closed", {}) is True
    busy = [stage(8, 8, effective_concurrency=7.5), stage(16, 8, p95=5000, effective_concurrency=15.0)]
    assert LD.client_bound(busy, "closed", {}) is False


def test_confirm_summary_reports_median_and_spread():
    c = LD.confirm_summary([stage(10, 9.0), stage(10, 10.0), stage(10, 11.0)])
    assert c["median_rps"] == 10.0 and c["min_rps"] == 9.0 and c["max_rps"] == 11.0
    assert c["cv"] == pytest.approx(0.082, abs=0.001)
    assert LD.confirm_summary([]) is None


def test_soak_drift_and_spike_recovery():
    flat = [{"p95": 50.0}] * 8
    growing = [{"p95": 50.0}] * 2 + [{"p95": 70.0}] * 4 + [{"p95": 100.0}] * 2
    assert LD.soak_drift(flat) == 0.0 and LD.soak_drift(growing) == 1.0
    assert LD.soak_drift(flat[:3]) == 0.0
    after = [{"end": 5, "p95": 400, "error_rate": 0}, {"end": 10, "p95": 55, "error_rate": 0}]
    assert LD.spike_recovery(after, 50.0) == 10
    assert LD.spike_recovery(after[:1], 50.0) is None


def test_acceptance_and_proposal():
    hist = [stage(10, 10, p95=40), stage(20, 20, p95=80), stage(40, 30, p95=900)]
    rows = LD.evaluate_acceptance({"acceptance": {"target_rps": 20, "p95_ms": 100, "error_rate": 0.01}},
                                  hist, hist[1], None)
    assert [(r["criterion"], r["ok"]) for r in rows] == [("capacity", True), ("p95", True), ("error", True)]
    assert LD.evaluate_acceptance({}, hist, hist[1], None) == []
    assert LD.engagement({}) == "baseline" and LD.engagement({"acceptance": {"target_rps": 5}}) == "verification"
    prop = LD.propose_acceptance(hist, 20.0)
    assert prop == {"target_rps": 14.0, "p95_ms": 100, "error_rate": 0.01}
    assert LD.propose_acceptance(hist, None) is None


def test_acceptance_is_derived_from_concurrent_users():
    acc = LD.resolve_acceptance({"concurrent_users": 100})
    assert acc["target_rps"] == 15.0 and acc["derived"] is True
    assert (acc["p95_ms"], acc["error_rate"], acc["request_interval_seconds"], acc["headroom"]) == (1000, 0.01, 10.0, 1.5)
    custom = LD.resolve_acceptance({"concurrent_users": 300, "request_interval_seconds": 30, "headroom": 2, "p95_ms": 500})
    assert custom["target_rps"] == 20.0 and custom["p95_ms"] == 500
    explicit = LD.resolve_acceptance({"concurrent_users": 100, "target_rps": 40})
    assert explicit["target_rps"] == 40 and "derived" not in explicit
    assert LD.resolve_acceptance({"target_rps": 5}) == {"target_rps": 5}
    assert LD.resolve_acceptance(None) == {}
    with pytest.raises(ValueError):
        LD.resolve_acceptance({"concurrent_users": 0})


def test_refine_level_halves_the_gap_until_no_level_is_left():
    assert LD.refine_level(16.8, 25.2, False) == 21.0
    assert LD.refine_level(4, 8, True) == 6
    assert LD.refine_level(4, 5, True) is None
    assert LD.refine_level(10.0, 10.1, False) is None


def _refining_runner(limit, reason_level, cfg=None):
    """Runner whose stages pass up to `limit` RPS and fail above it, after a ramp that failed at `reason_level`."""
    runner = LD.Runner(cfg or quick_cfg(), "http://t", lambda: None)
    runner.stage = lambda level, seconds, settle: (stage(level, level) if level <= limit
                                                   else stage(level, limit, error_rate=0.2))
    runner.history[:] = [stage(11.2, 11.2), stage(16.8, 16.8), stage(25.2, 21.0, error_rate=0.25)]
    return runner


def test_refinement_bisects_between_the_last_pass_and_the_first_failure():
    runner = _refining_runner(limit=22.0, reason_level=25.2)
    runner.refine("errors")
    levels = [s["level"] for s in runner.history]
    assert levels == sorted(levels) == [11.2, 16.8, 21.0, 23.1, 25.2]
    assert [s.get("refine", False) for s in runner.history] == [False, False, True, True, False]
    assert LD.best_stage(runner.history, quick_cfg())["level"] == 21.0


@pytest.mark.parametrize("reason,steps", [("cap", 2), ("limited", 2), ("plateau", 2), ("errors", 0)])
def test_no_refinement_without_an_overload_signal_or_when_disabled(reason, steps):
    runner = _refining_runner(limit=22.0, reason_level=25.2, cfg=quick_cfg(refine_steps=steps))
    runner.refine(reason)
    assert [s["level"] for s in runner.history] == [11.2, 16.8, 25.2]


def test_refined_stages_are_labelled_in_rows_and_report():
    runner = _refining_runner(limit=22.0, reason_level=25.2)
    runner.refine("errors")
    rows = LD.build_rows(runner.history, "errors", quick_cfg(), True, "u")
    assert sum("(penyempurnaan)" in r["check"] for r in rows) == 2
    data = {"stages": runner.history, "capacity": {"best": LD.best_stage(runner.history, quick_cfg())}}
    _, table = CAP.stage_table(data)
    assert [r[0] for r in table] == ["1", "2", "3+*", "4+", "5"]
    assert "+" in CAP.stage_notes(data) and "+" not in CAP.stage_notes({"stages": [stage(5, 5)]})


def test_soak_and_spike_are_on_by_default():
    assert LD.block({}, "soak", LD.SOAK_DEFAULTS)["enabled"] is True
    assert LD.block({}, "spike", LD.SPIKE_DEFAULTS)["enabled"] is True
    assert LD.block({"soak": {"enabled": False}}, "soak", LD.SOAK_DEFAULTS)["enabled"] is False


def test_topology_detects_a_loopback_target():
    assert LD.topology({"base_url": "http://127.0.0.1:8080"}) == "same-host"
    assert LD.topology({"base_url": "http://localhost"}) == "same-host"
    assert LD.topology({"base_url": "https://example.test"}) == "unrecorded"
    assert LD.topology({"base_url": "https://example.test", "plan": {"topology": "same-network"}}) == "same-network"


# ── server metrics ──────────────────────────────────────────────────────────
PROM_1 = """# HELP node_cpu_seconds_total x
node_cpu_seconds_total{cpu="0",mode="idle"} 100
node_cpu_seconds_total{cpu="0",mode="user"} 50
node_memory_MemAvailable_bytes 2.5e+09
node_memory_MemTotal_bytes 1e+10
node_load1 1.5
"""
PROM_2 = PROM_1.replace('mode="idle"} 100', 'mode="idle"} 110').replace('mode="user"} 50', 'mode="user"} 80')


def test_prometheus_parsing_and_derived_metrics():
    first, second = LD.parse_prometheus(PROM_1), LD.parse_prometheus(PROM_2)
    assert ("node_load1", {}, 1.5) in first
    assert LD.derive({"kind": "cpu_utilization"}, second, None) is None
    assert LD.derive({"kind": "cpu_utilization"}, second, first) == 75.0   # 30 busy of 40 seconds
    assert LD.derive({"kind": "memory_used_ratio"}, first, None) == 75.0
    assert LD.derive({"metric": "node_load1", "scale": 2}, first, None) == 3.0
    assert LD.derive({"metric": "missing"}, first, None) is None


def test_monitor_window_aggregates_points():
    m = LD.Monitor({"monitor": {"sources": [{"name": "s", "url": "u", "metrics": [{"key": "cpu", "unit": "%"}]}]}},
                   lambda: None)
    m.points = [(1.0, "s", "cpu", 10.0), (2.0, "s", "cpu", 30.0), (9.0, "s", "cpu", 99.0)]
    assert m.window(0.5, 2.5) == {"cpu": {"source": "s", "mean": 20.0, "max": 30.0, "unit": "%"}}


# ── load generation with a fake sender ─────────────────────────────────────
def fake_sender(capacity_rps):
    """A server that answers fast below `capacity_rps` per stage and slowly above it."""
    def send(sess, base, ep, timeout):
        return (404 if ep["path"] == "/missing" else 200), 1.0
    return send


def test_open_stage_offers_the_scheduled_number_of_requests():
    samples, _ = LD.run_open_stage(lambda: None, "http://t", [{"path": "/", "weight": 2}, {"path": "/missing"}],
                                   rate=200, seconds=0.25, timeout=1, max_workers=8, sender=fake_sender(0))
    assert len(samples) == 50
    assert sum(1 for s in samples if s[0] == 404) == pytest.approx(50 / 3, abs=1)


def quick_cfg(**extra):
    cfg = {"base_url": "http://127.0.0.1:1", "endpoints": [{"name": "Home", "path": "/"}], "start_rps": 50,
           "growth": 2, "max_rps": 200, "step_seconds": 0.3, "settle_seconds": 0.05, "warmup_seconds": 0,
           "confirm_runs": 2, "confirm_seconds": 0.2, "cooldown_seconds": 0, "recovery_seconds": 0,
           "soak": {"enabled": False}, "spike": {"enabled": False}}   # on by default; tests opt in explicitly
    cfg.update(extra)
    return cfg


def test_run_all_reaches_the_cap_and_builds_the_summary():
    rows, history, reason, summary = LD.run_all(quick_cfg(), "http://t", lambda: None, fake_sender(0),
                                                probe=lambda *a: True)
    assert reason == "cap" and [s["level"] for s in history] == [50, 100, 200]
    assert summary["confirmed"]["runs"] and summary["engagement"] == "baseline"
    assert summary["proposed_acceptance"]["target_rps"] > 0
    assert summary["topology"] == "same-host"
    recovery = next(r for r in rows if r["check"] == "beban: pemulihan setelah beban maksimum")
    assert recovery["kind"] == "load-unrecovered" and recovery["ok"]
    assert rows[-1]["kind"] == "load-no-ratelimit" and rows[-1]["ok"]   # no limiter expected: informational
    assert {r["condition"] for r in rows} == {"without-allowlist"}


def test_agreed_ceiling_is_respected_by_every_phase():
    cfg = quick_cfg(plan={"max_load": 100}, soak={"enabled": True, "seconds": 0.4, "window_seconds": 0.2},
                    spike={"enabled": True, "seconds": 0.2, "baseline_seconds": 0.2, "multiplier": 3,
                           "recovery_window_seconds": 0.2})
    seen = []
    original = LD.run_open_stage

    def spy(make_session, base, endpoints, rate, *args, **kwargs):
        seen.append(rate)
        return original(make_session, base, endpoints, rate, *args, **kwargs)

    LD.run_open_stage = spy
    try:
        _, history, reason, summary = LD.run_all(cfg, "http://t", lambda: None, fake_sender(0), probe=lambda *a: True)
    finally:
        LD.run_open_stage = original
    assert reason == "agreed_cap" and max(seen) <= 100
    assert summary["agreed_max_load"] == 100 and summary["spike"]["peak_level"] <= 100


def test_ctrl_c_keeps_the_measured_stages():
    def progress(s):
        if s["level"] >= 100:
            raise KeyboardInterrupt

    rows, history, reason, summary = LD.run_all(quick_cfg(), "http://t", lambda: None, fake_sender(0),
                                                probe=lambda *a: True, progress=progress)
    assert reason == "aborted" and len(history) == 2 and summary["confirmed"] is None


def test_rows_map_to_the_right_kinds():
    hist = [stage(10, 10)]
    rows = LD.build_rows(hist, "latency", {}, False, "u",
                         soak={"level": 7.0, "seconds": 60.0, "windows": [], "drift": 0.9, "max_drift": 0.5,
                               "error_rate": 0.0},
                         spike={"peak_level": 15.0, "recovery_seconds": None, "recovery_window": 60.0},
                         acceptance=[{"criterion": "capacity", "limit": 50.0, "value": 10.0, "ok": False}])
    failed = {r["check"]: r["kind"] for r in rows if not r["ok"]}
    assert failed == {"beban: kriteria penerimaan, kapasitas": "load-below-target",
                      "beban: ketahanan beban berkelanjutan (soak)": "load-degradation",
                      "beban: pemulihan setelah lonjakan": "load-unrecovered",
                      "beban: pemulihan setelah beban maksimum": "load-unrecovered"}
    for check, kind in failed.items():
        assert remediation.classify("load", check) == kind


def test_main_refuses_a_remote_target_without_approval(tmp_path, capsys):
    cfg = tmp_path / "load.yml"
    cfg.write_text("base_url: https://example.test\nendpoints:\n  - { path: / }\n", encoding="utf-8")
    assert LD.main(["--config", str(cfg)]) == 2
    assert "plan.approval" in capsys.readouterr().err


# ── charts and report ───────────────────────────────────────────────────────
def report_data(**capacity):
    stages = [stage(10, 10, p95=40, resources={"cpu": {"source": "s", "mean": 30.0, "max": 40.0, "unit": "%"}}),
              stage(20, 20, p95=45, resources={"cpu": {"source": "s", "mean": 60.0, "max": 70.0, "unit": "%"}}),
              stage(40, 28, p95=900, resources={"cpu": {"source": "s", "mean": 97.0, "max": 99.0, "unit": "%"}})]
    cfg = {"acceptance": capacity.pop("acceptance_cfg", None)} if "acceptance_cfg" in capacity else {}
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    conf = LD.confirm_summary([stages[1], stages[1]])
    soak = {"level": 14.0, "seconds": 60.0, "drift": 0.02, "max_drift": 0.5, "error_rate": 0.0,
            "windows": [{"end": 30.0, "p95": 40.0, "rps": 14, "error_rate": 0}, {"end": 60.0, "p95": 41.0, "rps": 14,
                                                                                 "error_rate": 0}]}
    spike = {"baseline_level": 10.0, "peak_level": 30.0, "baseline_p95": 40.0, "recovery_seconds": 10.0,
             "recovery_window": 60.0, "peak": {"rps": 28, "p95": 700, "p99": 800, "error_rate": 0.0, "limited_rate": 0},
             "before": [{"end": 5.0, "p95": 40.0}], "after": [{"end": 5.0, "p95": 200.0}, {"end": 10.0, "p95": 42.0}]}
    full = dict({"base_url": "http://127.0.0.1:1", "endpoints": [{"path": "/"}]}, **cfg)
    acceptance = LD.evaluate_acceptance(full, stages, stages[1], conf)
    summary = LD.capacity_summary(full, stages, "behind", now, now, conf, soak, spike, acceptance, True)
    summary.update(capacity)
    return {"stages": stages, "capacity": summary, "results": []}


def _svg_ok(svg):
    root = ET.fromstring(svg)
    assert root.get("viewBox") and root.find("{http://www.w3.org/2000/svg}title") is not None


@pytest.mark.parametrize("lang", ["id", "en", "de"])
def test_report_section_in_every_language(lang, monkeypatch):
    monkeypatch.setattr(CAP.i18n, "language", lambda: lang)
    data = report_data()
    charts = CAP.build_charts(data)
    assert set(charts) == set(CAP.CHART_FILES) - {"lim"}   # the limiter chart needs both conditions
    for svg in charts.values():
        _svg_ok(svg)
    md = "\n".join(CAP.capacity_md(data, 6, charts))
    html = CAP.capacity_html(data, 6, charts)
    for n in range(1, 17):
        assert f"### 6.{n} " in md and f"<h3>6.{n} " in html
    term = {"id": "Persentil (p50, p90, p95, p99)", "en": "Percentile (p50, p90, p95, p99)",
            "de": "Perzentil (p50, p90, p95, p99)"}[lang]
    assert term in md and "Apdex" in md
    assert md.count("|") > 100 and "<svg" in html


def test_baseline_report_proposes_criteria_and_verification_shows_headroom(monkeypatch):
    monkeypatch.setattr(CAP.i18n, "language", lambda: "en")
    base = "\n".join(CAP.capacity_md(report_data(), 6))
    assert "Proposed acceptance criteria" in base and "Capacity baseline" in base
    ver = "\n".join(CAP.capacity_md(report_data(acceptance_cfg={"target_rps": 10, "p95_ms": 100}), 6))
    assert "Headroom over the target" in ver and "Verification against agreed" in ver
    assert "Proposed acceptance criteria" not in ver
    users = "\n".join(CAP.capacity_md(report_data(acceptance_cfg=LD.resolve_acceptance({"concurrent_users": 100})), 6))
    assert "derived from 100 concurrent active users" in users and "= 15 RPS" in users


def test_report_warns_about_a_generator_on_the_target_host(monkeypatch):
    monkeypatch.setattr(CAP.i18n, "language", lambda: "en")
    md = "\n".join(CAP.capacity_md(report_data(), 6))
    assert "same host as the system under test" in md
    md = "\n".join(CAP.capacity_md(report_data(topology="same-network"), 6))
    assert "same host as the system under test" not in md


def test_report_without_optional_phases(monkeypatch):
    monkeypatch.setattr(CAP.i18n, "language", lambda: "en")
    data = report_data(confirmed=None, soak=None, spike=None, recovered=None)
    for s in data["stages"]:
        s.pop("resources")
    charts = CAP.build_charts(data)
    assert set(charts) == {"rps", "lat", "err", "cls", "apdex"}
    md = "\n".join(CAP.capacity_md(data, 6, charts))
    assert "The soak test was not run" in md and "Server metrics were not monitored" in md
    assert "not measured (test aborted)" in md


def test_load_capacity_reads_only_complete_results(tmp_path):
    assert CAP.load_capacity(tmp_path) is None
    (tmp_path / "load.json").write_text('{"stages": [], "capacity": {}}', encoding="utf-8")
    assert CAP.load_capacity(tmp_path) is None


def test_nice_ceiling_and_threshold_lines_do_not_stretch_the_axis():
    assert CH.nice_ceiling(0) == 1.0 and CH.nice_ceiling(87) == 100.0 and CH.nice_ceiling(130) == 200.0
    svg = CH.line_chart("t", "d", ["1", "2"], [{"name": "a", "values": [10, 20], "color": "#000"}], "x", "y",
                        hlines=[{"value": 5000, "label": "far limit", "color": "#111"}])
    _svg_ok(svg)
    assert "far limit" not in svg


# ── rate limiter conditions (allowlist active or not) ──────────────────────
def limiting_sender(allowed):
    """A server whose rate limiter answers 429 after `allowed` requests."""
    count = {"n": 0}
    lock = __import__("threading").Lock()

    def send(sess, base, ep, timeout):
        with lock:
            count["n"] += 1
            n = count["n"]
        return (200 if n <= allowed else 429), 1.0
    return send


def test_scenario_precedence_and_default(monkeypatch):
    monkeypatch.delenv("SAK_LOAD_SCENARIO", raising=False)
    assert LD.scenario({}) == "without-allowlist"
    assert LD.scenario({"rate_limit": {"scenario": "both"}}) == "both"
    monkeypatch.setenv("SAK_LOAD_SCENARIO", "with-allowlist")
    assert LD.scenario({"rate_limit": {"scenario": "both"}}) == "with-allowlist"
    assert LD.scenario({}, "both") == "both"
    with pytest.raises(ValueError):
        LD.scenario({}, "sometimes")
    assert LD.conditions_of("both") == ["with-allowlist", "without-allowlist"]


def test_without_allowlist_records_the_first_limited_request_and_skips_confirmation():
    cfg = quick_cfg(start_rps=100, growth=2, max_rps=400)
    rows, history, reason, summary = LD.run_all(cfg, "http://t", lambda: None, limiting_sender(25),
                                                probe=lambda *a: True)
    state = summary["rate_limit"]
    assert reason == "limited" and state["engaged"] and state["healthy"]
    assert state["first_limited"]["request"] == 26
    assert summary["confirmed"] is None and summary["condition"] == "without-allowlist"
    row = rows[-1]
    assert row["kind"] == "load-no-ratelimit" and row["ok"] and "request ke-26" in row["note"]


@pytest.mark.parametrize("expected,ok", [(True, False), (False, True)])
def test_a_missing_rate_limiter_is_a_finding_only_when_expected(expected, ok):
    cfg = quick_cfg(rate_limit={"expected": expected}, confirm_runs=0)
    rows, *_ = LD.run_all(cfg, "http://t", lambda: None, fake_sender(0), probe=lambda *a: True)
    row = next(r for r in rows if r["kind"] == "load-no-ratelimit")
    assert row["ok"] is ok and "Tidak ada HTTP 429" in row["note"]
    assert remediation.classify("load", row["check"]) == "load-no-ratelimit"


def test_an_unhealthy_service_behind_the_limiter_is_a_finding():
    runner = LD.Runner(quick_cfg(), "http://t", lambda: None)
    runner.first_limited, runner.sent = {"request": 301, "level": 7.5}, 900
    hist = [stage(5, 5), stage(7.5, 3, error_rate=0.2, limited_rate=0.6)]
    st = LD.limiter_status(quick_cfg(), runner, hist, "limited")
    row = LD.limiter_row(st, hist, "limited", quick_cfg(), "u")
    assert not row["ok"] and "tetapi error 5xx" in row["note"]


def test_a_service_failing_before_the_limiter_dominates_is_reported_as_such():
    cfg = quick_cfg(rate_limit={"expected": True, "expected_requests": 100})
    runner = LD.Runner(cfg, "http://t", lambda: None)
    runner.first_limited, runner.sent = {"request": 2165, "level": 150.0}, 4500
    hist = [stage(150, 77, error_rate=0.52, limited_rate=0.04)]
    st = LD.limiter_status(cfg, runner, hist, "errors")
    assert not st["engaged"] and not st["healthy"]
    row = LD.limiter_row(st, hist, "errors", cfg, "u")
    assert not row["ok"] and "request ke-2165" in row["note"] and "di atas kapasitas layanan" in row["note"]
    run = {"stages": hist, "capacity": {"stop_reason": "errors", "rate_limit": st}}
    data = {"capacity": {"model": "open"}}
    assert CAP.overrun(st) and "request ke-2165" in CAP.limiter_line(data, run)
    assert CAP.limiter_short(run) == "layanan gagal sebelum rate limiter menahan"
    assert CAP.limiter_ok(st) is False
    # Without any 429 the verdict stays "does not hold".
    quiet = dict(st, first_limited=None)
    assert not CAP.overrun(quiet) and CAP.limiter_short({"stages": hist, "capacity": {"rate_limit": quiet}}) == \
        "tidak menahan"


def test_with_allowlist_has_no_limiter_row():
    rows, *_ = LD.run_all(quick_cfg(confirm_runs=0), "http://t", lambda: None, fake_sender(0),
                          probe=lambda *a: True, condition="with-allowlist")
    assert all(r["kind"] != "load-no-ratelimit" for r in rows)
    assert {r["condition"] for r in rows} == {"with-allowlist"}


def _run(condition, rows, reason="cap", target="http://t"):
    return {"condition": condition, "stop_reason": reason, "stages": [stage(10, 10)], "results": rows,
            "capacity": {"environment": {"target": target}, "stop_reason": reason, "condition": condition}}


def test_compose_output_prefers_the_allowlisted_run_and_keeps_the_limiter_verdict():
    limiter = {"check": "beban: rate limiter (allowlist tidak aktif)", "ok": False, "kind": "load-no-ratelimit"}
    stage_row = {"check": "beban: tahap 1, 10 request/detik", "ok": True, "kind": "load"}
    out = LD.compose_output({"without-allowlist": _run("without-allowlist", [stage_row, limiter], "limited"),
                             "with-allowlist": _run("with-allowlist", [stage_row])})
    assert out["primary"] == "with-allowlist" and out["stop_reason"] == "cap"
    assert out["results"] == [stage_row, limiter] and out["failures"] == 1
    only = LD.compose_output({"without-allowlist": _run("without-allowlist", [stage_row, limiter], "limited")})
    assert only["primary"] == "without-allowlist" and only["failures"] == 1


def test_single_condition_runs_add_up_for_the_same_target(tmp_path):
    out = tmp_path / "load.json"
    import json
    out.write_text(json.dumps(LD.compose_output({"with-allowlist": _run("with-allowlist", [])})), encoding="utf-8")
    assert set(LD.previous_runs(out, "http://t")) == {"with-allowlist"}
    assert LD.previous_runs(out, "http://other") == {}
    assert LD.previous_runs(tmp_path / "missing.json", "http://t") == {}


def test_switch_allowlist_runs_the_command_or_asks_the_operator():
    calls = []

    class Done:
        returncode = 0

    cfg = {"rate_limit": {"allowlist_on": "turn-on", "allowlist_off": "turn-off", "switch_wait_seconds": 0}}
    LD.switch_allowlist(cfg, True, run=lambda cmd, **kw: calls.append(cmd) or Done(), sleep=lambda s: None)
    LD.switch_allowlist(cfg, False, run=lambda cmd, **kw: calls.append(cmd) or Done(), sleep=lambda s: None)
    assert calls == ["turn-on", "turn-off"]
    asked = []
    LD.switch_allowlist({"rate_limit": {"switch_wait_seconds": 0}}, True, ask=asked.append, sleep=lambda s: None)
    assert asked and "mengaktifkan" in asked[0]

    class Failed:
        returncode = 3

    with pytest.raises(RuntimeError):
        LD.switch_allowlist(cfg, True, run=lambda cmd, **kw: Failed(), sleep=lambda s: None)
    assert LD.can_switch(cfg, False) and not LD.can_switch({}, False) and LD.can_switch({}, True)


def _main_cfg(tmp_path, extra=""):
    cfg = tmp_path / "load.yml"
    cfg.write_text("base_url: http://127.0.0.1:1\nendpoints:\n  - { path: / }\n"
                   "soak: { enabled: false }\nspike: { enabled: false }\n" + extra, encoding="utf-8")
    return cfg


def test_main_both_needs_switch_commands_without_a_terminal(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(LD.sys.stdin, "isatty", lambda: False, raising=False)
    assert LD.main(["--config", str(_main_cfg(tmp_path)), "--scenario", "both"]) == 2
    assert "allowlist_on" in capsys.readouterr().err


@pytest.mark.parametrize("abort", [False, True])
def test_main_both_always_switches_the_allowlist_off(tmp_path, monkeypatch, abort):
    switches = []
    monkeypatch.setattr(LD, "check_monitor", lambda cfg, sess: [])   # node_exporter reachable
    monkeypatch.setattr(LD, "switch_allowlist", lambda cfg, on, **kw: switches.append(on))

    def fake_run_all(cfg, base, make_session, condition="without-allowlist", **kw):
        reason = "aborted" if abort and condition == "with-allowlist" else "cap"
        row = {"check": "beban: kapasitas maksimum", "ok": True, "note": "n", "kind": "load", "condition": condition}
        return [row], [stage(10, 10)], reason, {"environment": {"target": base}, "stop_reason": reason,
                                                  "condition": condition}

    monkeypatch.setattr(LD, "run_all", fake_run_all)
    cfg = _main_cfg(tmp_path, "rate_limit: { allowlist_on: 'on', allowlist_off: 'off' }\n")
    out = tmp_path / "load.json"
    assert LD.main(["--config", str(cfg), "--scenario", "both", "--json", str(out)]) == 0
    assert switches == [True, False]
    import json
    data = json.loads(out.read_text(encoding="utf-8"))
    assert set(data["runs"]) == ({"with-allowlist"} if abort else {"with-allowlist", "without-allowlist"})
    assert data["primary"] == "with-allowlist"


def test_main_both_switches_the_allowlist_off_when_switching_on_fails(tmp_path, monkeypatch):
    switches = []
    monkeypatch.setattr(LD, "check_monitor", lambda cfg, sess: [])   # node_exporter reachable

    def failing_switch(cfg, on, **kw):
        switches.append(on)
        if on:
            raise RuntimeError("allowlist_on failed")

    monkeypatch.setattr(LD, "switch_allowlist", failing_switch)
    monkeypatch.setattr(LD, "run_all", lambda *a, **kw: pytest.fail("load must not start"))
    cfg = _main_cfg(tmp_path, "rate_limit: { allowlist_on: 'on', allowlist_off: 'off' }\n")
    with pytest.raises(RuntimeError):
        LD.main(["--config", str(cfg), "--scenario", "both"])
    assert switches == [True, False]


@pytest.mark.parametrize("lang", ["id", "en", "de"])
def test_report_compares_both_conditions(lang, monkeypatch):
    monkeypatch.setattr(CAP.i18n, "language", lambda: lang)
    data = report_data()
    data["capacity"]["condition"] = "with-allowlist"
    data["capacity"]["rate_limit"] = {"engaged": False, "healthy": True, "first_limited": None, "max_error_rate": 0.0,
                                      "expected": False, "note": "generator address on the allowlist"}
    limited = [stage(5, 5), stage(7.5, 3, limited_rate=0.7, classes={"2xx": 10, "3xx": 0, "4xx": 0, "429": 30,
                                                                     "5xx": 0, "timeout": 0})]
    without = {"stages": limited, "stop_reason": "limited",
               "capacity": dict(data["capacity"], condition="without-allowlist", stop_reason="limited",
                                rate_limit={"engaged": True, "healthy": True, "max_error_rate": 0.0, "expected": True,
                                            "first_limited": {"request": 301, "level": 7.5}, "requests_sent": 400})}
    data["runs"] = {"with-allowlist": {"stages": data["stages"], "capacity": data["capacity"], "stop_reason": "behind"},
                    "without-allowlist": without}
    data["primary"] = "with-allowlist"
    charts = CAP.build_charts(data)
    assert "lim" in charts
    _svg_ok(charts["lim"])
    md = "\n".join(CAP.capacity_md(data, 6, charts))
    html = CAP.capacity_html(data, 6, charts)
    assert "### 6.8 " in md and "<h3>6.8 " in html and "### 6.16 " in md
    assert "301" in md and "Allowlist" in md
    if lang == "en":
        assert "The rate limiter held back a single client with HTTP 429 from request 301" in md
        assert "Make sure the load generator allowlist is emptied" in md


def test_report_flags_a_missing_run_without_allowlist(monkeypatch):
    monkeypatch.setattr(CAP.i18n, "language", lambda: "en")
    data = report_data(condition="with-allowlist")
    md = "\n".join(CAP.capacity_md(data, 6))
    assert "The run without allowlist was not done" in md and "scenario without-allowlist or both" in md


# ── pentest and capacity reports stay separate ──────────────────────────────
def _separate_reports(tmp_path, monkeypatch):
    import json
    import report as RP
    data = report_data()
    data["results"] = [{"check": "Capacity below target", "ok": False, "kind": "load-below-target", "note": "low"}]
    (tmp_path / "load.json").write_text(json.dumps(data, default=str), encoding="utf-8")
    (tmp_path / "authz.json").write_text(json.dumps([{"endpoint": "Admin panel", "role": "anon", "status": 200,
                                                      "ok": False, "note": "open"}]), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["report.py", "--dir", str(tmp_path)])
    RP.main()
    return RP


def test_report_separates_pentest_and_capacity(tmp_path, monkeypatch):
    _separate_reports(tmp_path, monkeypatch)
    names = {"laporan.md": (RFN.PENTEST_REPORT, "md"), "laporan.html": (RFN.PENTEST_REPORT, "html"),
             "laporan-slides.html": (RFN.PENTEST_SLIDES, "html"), "laporan-kapasitas.md": (RFN.CAPACITY_REPORT, "md"),
             "laporan-kapasitas.html": (RFN.CAPACITY_REPORT, "html")}
    read = lambda n: (RFN.current(tmp_path, *names[n]) if n in names else tmp_path / n).read_text(encoding="utf-8")  # noqa: E731
    for pentest, capacity in (("laporan.md", "laporan-kapasitas.md"), ("laporan.html", "laporan-kapasitas.html")):
        p, c = read(pentest), read(capacity)
        assert "Admin panel" in p and "Capacity below target" not in p and "Uji Kapasitas" not in p
        assert "Capacity below target" in c and "Admin panel" not in c
    assert "## 1. " in read("laporan-kapasitas.md") and "### 1.16 " in read("laporan-kapasitas.md")
    assert "Daftar CVE" not in read("laporan-kapasitas.md")
    for name in ("laporan-kapasitas.md", "laporan-kapasitas.html"):    # no CVSS scores, so no CVSS note
        assert "Catatan CVSS" not in read(name) and "Lampiran" not in read(name)
    assert "Catatan CVSS" in read("laporan.md")
    assert "Capacity below target" not in read("laporan-slides.html")
    state = __import__("json").loads(read("document-versions.json"))
    assert state["pentest"]["version"] == 1 and state["capacity"]["version"] == 1   # numbered per report


def test_report_drops_stale_capacity_report(tmp_path, monkeypatch):
    RP = _separate_reports(tmp_path, monkeypatch)
    cap = RFN.current(tmp_path, RFN.CAPACITY_REPORT, "html")
    assert cap is not None and cap.name.endswith("-capacity-report-v1.html")
    (tmp_path / "load.json").unlink()
    RP.main()
    assert not cap.exists() and RFN.current(tmp_path, RFN.CAPACITY_REPORT) is None
    assert (tmp_path / RFN.ARCHIVE_DIR / cap.name).exists()                 # archived, never deleted
    assert RFN.current(tmp_path, RFN.PENTEST_REPORT, "md") is not None


NODE_TEXT = """# HELP node_cpu_seconds_total x
node_cpu_seconds_total{cpu="0",mode="idle"} 100
node_cpu_seconds_total{cpu="0",mode="user"} 20
node_memory_MemAvailable_bytes 4e9
node_memory_MemTotal_bytes 8e9
node_load1 0.5
"""


class _MonSess:
    def __init__(self, text="", status=200, fail=False):
        self.text, self.status, self.fail, self.headers_seen = text, status, fail, []

    def get(self, url, headers=None, timeout=None):
        self.headers_seen.append(headers)
        if self.fail:
            raise LD.requests.ConnectionError("refused")
        return type("R", (), {"status_code": self.status, "text": self.text})()


def test_node_exporter_is_required_for_a_capacity_test():
    assert "monitor.sources kosong" in LD.check_monitor({}, _MonSess(NODE_TEXT))[0]
    ok = {"monitor": {"sources": [{"name": "app", "url": "http://10.0.0.1:9100/metrics"}]}}
    assert LD.check_monitor(ok, _MonSess(NODE_TEXT)) == []                  # default node_exporter metric set
    assert [m["key"] for m in LD.monitor_sources(ok)[0]["metrics"]] == ["cpu", "memory", "load1"]
    down = LD.check_monitor(ok, _MonSess(fail=True))
    assert any("tidak dapat diakses" in p for p in down) and any("node_exporter" in p for p in down)
    assert any("HTTP 401" in p for p in LD.check_monitor(ok, _MonSess(NODE_TEXT, status=401)))
    other = LD.check_monitor(ok, _MonSess("process_cpu_seconds_total 3\n"))  # e.g. an app's own /metrics
    assert any("node_cpu_seconds_total" in p for p in other)


def test_configured_metrics_must_exist_and_cpu_memory_are_mandatory():
    only_load = {"monitor": {"sources": [{"name": "app", "url": "u", "metrics": [{"key": "load1", "metric": "node_load1"}]}]}}
    assert any("minimal satu sumber node_exporter" in p for p in LD.check_monitor(only_load, _MonSess(NODE_TEXT)))
    typo = {"monitor": {"sources": [{"name": "app", "url": "u", "metrics": [
        {"key": "cpu", "kind": "cpu_utilization"}, {"key": "memory", "kind": "memory_used_ratio"},
        {"key": "conn", "metric": "pg_stat_activity_count"}]}]}}
    assert LD.check_monitor(typo, _MonSess(NODE_TEXT)) == ["app/conn: metrik pg_stat_activity_count tidak ditemukan."]


def test_main_refuses_without_node_exporter(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(LD, "run_all", lambda *a, **kw: pytest.fail("load must not start"))
    assert LD.main(["--config", str(_main_cfg(tmp_path))]) == 2
    assert "node_exporter adalah syarat" in capsys.readouterr().err


def test_monitor_session_does_not_carry_the_target_token(monkeypatch):
    seen = {}

    class _Mon:
        def __init__(self, cfg, factory):
            seen["headers"] = dict(factory().headers)

        def start(self):
            raise RuntimeError("stop here")

    monkeypatch.setattr(LD, "Monitor", _Mon)
    with pytest.raises(RuntimeError):
        LD.run_all({"endpoints": [{"path": "/"}]}, "http://t", lambda: LD._session({"header": "Authorization",
                                                                                      "value": "Bearer secret"}, False))
    assert "Authorization" not in seen["headers"]


def test_run_all_ends_with_the_rate_limiter_phase_and_judges_from_it():
    """A limiter that answers 429 above 300 requests/second: the phase runs after the ramp, and the recovery probe
    after the phase."""
    order = []

    def limiter(sess, base, ep, timeout):
        return 200, 1.0

    original = LD.run_open_stage

    def stage_429(make_session, base, endpoints, rate, seconds, *args, **kwargs):
        order.append(rate)
        samples, n = original(make_session, base, endpoints, rate, seconds, *args, **kwargs)
        if rate > 300:   # a third of the requests get HTTP 429 above the limit
            samples = [((429,) + s[1:]) if i % 3 == 0 else s for i, s in enumerate(samples)]
        return samples, n

    cfg = quick_cfg(plan={"max_load": 450},
                    rate_limit={"expected": True, "expected_requests": 300, "window_seconds": 1,
                                "probe": {"enabled": True, "multiplier": 1.5, "seconds": 0.3}})
    LD.run_open_stage = stage_429
    try:
        rows, history, reason, summary = LD.run_all(cfg, "http://t", lambda: None, limiter,
                                                    probe=lambda *a: order.append("recovery") or True)
    finally:
        LD.run_open_stage = original
    assert order[-2:] == [450, "recovery"] and max(s["level"] for s in history) == 200
    st = summary["rate_limit"]
    assert st["phase"] == "probe" and st["engaged"] and st["healthy"] and st["probe"]["level"] == 450
    assert st["probe"]["limited_rate"] > 0.3 and st["capacity_rps"] == summary["capacity_rps"]
    assert rows[-1]["kind"] == "load-no-ratelimit" and rows[-1]["ok"] and "Fase uji rate limiter" in rows[-1]["note"]
    assert summary["parameters"]["rate_limit"]["probe"]["enabled"] is True
