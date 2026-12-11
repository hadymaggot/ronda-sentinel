"""Unit tests for the rate limiter verdicts that depend on the rate sent, the report wording and the async engine."""
import http.server
import importlib.util
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LD = _load("run_load_le", "tests/load/run_load.py")
import capacity_report as CAP  # noqa: E402


def stage(level, rps, p95=50.0, error_rate=0.0, limited_rate=0.0, **extra):
    base = {"level": level, "offered_rps": level, "rps": rps, "sent_rps": rps, "p95": p95, "p50": p95 / 2,
            "p90": p95, "p99": p95, "max": p95, "mean": p95 / 2, "error_rate": error_rate,
            "limited_rate": limited_rate, "apdex": 0.95, "requests": int(rps * 10), "service_p95": p95,
            "lag_p95": 0.0, "effective_concurrency": 1.0}
    base.update(extra)
    return base


def status_for(cfg, hist, reason, first=None):
    runner = LD.Runner(cfg, "http://t", lambda: None)
    runner.first_limited, runner.sent = first, 1000
    return LD.limiter_status(cfg, runner, hist, reason)


# ── sent rate ────────────────────────────────────────────────────────────────
def test_sent_rate_counts_requests_that_left_inside_the_window():
    # (status, latency, name, intended, done, service ms): left at done - service.
    samples = [(200, 10, "a", 1.0, 1.01, 10.0),       # left at 1.0
               (200, 3000, "a", 1.5, 4.5, 500.0),     # left at 4.0 (it waited for a worker)
               (200, 10, "a", 0.5, 0.51, 10.0)]       # left at 0.5: inside the settle window
    s = LD.summarize(samples, 5.0, 10, settle=1.0)
    assert s["sent_rps"] == pytest.approx(2 / 4.0)


# ── limiter verdicts ─────────────────────────────────────────────────────────
def test_a_load_below_the_known_limit_does_not_exercise_the_limiter():
    cfg = {"rate_limit": {"expected": True, "expected_requests": 100, "window_seconds": 1}}
    hist = [stage(25, 25), stage(50, 40, p95=9000, error_rate=0.02)]
    st = status_for(cfg, hist, "errors")
    assert st["limit_rps"] == 100 and st["peak_sent_rps"] == 40 and st["exercised"] is False
    row = LD.limiter_row(st, hist, "errors", cfg, "u")
    assert row["ok"] is True and "tidak teruji" in row["note"] and "batas 100 request/detik" in row["note"]
    run = {"stages": hist, "capacity": {"stop_reason": "errors", "rate_limit": st}}
    assert CAP.untested(st) and CAP.limiter_ok(st) is None
    assert CAP.limiter_short(run) == "tidak teruji"
    assert "tidak melewati batas 100" in CAP.limiter_line({"capacity": {"model": "open"}}, run)


def test_a_generator_that_falls_behind_does_not_exercise_the_limiter():
    cfg = {"rate_limit": {"expected": True}, "max_workers": 1000}
    # The generator lags 80 s while the server answers in 4.5 s and 150 x 4.5 s fits in the pool: the generator.
    hist = [stage(150, 38, p95=86000, error_rate=0.59, service_p95=4500, lag_p95=83000, sent_rps=39)]
    st = status_for(cfg, hist, "errors")
    assert st["generator_bound"] and st["exercised"] is False
    row = LD.limiter_row(st, hist, "errors", cfg, "u")
    assert row["ok"] is True and "generator beban tertinggal" in row["note"]
    run = {"stages": hist, "capacity": {"stop_reason": "errors", "rate_limit": st}}
    assert "engine: async" in CAP.limiter_line({"capacity": {"model": "open"}}, run)


def test_a_load_above_the_limit_without_429_is_a_finding_when_expected():
    cfg = {"rate_limit": {"expected": True, "expected_requests": 100}}
    hist = [stage(150, 150), stage(225, 225)]
    st = status_for(cfg, hist, "cap")
    assert st["exercised"] is True
    assert LD.limiter_row(st, hist, "cap", cfg, "u")["ok"] is False
    assert CAP.limiter_ok(st) is False
    assert CAP.limiter_short({"stages": hist, "capacity": {"rate_limit": st}}) == "tidak menahan"


def test_no_429_without_a_known_limit_or_expectation_is_not_triggered():
    hist = [stage(25, 25), stage(50, 50)]
    st = status_for({}, hist, "cap")
    assert st["exercised"] is None and st["limit_rps"] is None
    row = LD.limiter_row(st, hist, "cap", {}, "u")
    assert row["ok"] is True and "tidak membuktikan ada atau tidaknya" in row["note"]
    run = {"stages": hist, "capacity": {"stop_reason": "cap", "rate_limit": st}}
    assert CAP.limiter_short(run) == "tidak terpicu"
    assert "tidak membuktikan" in CAP.limiter_line({"capacity": {"model": "open"}}, run)


def test_any_429_means_the_limiter_was_exercised():
    assert LD.exercised(False, {"request": 5, "level": 50}, True, 10, 100) is True
    assert LD.exercised(True, None, False, 0, None) is True
    assert LD.limit_rate({"expected_requests": 300, "window_seconds": 60}) == 5
    assert LD.limit_rate({}) is None


def test_old_output_without_the_new_fields_keeps_its_verdict():
    state = {"engaged": False, "healthy": True, "first_limited": None, "max_error_rate": 0.0, "expected": True}
    assert not CAP.untested(state) and CAP.limiter_ok(state) is False


# ── report wording ───────────────────────────────────────────────────────────
def _cap_data(topology="same-host", cpu_max=65.0, reason="errors"):
    resources = {"cpu": {"source": "s", "mean": cpu_max - 5, "max": cpu_max, "unit": "%"},
                 "load1": {"source": "s", "mean": 3.0, "max": 4.0, "unit": ""}}
    return {"capacity": {"stop_reason": reason, "topology": topology, "best": None, "recovered": True,
                         "model": "open"},
            "stages": [stage(50, 40, resources=resources)]}


def test_same_host_limitation_does_not_claim_a_network_path():
    lines = CAP.limitation_lines(_cap_data("same-host"))
    assert CAP.tx("lim_network_local") in lines and CAP.tx("lim_network") not in lines
    assert CAP.tx("lim_network") in CAP.limitation_lines(_cap_data("same-network"))


def test_analysis_points_to_a_per_service_limit_when_the_host_is_not_saturated():
    assert any("Tidak ada sumber daya host yang jenuh" in line for line in CAP.analysis_lines(_cap_data(cpu_max=65)))
    assert not any("Tidak ada sumber daya host" in line for line in CAP.analysis_lines(_cap_data(cpu_max=95)))
    assert not any("Tidak ada sumber daya host" in line
                   for line in CAP.analysis_lines(_cap_data(cpu_max=65, reason="limited")))


def _unmeasured_run():
    st = {"engaged": False, "healthy": False, "first_limited": None, "max_error_rate": 0.93, "expected": True,
          "peak_sent_rps": 40.0, "exercised": False, "generator_bound": False, "limit_rps": 100.0}
    stages = [stage(150, 40, p95=8000, error_rate=0.93, endpoints=[{"name": "E", "requests": 9, "rps": 1.0,
                                                                   "p50": 1.0, "p95": 2.0, "error_rate": 0.9}])]
    params = {"confirm_runs": 0, "soak": {"enabled": False}, "spike": {"enabled": True}}
    return {"capacity": {"stop_reason": "errors", "best": None, "confirmed": None, "soak": None, "spike": None,
                         "model": "open", "parameters": params, "rate_limit": st, "condition": "without-allowlist",
                         "recovered": True},
            "stages": stages, "stop_reason": "errors"}


def test_empty_capacity_cells_say_why():
    data = _unmeasured_run()
    rows = dict(CAP.summary_rows(data))
    assert rows[CAP.tx("m_cap")] == CAP.tx("n_unmeasured") and rows[CAP.tx("m_level")] == CAP.tx("c_unmeasured")
    assert rows[CAP.tx("m_stable")] == CAP.tx("n_off") and rows[CAP.tx("m_soak")] == CAP.tx("n_off")
    assert rows[CAP.tx("m_spike")] == CAP.tx("n_no_cap") and rows[CAP.tx("m_knee")] == CAP.tx("n_one_stage")
    assert rows[CAP.tx("m_rec")] == CAP.tx("n_no_rec")
    assert "-" not in rows.values()
    assert CAP.confirm_lines(data) == [CAP.tx("conf_off")]
    assert CAP.endurance_lines(data) == [CAP.tx("soak_off"), CAP.tx("spike_no_cap")]
    _, ep_rows = CAP.endpoint_table(data)
    assert ep_rows and ep_rows[0][0] == "E" and "150" in CAP.endpoint_note(data)
    _, rl_rows = CAP.ratelimit_table(data)
    assert rl_rows[0][2:5] == [CAP.tx("c_unmeasured"), "40 RPS", CAP.tx("c_none429")]
    data["capacity"]["engagement"] = "baseline"
    recs = CAP.recommendation_lines(data)
    assert CAP.tx("r_baseline_none") in recs and CAP.tx("r_baseline") not in recs


def test_parameter_table_names_the_engine():
    data = {"capacity": {"parameters": {"endpoints": [], "start_rps": 5, "max_rps": 50, "growth": 1.5,
                                        "step_seconds": 30, "max_error_rate": 0.01, "max_p95_ms": 3000,
                                        "plateau_gain": 0.05, "apdex_t_ms": 500, "request_timeout": 15,
                                        "engine": "async", "max_workers": 800},
                         "environment": {"target": "t", "client_cpu_count": 2, "client_platform": "p",
                                         "python": "3", "started": "a", "finished": "b", "duration_seconds": 1},
                         "model": "open"}}
    rows = dict(CAP.parameter_rows(data))
    assert rows[CAP.tx("p_engine")] == CAP.tx("p_engine_async") and rows[CAP.tx("p_workers")] == 800


# ── async engine ─────────────────────────────────────────────────────────────
class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    connections = set()

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        _Handler.connections.add(self.client_address)
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"hello ", b"world"):
                self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        if self.path == "/slow":
            time.sleep(1.0)
        if self.path == "/close":
            body = b"bye"
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True
            return
        code = 429 if self.path == "/limited" else 200
        body = (self.headers.get("X-Probe") or "ok").encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        self.send_response(201 if body.startswith(b"{") else 400)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture()
def server():
    _Handler.connections = set()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.daemon_threads = True
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


class _Sess:
    headers = {"X-Probe": "hdr", "User-Agent": "kit-test"}
    verify = True


def test_async_engine_reads_every_body_kind_and_reuses_connections(server):
    endpoints = [{"path": "/a"}, {"path": "/chunked"}, {"path": "/limited"}, {"path": "/close"},
                 {"path": "/p", "method": "POST", "json": {"x": 1}}]
    samples, elapsed = LD.run_open_stage_async(lambda: _Sess(), server, endpoints, 50, 1.0, 5, 4)
    assert len(samples) == 50 and elapsed >= 0.9
    codes = sorted({s[0] for s in samples})
    assert codes == [200, 201, 429]
    # Keep-alive: far fewer client connections than requests (the /close endpoint forces some new ones).
    assert len(_Handler.connections) < 30


def test_async_engine_times_out_and_counts_the_failure(server):
    samples, _ = LD.run_open_stage_async(lambda: _Sess(), server, [{"path": "/slow"}], 4, 0.5, 0.2, 10)
    assert samples and all(s[0] is None for s in samples)


def test_async_engine_reports_refused_connections_as_failures_never_sent():
    samples, _ = LD.run_open_stage_async(lambda: _Sess(), "http://127.0.0.1:1", [{"path": "/"}], 5, 0.4, 1, 5)
    assert samples and all(s[0] is None and s[6] is None for s in samples)
    # Requests that never got a connection did not reach the target: they do not count as sent.
    assert LD.summarize(samples, 0.4, 5)["sent_rps"] == 0


def test_async_engine_records_the_send_time_of_written_requests(server):
    samples, _ = LD.run_open_stage_async(lambda: _Sess(), server, [{"path": "/slow"}], 4, 0.5, 3, 10)
    assert samples and all(s[0] == 200 for s in samples)
    for s in samples:
        assert s[3] <= s[6] <= s[4] and s[5] >= 900   # written after its slot, answered about 1 s later


def test_sent_time_prefers_the_recorded_send_time():
    assert LD.sent_time((200, 10, "a", 1.0, 2.0, 500.0)) == 1.5
    assert LD.sent_time((200, 10, "a", 1.0, 2.0, 500.0, 1.2)) == 1.2
    assert LD.sent_time((None, 10, "a", 1.0, 2.0, 500.0, None)) is None


def test_async_engine_keeps_the_base_path_and_host_header():
    client = LD.AsyncHTTP("https://user@example.test:8443/api/", {"Host": "spoof", "Accept": "*/*"}, verify=False)
    raw, method = client._request_bytes({"path": "/v1/x", "method": "put", "json": {"a": 1}})
    head = raw.decode("latin-1")
    assert head.startswith("PUT /api/v1/x HTTP/1.1\r\nHost: example.test:8443\r\n")
    assert "spoof" not in head and "Content-Length: 8" in head and method == "PUT"
    assert client.port == 8443 and client.ssl is not None and client.ssl.verify_mode.name == "CERT_NONE"


def test_runner_uses_the_async_engine_when_configured(monkeypatch):
    called = {}

    def fake_async(make_session, base, endpoints, rate, seconds, timeout, workers, **kw):
        called["workers"] = workers
        return [(200, 5.0, "a", 0.5, 0.505, 5.0)], seconds

    monkeypatch.setattr(LD, "run_open_stage_async", fake_async)
    cfg = {"engine": "async", "max_workers": 700, "endpoints": [{"path": "/"}]}
    st = LD.Runner(cfg, "http://t", lambda: None).stage(5, 1.0, 0.0)
    assert called["workers"] == 700 and st["requests"] == 1


def test_main_rejects_an_unknown_engine(tmp_path, capsys):
    cfg = tmp_path / "load.yml"
    cfg.write_text("base_url: http://127.0.0.1:1\nendpoints:\n  - { path: / }\nengine: turbo\n", encoding="utf-8")
    assert LD.main(["--config", str(cfg)]) == 2
    assert "engine tidak dikenal" in capsys.readouterr().err
