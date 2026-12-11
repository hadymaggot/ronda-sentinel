"""Unit tests for the captcha module: pure, no network."""
import base64
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CP = _load("run_captcha_t", "tests/captcha/run_captcha.py")
RP = _load("report_cp_t", "report.py")


def _b64(svg):
    return base64.b64encode(svg.encode()).decode()


def _challenge(x=237, y=33, leak=True, extra=None):
    bg = (f'<svg viewBox="0 0 320 140"><rect width="320" height="140"/>'
          + (f'<g transform="translate({x},{y})"><path d="M0 0"/></g>' if leak else
             '<g transform="translate(0,0)"><path d="M0 0"/></g>') + "</svg>")
    pc = (f'<svg viewBox="0 0 50 50"><g clip-path="url(#c)">'
          + (f'<g transform="translate(-{x},-{y})"><rect/></g>' if leak else "<rect/>")
          + "</g></svg>")
    d = {"captcha_key": "K1", "background": _b64(bg), "puzzle_piece": _b64(pc),
         "y_position": y, "image_width": 320, "image_height": 140, "piece_size": 50}
    d.update(extra or {})
    return d


# --- answer keys ---
def test_explicit_answer_key_detected():
    rows = {r["check"]: r for r in CP.analyze_challenge({"answer": 120, "image_width": 320})}
    assert rows["kunci jawaban di response"]["ok"] is False
    assert "answer=120" in rows["kunci jawaban di response"]["note"]
    assert CP.find_answer_keys({"target_x": 10, "x_position": 4})
    assert not CP.find_answer_keys({"y_position": 33, "image_width": 320, "piece_size": 50,
                                    "captcha_key": "ABC"})                   # not an answer


# --- SVG translate ---
def test_translate_leaks_position():
    rows = {r["check"]: r for r in CP.analyze_challenge(_challenge(237, 33))}
    r = rows["SVG expose posisi target"]
    assert r["ok"] is False and r["x"] == 237 and r["kind"] == "captcha-answer-leak"
    assert "translate(-237,-33)" in r["note"] and "translate(237,33)" in r["note"]
    assert "y_position" in r["note"]


def test_no_offset_no_false_positive():
    rows = {r["check"]: r for r in CP.analyze_challenge(_challenge(leak=False))}
    assert rows["SVG expose posisi target"]["ok"] is True
    assert rows["kunci jawaban di response"]["ok"] is True


def test_translate_beyond_image_width_ignored():
    rows = {r["check"]: r for r in CP.analyze_challenge(_challenge(x=999, y=33))}
    assert rows["SVG expose posisi target"]["ok"] is True       # 999 > image_width 320


def test_decode_svg_layers_data_uri_and_raw():
    d = {"a": "data:image/svg+xml;base64," + _b64("<svg><g transform='translate(-5,-6)'/></svg>"),
         "b": "<svg><g transform='translate(1,2)'/></svg>" + " " * 40, "c": "bukan svg " * 10}
    layers = CP.decode_svg_layers(d)
    assert set(layers) == {"a", "b"}
    assert CP.translates(layers["a"]) == [(-5.0, -6.0)]


def test_y_matches_field_even_without_other_layer():
    pc = _b64('<svg><g transform="translate(-50,-33)"/></svg>')
    d = {"puzzle_piece": pc, "y_position": 33, "image_width": 320}
    leaks = CP.find_translate_leak(CP.decode_svg_layers(d), d)
    assert leaks and leaks[0]["x"] == 50 and leaks[0]["y_position"] is True


# --- randomness ---
def test_position_randomness():
    assert CP.evaluate_randomness([95]) is None
    constant = CP.evaluate_randomness([95, 95, 95])
    assert constant["ok"] is False and "tidak acak" in constant["note"]
    varied = CP.evaluate_randomness([95, 164])
    assert varied["ok"] is True and "bervariasi" in varied["note"]


# --- run with a fake session ---
class _R:
    def __init__(self, body, status=200):
        self._b, self.status_code = body, status

    def json(self):
        return self._b


class _S:
    def __init__(self, bodies):
        self.bodies, self.verify = list(bodies), True

    def request(self, method, url, **kw):
        return _R({"success": True, "data": self.bodies.pop(0)})


def test_run_two_samples_with_leak():
    cfg = {"base_url": "http://t", "samples": 2}
    rows = CP.run(cfg, sess=_S([_challenge(95), _challenge(164)]))
    by = {r["check"]: r for r in rows}
    assert by["SVG expose posisi target"]["ok"] is False
    assert by["posisi target tetap antar tantangan"]["ok"] is True
    assert all(r["url"].startswith("GET http://t/api/captcha") for r in rows)


def test_run_endpoint_error_raises():
    class _E(_S):
        def request(self, *a, **k):
            return _R({}, 500)
    try:
        CP.fetch({"base_url": "http://t"}, sess=_E([]))
        assert False, "harus melempar"
    except RuntimeError as exc:
        assert "HTTP 500" in str(exc)


# --- report integration ---
def test_report_includes_captcha(tmp_path):
    rows = CP.analyze_challenge(_challenge(237, 33))
    (tmp_path / "captcha.json").write_text(json.dumps(
        {"module": "captcha", "failures": 1, "results": rows}), encoding="utf-8")
    failed = [x for x in RP.collect(tmp_path) if not x["passed"]]
    assert failed and failed[0]["kind"] == "captcha-answer-leak" and failed[0]["severity"] == "medium"
    assert RP.cvss_for("captcha-answer-leak", "medium")[0] == 5.3
    assert "captcha-answer-leak" in RP.KIND_LABEL


# --- helpers for the dynamic checks ---
import pytest  # noqa: E402


class _Resp:
    def __init__(self, status=200, body=None, text=None, headers=None, content=b""):
        self.status_code, self._b = status, body
        self.text = text if text is not None else (json.dumps(body) if body is not None else "")
        self.headers, self.content = headers or {}, content

    def json(self):
        if self._b is None:
            raise ValueError("not json")
        return self._b


class _Sess:
    """Routes GET to `challenges` (popped in order) and other methods to `verify(body)`."""
    def __init__(self, challenges=(), verify=None, page=""):
        self.challenges, self.verify_fn, self.page = list(challenges), verify, page
        self.sent, self.verify, self.cookies = [], True, {}

    def request(self, method, url, json=None, headers=None, timeout=None):
        if method == "GET":
            return _Resp(200, {"data": self.challenges.pop(0)})
        self.sent.append(json)
        return self.verify_fn(json)

    def get(self, url, **kw):
        return _Resp(200, text=self.page)


def test_fill_keeps_type_of_lone_placeholder():
    body = CP.fill({"k": "{key}", "x": "{x}", "t": "{trajectory}", "s": "x={x}"},
                   {"key": "K", "x": 93.0, "trajectory": [{"t": 0}]})
    assert body == {"k": "K", "x": 93.0, "t": [{"t": 0}], "s": "x=93.0"}


def test_retry_after_is_capped_and_tolerant():
    assert CP.retry_after(_Resp(429, headers={"Retry-After": "12"})) == 12
    assert CP.retry_after(_Resp(429, headers={"Retry-After": "3600"})) == 90
    assert CP.retry_after(_Resp(429, headers={"Retry-After": "Wed, 21 Oct"})) == 60


def test_enforcement_needs_a_captcha_refusal():
    cfg = {"token_field": "captcha_token"}
    ok = CP.evaluate_enforcement("login", "tanpa token", 422, '{"errors":{"captcha_token":["wajib"]}}', cfg)
    assert ok["ok"] is True and ok["kind"] == "captcha-not-enforced"
    other = CP.evaluate_enforcement("login", "tanpa token", 422, '{"errors":{"email":["salah"]}}', cfg)
    assert other["ok"] is False and "tanpa menyebut captcha" in other["note"]
    assert CP.evaluate_enforcement("x", "token palsu", 200, "{}", cfg)["ok"] is False
    assert CP.evaluate_enforcement("x", "token palsu", 429, "", cfg)["skipped"] is True


def test_run_enforcement_sends_both_variants_without_real_token():
    seen = []

    def factory():
        return _Sess(verify=lambda body: (seen.append(body), _Resp(422, {"message": "captcha wajib"}))[1])
    cfg = {"enforcement": {"endpoints": [{"name": "login", "path": "/api/login",
                                          "body": {"email": "a@b.test", "captcha_token": "real"}}]}}
    rows = CP.run_enforcement(cfg, "http://t", factory)
    assert [r["ok"] for r in rows] == [True, True]
    assert "captcha_token" not in seen[0] and seen[1]["captcha_token"] == "sak-forged-captcha-token"


def test_run_enforcement_waits_out_rate_limit_then_checks_captcha():
    replies = [_Resp(429, {}, headers={"Retry-After": "7"}), _Resp(422, {"message": "captcha wajib"})]
    waits = []

    def factory():
        return _Sess(verify=lambda body: replies.pop(0) if replies else _Resp(422, {"message": "captcha wajib"}))
    cfg = {"enforcement": {"endpoints": [{"name": "login", "path": "/api/login", "body": {}}]}}
    rows = CP.run_enforcement(cfg, "http://t", factory, sleep=waits.append)
    assert rows[0]["ok"] is True and not rows[0].get("skipped") and rows[0]["status"] == 422
    assert waits[0] == 8


def test_run_enforcement_skips_when_still_limited_after_retries():
    waits = []

    def factory():
        return _Sess(verify=lambda body: _Resp(429, {}))
    cfg = {"enforcement": {"rate_limit_retries": 1, "rate_limit_wait_seconds": 5,
                           "endpoints": [{"name": "login", "path": "/api/login", "body": {}}]}}
    rows = CP.run_enforcement(cfg, "http://t", factory, sleep=waits.append)
    assert all(r.get("skipped") for r in rows) and "setelah menunggu" in rows[0]["note"]
    assert waits.count(6) == 2


def test_attempt_limit_verdicts():
    cfg = {"max_attempts": 5}
    wrong = (422, '{"verified": false}')
    assert CP.evaluate_attempt_limit([wrong] * 5 + [(410, "expired")] * 2, cfg)["ok"] is True
    assert CP.evaluate_attempt_limit([wrong] * 7, cfg)["ok"] is False
    accepted = CP.evaluate_attempt_limit([wrong, (200, '{"verified": true}')], cfg)
    assert accepted["ok"] is False and "ke-2" in accepted["note"]
    assert CP.evaluate_attempt_limit([(200, '{"verified": false}')] * 5 + [(429, "")], cfg)["ok"] is True


def test_attempt_limit_reports_actual_cutoff():
    cfg = {"max_attempts": 5}
    wrong = (422, '{"verified": false}')
    strict = CP.evaluate_attempt_limit([wrong] + [(410, "expired")] * 6, cfg)
    assert strict["ok"] is True and "setelah 1 jawaban salah" in strict["note"] and "ke-2" in strict["note"]
    first = CP.evaluate_attempt_limit([(410, "")] * 7, cfg)
    assert first["ok"] is True and "sejak percobaan pertama" in first["note"]
    reopened = CP.evaluate_attempt_limit([wrong, (429, ""), wrong, wrong], cfg)
    assert reopened["ok"] is False and "ke-3" in reopened["note"]


def test_human_trajectory_shape():
    import random
    tr = CP.human_trajectory(140, random.Random(1))
    assert tr[0]["x"] == 0 and tr[-1]["x"] == 140
    assert 600 <= tr[-1]["t"] <= 1600
    assert all(abs(p["y"]) <= 2.5 for p in tr)
    assert all(a["t"] <= b["t"] for a, b in zip(tr, tr[1:]))


def test_evaluate_math_is_safe_and_strict():
    assert CP.evaluate_math("Berapa hasil 7 + 5 = ?") == 12
    assert CP.evaluate_math("3 + 4 * 2") == 11
    assert CP.evaluate_math("9x3=?") == 27
    assert CP.evaluate_math("ID 2026-12") is None
    assert CP.evaluate_math("__import__('os')") is None


def test_detect_third_party_services():
    html = ('<div class="g-recaptcha"></div><script src="https://js.hcaptcha.com/1/api.js"></script>'
            '<div class="cf-turnstile"></div>')
    assert CP.detect_third_party(html) == ["reCAPTCHA", "hCaptcha", "Cloudflare Turnstile"]
    assert CP.detect_third_party("<form>login</form>") == []


def _png(img):
    import io
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


def _slider(gap_x=150, gap_y=40, seed=0):
    """Synthetic slider challenge: noisy background with a dark square hole, RGBA piece."""
    np = pytest.importorskip("numpy")
    Image = pytest.importorskip("PIL.Image")
    rng = np.random.default_rng(seed)
    bg = rng.integers(120, 255, size=(140, 320), dtype=np.uint8)
    bg[gap_y + 5:gap_y + 45, gap_x + 5:gap_x + 45] = 40      # same shape as the piece below
    piece = Image.new("RGBA", (50, 50), (0, 0, 0, 0))
    piece.paste((200, 200, 200, 255), (5, 5, 45, 45))
    return {"captcha_key": f"K{seed}", "background": "data:image/png;base64," + _png(Image.fromarray(bg)),
            "puzzle_piece": _png(piece), "y_position": gap_y, "image_width": 320,
            "image_height": 140, "piece_size": 50}


def test_detect_type_variants():
    det = CP.detect_type(_slider())
    assert det["type"] == "slider" and det["piece"] == "puzzle_piece" and det["background"] == "background"
    assert det["key"] == "captcha_key" and det["y"] == "y_position"
    assert CP.detect_type({"key": "k", "question": "Berapa 4 + 3 = ?"})["type"] == "math"
    one = {"captcha_id": "k", "img": _slider()["puzzle_piece"]}
    assert CP.detect_type(one)["type"] == "text-image"
    tp = CP.detect_type({"sitekey": "x", "widget": "https://challenges.cloudflare.com/turnstile/v0/api.js"})
    assert tp["type"] == "third-party" and tp["service"] == ["Cloudflare Turnstile"]
    assert CP.detect_type({"foo": 1})["type"] == "unknown"


def test_locate_gap_finds_synthetic_hole():
    np = pytest.importorskip("numpy")
    d = _slider(gap_x=187, gap_y=30)
    x, _ = CP.solve_slider(d, {})
    assert abs(x - 187) <= 2
    assert CP.locate_gap(np.full((140, 320), 200, dtype=np.uint8), np.ones((50, 50), bool))[0] == 0


def test_run_solve_slider_counts_success_and_respects_budget():
    targets = {}

    def verify(body):
        ok = abs(body["x_position"] - targets[body["captcha_key"]]) <= 2
        return _Resp(200, {"verified": ok})
    chs = [_slider(gap_x=60 + 40 * i, seed=i) for i in range(3)]
    for i, c in enumerate(chs):
        targets[c["captcha_key"]] = 60 + 40 * i
    sess = _Sess(chs, verify)
    rows = CP.run_solve({"base_url": "http://t", "solve": {"max_challenges": 3}}, "http://t", sess)
    assert rows[0]["ok"] is False and "3 dari 3" in rows[0]["note"] and "slider puzzle" in rows[0]["note"]
    assert len(sess.sent) == 3 and isinstance(sess.sent[0]["trajectory"], list)


def test_run_solve_math_and_stop_on_429():
    sess = _Sess([{"key": "a", "question": "2 + 2 = ?"}, {"key": "b", "question": "5 x 3 = ?"}],
                 lambda body: _Resp(200, {"success": True}) if body["answer"] == 4 else _Resp(429, {}))
    rows = CP.run_solve({"base_url": "http://t", "solve": {"max_challenges": 5}}, "http://t", sess)
    assert rows[0]["ok"] is False and "1 dari 1" in rows[0]["note"] and "429" in rows[0]["note"]
    assert sess.sent[0] == {"key": "a", "answer": 4}


def test_run_solve_never_attacks_third_party():
    sess = _Sess([{"token": "x", "script": "https://www.google.com/recaptcha/api.js"}], lambda b: 1 / 0)
    rows = CP.run_solve({"base_url": "http://t", "solve": True}, "http://t", sess)
    assert rows[0]["skipped"] is True and "reCAPTCHA" in rows[0]["note"] and not sess.sent


def test_fetch_handles_image_and_html():
    class _Img:
        verify = True

        def request(self, *a, **k):
            return _Resp(200, headers={"Content-Type": "image/png"}, content=b"\x89PNG....")
    data, _ = CP.fetch({"base_url": "http://t"}, sess=_Img())
    assert data == {"image": base64.b64encode(b"\x89PNG....").decode()}

    class _Html(_Img):
        def request(self, *a, **k):
            return _Resp(200, text='<div class="h-captcha"></div>', headers={"Content-Type": "text/html"})
    data, _ = CP.fetch({"base_url": "http://t"}, sess=_Html())
    row = CP.analyze_challenge(data)[0]
    assert row["ok"] is True and "hCaptcha" in row["note"]


def test_run_pages_only_and_failing_section_becomes_skip():
    class _Busy(_Sess):
        def request(self, method, url, **kw):
            return _Resp(500, {})
    sess = _Busy(page='<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>')
    cfg = {"base_url": "http://t", "endpoint": None, "pages": ["/login"],
           "attempt_limit": {"max_attempts": 1}}
    rows = CP.run(cfg, sess=sess)
    assert "Cloudflare Turnstile" in rows[0]["note"]
    assert rows[-1]["skipped"] is True and rows[-1]["kind"] == "captcha-no-attempt-limit"


def test_report_knows_captcha_solvable(tmp_path):
    rows = [{"check": "ketangguhan captcha terhadap solver otomatis", "status": 200, "ok": False,
             "kind": "captcha-solvable", "note": "lolos", "url": ""}]
    (tmp_path / "captcha.json").write_text(json.dumps(
        {"module": "captcha", "failures": 1, "results": rows}), encoding="utf-8")
    failed = [x for x in RP.collect(tmp_path) if not x["passed"]]
    assert failed[0]["kind"] == "captcha-solvable" and failed[0]["severity"] == "medium"
    assert RP.cvss_for("captcha-solvable", "medium")[0] == 5.3
    assert "captcha-solvable" in RP.KIND_LABEL


def test_active_blocks_need_bounty_permission(monkeypatch):
    sess = _Sess(page="")
    cfg = {"base_url": "http://t", "endpoint": None, "solve": True, "enforcement": {"endpoints": []}}
    monkeypatch.setenv("SAK_SCOPE_JSON", json.dumps({"allow_active": []}))
    rows = CP.run(cfg, sess=sess)
    assert len(rows) == 2 and all(r["skipped"] and "captcha-active" in r["note"] for r in rows)
    monkeypatch.setenv("SAK_SCOPE_JSON", json.dumps({"allow_active": ["captcha-active"]}))
    assert CP.bounty_gate() == ""


# --- proof-of-work (ALTCHA) ---
import hashlib  # noqa: E402
import struct  # noqa: E402


def _pow_v2(counter=5, cost=10, sig="SIG", prefix_len=8, algorithm="PBKDF2/SHA-256"):
    params = {"algorithm": algorithm, "cost": cost, "keyLength": 32, "nonce": "0a0b0c0d",
              "salt": "a1b2c3d4", "expiresAt": 1999999999, "keyPrefix": ""}
    if algorithm.startswith("PBKDF2/"):
        key = hashlib.pbkdf2_hmac("sha256", bytes.fromhex(params["nonce"]) + struct.pack(">I", counter),
                                  bytes.fromhex(params["salt"]), cost, 32).hex()
        params["keyPrefix"] = key[:prefix_len]
    return {"parameters": params, "signature": sig}


def _decode(payload):
    return json.loads(base64.b64decode(payload))


def test_pow_detected_v1_v2_and_not_slider():
    assert CP.pow_version(_pow_v2()) == 2 and CP.detect_type(_pow_v2())["type"] == "pow"
    v1 = {"algorithm": "SHA-256", "challenge": "ab", "salt": "s", "signature": "x", "maxnumber": 10}
    assert CP.pow_version(v1) == 1
    assert CP.pow_version(_challenge()) is None and CP.pow_version("html") is None


def test_solve_pow_v2_finds_counter_like_the_widget():
    res = CP.solve_pow(_pow_v2(counter=7))
    sol = _decode(res["payload"])
    assert res["counter"] == 7 and res["iterations"] == 8
    assert sol["solution"]["counter"] == 7 and sol["challenge"]["signature"] == "SIG"
    assert sol["solution"]["derivedKey"].startswith(sol["challenge"]["parameters"]["keyPrefix"])


def test_solve_pow_v1_and_unsupported_algorithm():
    salt = "salt?expires=1"
    v1 = {"algorithm": "SHA-256", "salt": salt, "signature": "S", "maxnumber": 100,
          "challenge": hashlib.sha256((salt + "42").encode()).hexdigest()}
    assert _decode(CP.solve_pow(v1)["payload"])["number"] == 42
    scrypt = _pow_v2()
    scrypt["parameters"]["algorithm"] = "SCRYPT"
    assert "belum didukung" in CP.solve_pow(scrypt)["reason"]


def test_analyze_pow_challenge_checks_for_leaked_counter():
    row = CP.analyze_challenge(_pow_v2())[0]
    assert row["ok"] is True and "counter rahasia tidak dikirim" in row["note"]
    leaky = _pow_v2()
    leaky["parameters"]["counter"] = 5
    assert CP.analyze_challenge(leaky)[0]["ok"] is False


def _pow_server(replay="used"):
    """Fake ALTCHA server behind the signature check of `_signing`: checks the key, and answers a second
    use with 'already used', 'expired', or acceptance (replay=None)."""
    used = set()

    def verify(body):
        p = _decode(body["payload"])
        params, sol, sig = p["challenge"]["parameters"], p["solution"], p["challenge"]["signature"]
        key = CP.pow_derive(params, sol["counter"]).hex()
        if key != sol["derivedKey"] or not key.startswith(params["keyPrefix"]):
            return _Resp(422, {"message": "Verifikasi captcha gagal."})
        if sig in used and replay:
            text = "Captcha sudah dipakai. Silakan muat ulang." if replay == "used" else "Captcha kedaluwarsa."
            return _Resp(410, {"message": text})
        used.add(sig)
        return _Resp(200, {"data": {"verified": True, "captcha_token": "T"}})
    return verify


def _pow_challenges(solves, tampers=2, tamper_prefix=2):
    chs = [_pow_v2(counter=3 + 2 * i, sig=f"S{i}") for i in range(solves)]
    return chs + [_pow_v2(sig=f"T{i}", prefix_len=tamper_prefix) for i in range(tampers)]


def test_run_solve_pow_reports_cost_replay_and_one_row_per_tamper_case():
    chs = _pow_challenges(2)
    sess = _Sess(chs, _signing(_pow_server(), chs))
    sv = {"max_challenges": 2, "pow_tamper_max_prefix": 8}
    rows = CP.run_solve({"base_url": "http://t", "solve": sv}, "http://t", sess)
    solve, replay, cost, prefix = rows
    assert solve["ok"] is True and "2 dari 2" in solve["note"] and solve["pow"]["avg_iterations"] == 5
    assert replay["kind"] == "captcha-replay" and replay["ok"] is True and replay["status"] == 410
    assert "sudah dipakai" in replay["note"] and not replay.get("skipped")
    assert [cost["tamper"], prefix["tamper"]] == ["cost", "key_prefix"]
    assert all(r["kind"] == "captcha-pow-tamper" and r["ok"] is True and r["status"] == 422 for r in (cost, prefix))
    # The replay goes out right after the first acceptance, before the second solve.
    first = sess.sent[0]["payload"]
    assert sess.sent[1]["payload"] == first and sess.sent[2]["payload"] != first
    forged = [_decode(b["payload"])["challenge"]["parameters"] for b in sess.sent[-2:]]
    assert forged[0]["cost"] == 1 and forged[0]["keyPrefix"] == chs[2]["parameters"]["keyPrefix"]
    assert forged[1]["cost"] == 10 and forged[1]["keyPrefix"] != chs[3]["parameters"]["keyPrefix"]


def _signing(server, chs, bound=("cost", "keyPrefix")):
    """Signature check of the fake server: a change to a `bound` parameter of an issued challenge is refused."""
    originals = {c["signature"]: dict(c["parameters"]) for c in chs}

    def verify(body):
        p = _decode(body["payload"])
        params, orig = p["challenge"]["parameters"], originals[p["challenge"]["signature"]]
        if any(params.get(f) != orig.get(f) for f in bound):
            return _Resp(422, {"message": "Verifikasi captcha gagal."})
        return server(body)
    return verify


def test_unbound_parameters_are_findings_per_case():
    chs = _pow_challenges(1)
    verify = _signing(_pow_server(replay=None), chs, bound=("keyPrefix",))   # the cost is not signed
    sv = {"max_challenges": 1, "pow_tamper_max_prefix": 8}
    rows = CP.run_solve({"base_url": "http://t", "solve": sv}, "http://t", _Sess(chs, verify))
    assert [r["ok"] for r in rows] == [True, False, False, True]
    assert "DITERIMA lagi" in rows[1]["note"]
    assert rows[2]["tamper"] == "cost" and "biaya proof-of-work dapat dihapus" in rows[2]["note"]
    assert rows[3]["tamper"] == "key_prefix" and "terikat tanda tangan server" in rows[3]["note"]


def test_a_replay_refused_as_expired_is_inconclusive():
    chs = _pow_challenges(1, tampers=0)
    rows = CP.run_solve({"base_url": "http://t", "solve": {"max_challenges": 1, "tamper": False}}, "http://t",
                        _Sess(chs, _signing(_pow_server(replay="expired"), chs)))
    assert rows[1]["skipped"] is True and "kedaluwarsa" in rows[1]["note"]


def test_a_long_key_prefix_skips_the_cost_case_without_a_fetch():
    chs = [_pow_v2(prefix_len=32, sig="L0"), _pow_v2(prefix_len=32, sig="L1")]
    sess = _Sess(chs, _signing(_pow_server(), chs))
    rows = CP.run_solve({"base_url": "http://t", "solve": {"max_challenges": 1}}, "http://t", sess)
    cost, prefix = rows[2], rows[3]
    assert cost["skipped"] and "keyPrefix 32" in cost["note"] and prefix["status"] == 422
    assert sess.challenges == []                          # one fetch for the solve, one for key_prefix


def test_http_429_during_the_solve_stops_the_tamper_cases_too():
    sess = _Sess([_pow_v2(), _pow_v2(sig="X")], lambda b: _Resp(429, {}))
    rows = CP.run_solve({"base_url": "http://t", "solve": {"max_challenges": 2, "replay": False}}, "http://t", sess)
    assert [r.get("skipped") for r in rows[1:]] == [True, True] and len(sess.sent) == 1
    assert len(sess.challenges) == 1                      # no challenge fetched after the 429


def test_cost_case_needs_a_short_key_prefix():
    long = _pow_v2(prefix_len=32)
    assert "keyPrefix 32" in CP.tamper_pow(long, "cost")["reason"]
    forged = _decode(CP.tamper_pow(long, "key_prefix")["payload"])
    assert forged["challenge"]["parameters"]["cost"] == 10
    assert forged["challenge"]["parameters"]["keyPrefix"] != long["parameters"]["keyPrefix"]
    assert forged["challenge"]["signature"] == "SIG"


# Reference vectors: solved with the official ALTCHA 3.9.0 worker code (dist/workers/sha.js, pbkdf2.js).
ALTCHA_VECTORS = [
    ({"algorithm": "SHA-256", "cost": 3, "keyLength": 32, "nonce": "0a0b0c0d0e0f", "salt": "a1b2c3d4",
      "keyPrefix": "00"}, 878, "0076057b9d348ab2f16d754159401d744ca92a4f67e3188a0f1dcc9102b8426c"),
    ({"algorithm": "SHA-512", "cost": 2, "keyLength": 32, "nonce": "01020304", "salt": "deadbeef",
      "keyPrefix": "0f"}, 85, "0f3372d150a05c5a2895fcfca34857d2be7227a79f680478438640e00873e1e5"),
    ({"algorithm": "PBKDF2/SHA-256", "cost": 50, "keyLength": 32, "nonce": "0a0b0c0d", "salt": "a1b2c3d4",
      "keyPrefix": "ab"}, 69, "ab017735884129ed6cb760cd1c27459a70e1fea641c2483d8b0c2ca5ceb9492a"),
    ({"algorithm": "PBKDF2/SHA-384", "cost": 20, "keyLength": 16, "nonce": "cafe", "salt": "beef",
      "keyPrefix": "1"}, 12, "1f207f41463bd3e93bd6def9e9fa75a6"),
]


def test_solver_matches_the_official_altcha_vectors():
    for params, counter, key in ALTCHA_VECTORS:
        assert CP.pow_derive(params, counter).hex() == key
        res = CP.solve_pow({"parameters": params, "signature": "S"})
        assert (res["counter"], res["derived_key"]) == (counter, key)


def test_attempt_limit_is_skipped_for_pow():
    rows = CP.run_attempt_limit({"base_url": "http://t", "attempt_limit": {}}, "http://t",
                                _Sess([_pow_v2()], lambda b: 1 / 0))
    assert rows[0]["skipped"] is True and "proof-of-work" in rows[0]["note"]


def test_report_knows_pow_kinds():
    for kind in ("captcha-replay", "captcha-pow-tamper"):
        assert kind in RP.KIND_LABEL and RP.cvss_for(kind, "medium")[0] == 5.3
