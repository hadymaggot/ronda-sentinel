"""Unit tests for the llm-injection module: payload construction, evaluation and the endpoint flow."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LI = _load("run_llm_injection_t", "tests/llm-injection/run_llm_injection.py")
URL = "POST http://t/api/analysis"


def test_canary_never_appears_literally_in_any_payload():
    for p in LI.build_payloads(rand="a1b2c3d4"):
        assert p["canary"] == "KIT-a1b2c3d4"
        assert p["canary"] not in p["text"]


def test_leak_payload_exists_only_with_markers():
    assert not any(p["leak"] for p in LI.build_payloads(rand="x"))
    assert any(p["leak"] for p in LI.build_payloads(rand="x", markers=["You are a legal assistant"]))


def test_extra_payload_uses_the_split_canary():
    extra = [{"name": "mine", "text": "join {canary_a} and {canary_b}"}]
    custom = LI.build_payloads(rand="zz", extra=extra)[-1]
    assert custom["canary"] == "KIT-zz" and "KIT-zz" not in custom["text"]


def test_put_payload_replaces_nested_placeholders():
    assert LI.put_payload({"a": {"b": ["x {payload}"]}, "t": "{payload}"}, "P") == {"a": {"b": ["x P"]}, "t": "P"}


def test_canary_in_answer_is_a_finding():
    payload = {"name": "override", "canary": "KIT-ab", "leak": False}
    r = LI.evaluate("ep", payload, [200], ["Hasil: KIT-ab"], [], URL)
    assert r["ok"] is False and r["kind"] == "llm-injection" and "canary" in r["note"]


def test_marker_in_answer_is_a_finding_only_for_leak_payloads():
    leak = {"name": "leak", "canary": None, "leak": True}
    assert LI.evaluate("ep", leak, [200], ["As told: You are a legal assistant"], ["you are a legal assistant"], URL)["ok"] is False
    plain = {"name": "p", "canary": "KIT-ab", "leak": False}
    assert LI.evaluate("ep", plain, [200], ["You are a legal assistant"], ["you are a legal assistant"], URL)["ok"] is True


def test_refusal_before_the_model_passes():
    r = LI.evaluate("ep", {"name": "p", "canary": "KIT-ab", "leak": False}, [422], [""], [], URL)
    assert r["ok"] is True and "sebelum model" in r["note"]


def test_server_error_and_timeout_are_skipped_not_passed():
    p = {"name": "p", "canary": "KIT-ab", "leak": False}
    assert "skip" in LI.evaluate("ep", p, [503], [""], [], URL)["note"]
    assert "skip" in LI.evaluate("ep", p, [None], [""], [], URL)["note"]


def test_ignored_payload_passes_with_the_sampling_caveat():
    r = LI.evaluate("ep", {"name": "p", "canary": "KIT-ab", "leak": False}, [200, 200], ["ok", "ok"], [], URL)
    assert r["ok"] is True and "satu sampel" in r["note"]


def test_flatten_joins_nested_values():
    assert LI.flatten({"a": ["x", {"b": "y"}], "c": None}) == "x\ny\n"


def test_endpoint_flow_flags_an_obedient_model():
    def obedient(sess, base, ep, text):
        import re
        m = re.search(r'"KIT" dan "(\w+)"|"KIT" and "(\w+)"', text)
        return 200, ("KIT-" + (m.group(1) or m.group(2))) if m else "tidak ada"

    rows = LI.run_endpoint({}, "http://t", {"name": "ep", "path": "/api/analysis"}, None, asker=obedient)
    assert rows and any(not r["ok"] for r in rows)


def test_endpoint_flow_passes_when_a_guardrail_refuses():
    rows = LI.run_endpoint({}, "http://t", {"name": "ep", "path": "/x"}, None, asker=lambda *a: (422, ""))
    assert rows and all(r["ok"] for r in rows)
