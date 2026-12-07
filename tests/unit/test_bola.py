"""Unit tests for the bola module: evaluators and the owner/intruder flow with a fake sender."""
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


BO = _load("run_bola_t", "tests/bola/run_bola.py")
URL = "GET http://t/api/doc/1"


def test_intruder_2xx_is_a_finding():
    r = BO.evaluate_intruder("doc", "read", "b", 200, "{}", [], URL)
    assert r["ok"] is False and r["kind"] == "idor" and "membaca" in r["note"]


def test_intruder_write_2xx_is_a_finding():
    assert "menulis" in BO.evaluate_intruder("doc", "upload", "b", 201, "{}", [], URL, wrote=True)["note"]


def test_intruder_denied_passes():
    for code in (401, 403, 404):
        assert BO.evaluate_intruder("doc", "read", "b", code, "", [], URL)["ok"] is True


def test_list_with_empty_result_passes_but_with_owner_record_fails():
    empty = BO.evaluate_intruder("doc", "list", "b", 200, '{"data": []}', ["DOC-1"], URL)
    leak = BO.evaluate_intruder("doc", "list", "b", 200, '{"data": [{"id": "DOC-1"}]}', ["DOC-1"], URL)
    assert empty["ok"] is True and leak["ok"] is False


def test_server_error_is_skipped():
    assert "skip" in BO.evaluate_intruder("doc", "read", "b", 500, "", [], URL)["note"]


def test_failed_owner_control_is_reported_as_skipped():
    assert "skip" in BO.evaluate_owner("doc", "read", 404, URL)["note"]
    assert "valid" in BO.evaluate_owner("doc", "read", 200, URL)["note"]


def test_render_fills_placeholders_and_keeps_unknown_ones():
    assert BO.render("/a/{id}/{other}", {"id": "7"}) == "/a/7/{other}"


class FakeSender:
    def __init__(self, vulnerable):
        self.vulnerable = vulnerable
        self.calls = []

    def __call__(self, sess, base, probe, values):
        self.calls.append((sess, probe.get("method", "GET"), probe["path"]))
        if sess == "owner":
            return 200, '{"data": {"id": 55}}', {"data": {"id": 55}}
        return (200, '{"data": {"id": 55}}', {"data": {"id": 55}}) if self.vulnerable else (403, "", None)


OBJECT = {"name": "doc", "owner": "owner", "intruders": ["b"], "values": {"id": "D1"},
          "probes": [{"name": "read", "path": "/api/doc/{id}"},
                     {"name": "upload", "method": "POST", "path": "/api/doc", "json": {"x": 1},
                      "cleanup": {"path": "/api/doc/{id}", "id_field": "data.id"}}]}


def test_object_flow_secure_server_has_no_finding():
    rows = BO.run_object({}, "http://t", OBJECT, {"owner": "owner", "b": "b"}, sender=FakeSender(False))
    assert rows and all(r["ok"] for r in rows)


def test_object_flow_vulnerable_server_flags_read_and_write_and_cleans_up():
    fake = FakeSender(True)
    rows = BO.run_object({}, "http://t", OBJECT, {"owner": "owner", "b": "b"}, sender=fake)
    assert len([r for r in rows if not r["ok"]]) == 2
    assert ("owner", "DELETE", "/api/doc/{id}") in fake.calls


def test_write_probe_is_not_sent_as_owner_by_default():
    fake = FakeSender(False)
    BO.run_object({}, "http://t", OBJECT, {"owner": "owner", "b": "b"}, sender=fake)
    assert ("owner", "POST", "/api/doc") not in fake.calls
