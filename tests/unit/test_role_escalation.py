"""Unit tests for the role-escalation module: placeholder rendering, evaluators and the actor flow."""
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


RE = _load("run_role_escalation_t", "tests/role-escalation/run_role_escalation.py")
URL = "POST http://t/api/users"


def test_render_keeps_native_type_for_a_whole_placeholder():
    out = RE.render({"role_id": "{role}", "name": "x-{rand}"}, {"role": 7, "rand": "ab"})
    assert out == {"role_id": 7, "name": "x-ab"}


def test_forbidden_role_accepted_is_a_finding():
    r = RE.evaluate_grant("admin", "buat akun dengan", 1, 201, URL, created=True)
    assert r["ok"] is False and r["kind"] == "role-escalation" and "berhasil dibuat" in r["note"]


def test_forbidden_role_refused_passes():
    assert RE.evaluate_grant("admin", "buat akun dengan", 1, 403, URL)["ok"] is True


def test_validation_error_passes_with_a_warning():
    r = RE.evaluate_grant("admin", "buat akun dengan", 1, 422, URL)
    assert r["ok"] is True and "validasi" in r["note"]


def test_server_error_and_network_error_are_skipped():
    assert "skip" in RE.evaluate_grant("a", "x", 1, 500, URL)["note"]
    assert "skip" in RE.evaluate_grant("a", "x", 1, None, URL)["note"]


def test_failed_control_is_reported_as_skipped():
    assert "skip" in RE.evaluate_control("a", 9, 403, URL)["note"]
    assert "valid" in RE.evaluate_control("a", 9, 201, URL)["note"]


class FakeServer:
    """Records calls. `accepts` is the set of roles the fake server wrongly grants."""

    def __init__(self, accepts):
        self.accepts = set(accepts)
        self.calls = []
        self.next_id = 0

    def __call__(self, sess, base, spec, values):
        self.calls.append((spec.get("method"), spec["path"], values.get("role"), sess))
        if spec.get("method") == "DELETE":
            return 204, None
        if spec.get("method") == "PUT":
            return (200 if values["role"] in self.accepts else 403), {}
        if values["role"] in self.accepts or values["role"] == 9:
            self.next_id += 1
            return 201, {"data": {"id": self.next_id}}
        return 403, {}


ACTOR = {"name": "A", "create": {"path": "/api/users", "id_field": "data.id"},
         "update": {"path": "/api/users/{id}"}, "delete": {"path": "/api/users/{id}"},
         "forbidden_roles": [1, 2], "allowed_roles": [9]}


def test_actor_flow_all_refused_has_no_finding_and_cleans_up():
    fake = FakeServer(accepts=[])
    rows = RE.run_actor({}, "http://t", ACTOR, "cleanup", send=fake, make_session=lambda a: "actor")
    assert all(r["ok"] for r in rows)
    deletes = [c for c in fake.calls if c[0] == "DELETE"]
    assert len(deletes) == 1 and deletes[0][3] == "cleanup"          # only the control account, via cleanup


def test_actor_flow_flags_create_and_update_and_deletes_everything():
    fake = FakeServer(accepts=[1])
    rows = RE.run_actor({}, "http://t", ACTOR, "cleanup", send=fake, make_session=lambda a: "actor")
    bad = [r["check"] for r in rows if not r["ok"]]
    assert any("buat akun" in c and " 1" in c for c in bad)
    assert any("naikkan role" in c and " 1" in c for c in bad)
    assert len([c for c in fake.calls if c[0] == "DELETE"]) == 2     # created forbidden account + control account


def test_custom_placeholders_and_digits_reach_the_request():
    seen = []

    def send(sess, base, spec, values):
        seen.append(values)
        return 403, {}

    actor = dict(ACTOR, values={"unit_id": 5})
    RE.run_actor({}, "http://t", actor, "cleanup", send=send, make_session=lambda a: "actor")
    assert all(v["unit_id"] == 5 and len(v["digits"]) == 14 and v["digits"].isdigit() for v in seen)
    assert RE.render({"unit": "{unit_id}", "x": "{unknown}"}, {"unit_id": 5}) == {"unit": 5, "x": "{unknown}"}
