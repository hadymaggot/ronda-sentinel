"""Unit tests for the remediation form: baseline, computed statuses, config, output files."""
import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RP = _load("report_rf_t", "report.py")
RF = RP.RF
RFN = RP.RFN

SOLVABLE = {"check": "ketangguhan captcha terhadap solver otomatis", "status": 200, "ok": False,
            "kind": "captcha-solvable", "note": "lolos 10 dari 10", "url": "POST http://t/api/captcha/verify"}
PASSED = {**SOLVABLE, "ok": True, "status": None, "note": "Solver otomatis gagal"}
LIMIT_FAIL = {"check": "batas percobaan per tantangan captcha", "status": 422, "ok": False,
              "kind": "captcha-no-attempt-limit", "note": "tidak dibatalkan", "url": ""}


def _write(d, rows, stamp, name="captcha.json", module="captcha"):
    p = d / name
    p.write_text(json.dumps({"module": module, "failures": sum(not r["ok"] for r in rows), "results": rows}),
                 encoding="utf-8")
    os.utime(p, (stamp, stamp))


def _build(d, version="2", project=None):
    findings = RP.collect(d)
    alerts = RP.group_alerts([f for f in findings if not f["passed"]])
    return RF.generate(d, findings, alerts, version, RP.MODULE_FILES, lambda s: s.capitalize(),
                       "demo-app", "https://demo.test", "Tester Org", project or d.parent)


def _rows(d):
    base = RF.load_baseline(d)
    findings = RP.collect(d)
    alerts = RP.group_alerts([f for f in findings if not f["passed"]])
    cfg = RF.load_config(d.parent)
    return {r["kind"]: r for r in RF.build_rows(d, base, alerts, findings, cfg, RP.MODULE_FILES, "3")}


def _setup(tmp_path):
    d = tmp_path / "reports"
    d.mkdir()
    _write(d, [SOLVABLE], 1_000_000)
    paths = _build(d, "1")
    return d, paths


def test_first_build_freezes_baseline_and_writes_form(tmp_path):
    d, paths = _setup(tmp_path)
    base = RF.load_baseline(d)
    assert base["version"] == "1" and base["alerts"][0]["kind"] == "captcha-solvable"
    assert [p.name.split("-remediation-form-")[1] for p in paths] == ["v1.md", "v1.html"]
    md = RFN.current(d, RFN.REMEDIATION_FORM, "md").read_text(encoding="utf-8")
    assert "Dalam Proses" in md and RF.PLACEHOLDER_FIX in md and RF.PLACEHOLDER_EVIDENCE_FIX in md


def test_fixed_only_after_the_module_was_run_again(tmp_path):
    d, _ = _setup(tmp_path)
    _write(d, [PASSED], 1_000_000)                     # same write time: not a retest
    assert _rows(d)["captcha-solvable"]["status"] == RF.IN_PROGRESS
    assert "Belum diuji ulang" in _rows(d)["captcha-solvable"]["verification"]
    _write(d, [PASSED], 2_000_000)                     # rerun after the baseline, finding gone
    row = _rows(d)["captcha-solvable"]
    assert row["status"] == RF.FIXED and "captcha" in row["verification"] and "1 cek" in row["verification"]


def test_still_failing_stays_in_progress_and_new_findings_are_listed(tmp_path):
    d, _ = _setup(tmp_path)
    _write(d, [SOLVABLE, LIMIT_FAIL], 2_000_000)
    rows = _rows(d)
    assert rows["captcha-solvable"]["status"] == RF.IN_PROGRESS
    assert "masih menemukan 1 instance" in rows["captcha-solvable"]["verification"]
    assert "setelah baseline" in rows["captcha-no-attempt-limit"]["verification"]


def test_config_accepts_risk_and_fills_text_but_cannot_mark_fixed(tmp_path):
    d, _ = _setup(tmp_path)
    (tmp_path / "config").mkdir()
    (tmp_path / "evidence.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    (tmp_path / "config" / RF.CONFIG_NAME).write_text(
        "owner: Demo Org\nenvironment: staging\nnumber: 12/PER/2026\n"
        "assessment: {name: Security Assessment, number: 7/LAP/2026, start: 2026-03-02, end: 2026-03-06}\n"
        "signature: {place: Jakarta, name: Budi}\n"
        "findings:\n  captcha-solvable: {status: accepted, fix: Kompensasi rate limit, evidence: {fix: evidence.png}}\n"
        "  captcha-no-attempt-limit: {status: fixed}\n", encoding="utf-8")
    _write(d, [SOLVABLE, LIMIT_FAIL], 2_000_000)
    rows = _rows(d)
    assert rows["captcha-solvable"]["status"] == RF.ACCEPTED
    assert rows["captcha-no-attempt-limit"]["status"] == RF.IN_PROGRESS     # "fixed" cannot be typed
    _build(d, "3")
    html = RFN.current(d, RFN.REMEDIATION_FORM, "html").read_text(encoding="utf-8")
    assert "Demo Org" in html and "12/PER/2026" in html and "☒ <i>Staging</i>" in html
    assert "Kompensasi rate limit" in html and "data:image/png;base64," in html
    assert "2 Maret 2026" in html and "Jakarta" in html and "Budi" in html
    assert "Risiko Diterima" in html


def test_no_findings_no_form_and_stale_form_removed(tmp_path):
    d = tmp_path / "reports"
    d.mkdir()
    (d / "formulir-perbaikan.md").write_text("old", encoding="utf-8")          # name of earlier releases
    (d / "reports-remediation-form-v1.md").write_text("old", encoding="utf-8")
    _write(d, [PASSED], 1_000_000)
    assert _build(d, "1") == []
    assert RFN.current(d, RFN.REMEDIATION_FORM, "md") is None and RF.load_baseline(d) is None
    assert not (d / "formulir-perbaikan.md").exists() and not (d / "reports-remediation-form-v1.md").exists()
    assert (d / RFN.ARCHIVE_DIR / "formulir-perbaikan.md").exists()           # archived, never deleted


def test_all_fixed_summary(tmp_path):
    d, _ = _setup(tmp_path)
    _write(d, [PASSED], 2_000_000)
    _build(d, "2")
    md = RFN.current(d, RFN.REMEDIATION_FORM, "md").read_text(encoding="utf-8")
    assert "Seluruh temuan pada demo-app telah ditindaklanjuti oleh Tester Org." in md
    assert "| Captcha dapat dipecahkan otomatis | Medium | Diperbaiki |" in md


def test_english_form(tmp_path, monkeypatch):
    monkeypatch.setenv("SAK_LANG", "en")
    RP.i18n.reset_cache()
    try:
        d, _ = _setup(tmp_path)
        md = RFN.current(d, RFN.REMEDIATION_FORM, "md").read_text(encoding="utf-8")
        assert "REMEDIATION RESULTS" in md and "In progress" in md
    finally:
        monkeypatch.delenv("SAK_LANG")
        RP.i18n.reset_cache()


def test_clean_keeps_baseline():
    src = (ROOT / "audit.py").read_text(encoding="utf-8")
    assert '"baseline.json"' in src and "def mod_baseline" in src


def test_details_filled_from_existing_config(tmp_path):
    targets = {"name": "demo-app", "base_url": "https://10.1.2.3", "report": {"owner": "Demo Org"}}
    assert RF.ip_from_targets(targets) == "10.1.2.3"
    assert RF.ip_from_targets({"base_url": "https://app.example.test"}) == ""      # no DNS lookup
    assert RF.environment_from_targets({"base_url": "https://dev.example.test"}) == "development"
    assert RF.environment_from_targets({"base_url": "https://staging-app.example.test"}) == "staging"
    assert RF.environment_from_targets({"base_url": "https://app.example.test", "environment": "Production"}) == "production"
    assert RF.environment_from_targets({"base_url": "https://devices.example.test"}) == ""
    base = {"stamps": {"a.json": 1_700_000_000, "b.json": 1_700_300_000}}
    meta = RF.form_meta({}, "", "", "Tester Org", RF.dt.datetime(2026, 12, 9), targets,
                        {"approver": "Budi"}, base)
    assert meta["system"] == "demo-app" and meta["url"] == "https://10.1.2.3" and meta["ip"] == "10.1.2.3"
    assert meta["owner"] == "Demo Org" and meta["signer_org"] == "Demo Org" and meta["signer_name"] == "Budi"
    day = lambda ts: RF.dt.datetime.fromtimestamp(ts).date().isoformat()   # local time zone, like the form
    assert meta["assessment_start"] == day(1_700_000_000) and meta["assessment_end"] == day(1_700_300_000)
    assert meta["fixed_by"] == "Tester Org"
    # remediation-form.yml always wins over the derived values
    over = RF.form_meta({"ip": "192.0.2.1", "signature": {"name": "Ani"}}, "", "", "", RF.dt.datetime(2026, 12, 9),
                        targets, {"approver": "Budi"}, base)
    assert over["ip"] == "192.0.2.1" and over["signer_name"] == "Ani"


def test_load_plan_approver_is_read_from_project(tmp_path):
    (tmp_path / "tests" / "load").mkdir(parents=True)
    (tmp_path / "tests" / "load" / "load.yml").write_text("plan: {approver: Budi}\n", encoding="utf-8")
    assert RF.load_plan(tmp_path) == {"approver": "Budi"}
    assert RF.load_plan(tmp_path / "none") == {}


def test_fixed_finding_gets_retest_evidence_from_results(tmp_path):
    d, _ = _setup(tmp_path)
    _write(d, [PASSED], 2_000_000)
    row = _rows(d)["captcha-solvable"]
    check = row["retest_checks"][0]
    assert check["module"] == "captcha" and check["title"] == PASSED["check"] and check["url"] == SOLVABLE["url"]
    assert "lolos 10 dari 10" in check["before"] and "Solver otomatis gagal" in check["after"]
    _build(d, "2")
    md = RFN.current(d, RFN.REMEDIATION_FORM, "md").read_text(encoding="utf-8")
    assert "Cek yang lolos pada pengujian ulang" in md and RF.PLACEHOLDER_EVIDENCE_RETEST not in md
    html = RFN.current(d, RFN.REMEDIATION_FORM, "html").read_text(encoding="utf-8")
    assert "<th>Cek</th>" in html and "<th>Sebelum (baseline)</th>" in html and PASSED["check"] in html


def test_in_progress_finding_has_no_retest_evidence(tmp_path):
    d, _ = _setup(tmp_path)
    _write(d, [SOLVABLE], 2_000_000)
    assert _rows(d)["captcha-solvable"]["retest_checks"] == []


def _git(repo, *args):
    import subprocess
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_fix_evidence_from_commits_in_source_repo(tmp_path):
    import shutil
    import pytest
    if not shutil.which("git"):
        pytest.skip("git not installed")
    repo = tmp_path / "app"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "guard.py").write_text("LIMIT = 3\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "-c", "user.name=Dev One", "-c", "user.email=dev@example.test", "commit", "-q",
         "-m", "fix: limit captcha attempts")
    import subprocess
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    d, _ = _setup(tmp_path)
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / RF.CONFIG_NAME).write_text(
        f"source_repo: app\nfindings:\n  captcha-solvable:\n    evidence: {{commits: [{sha[:10]}, deadbeef1, 'x; rm']}}\n",
        encoding="utf-8")
    commits = _rows(d)["captcha-solvable"]["commits"]
    assert commits[0]["sha"] == sha and commits[0]["subject"] == "fix: limit captcha attempts"
    assert commits[0]["author"] == "Dev One" and "guard.py" in commits[0]["stat"]
    assert commits[1]["error"] == "not-found" and commits[2]["error"] == "invalid"
    _build(d, "2")
    md = RFN.current(d, RFN.REMEDIATION_FORM, "md").read_text(encoding="utf-8")
    assert sha[:12] in md and "guard.py" in md and "tidak ditemukan di repository sumber" in md
    assert "LIMIT = 3" not in md                                  # never the diff body
    assert RF.PLACEHOLDER_EVIDENCE_FIX not in md


def test_commit_evidence_without_repo_is_reported():
    assert RF.commit_evidence(None, ["abcdef1"]) == [{"ref": "abcdef1", "error": "no-repo"}]


def test_private_repo_options_hide_files_and_link_commits(tmp_path):
    import shutil
    import subprocess
    import pytest
    if not shutil.which("git"):
        pytest.skip("git not installed")
    repo = tmp_path / "app"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "secret_module.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "-c", "user.name=Dev", "-c", "user.email=dev@example.test", "commit", "-q", "-m", "fix: guard")
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    got = RF.commit_evidence(repo, [sha], files=False, url="https://git.example/app/commit/{sha}")[0]
    assert got["stat"] == "" and got["url"] == f"https://git.example/app/commit/{sha}"
    d, _ = _setup(tmp_path)
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / RF.CONFIG_NAME).write_text(
        "source_repo: app\ncommit_files: false\ncommit_url: https://git.example/app/commit/{sha}\n"
        f"findings:\n  captcha-solvable:\n    evidence: {{commits: [{sha}]}}\n", encoding="utf-8")
    _build(d, "2")
    md = RFN.current(d, RFN.REMEDIATION_FORM, "md").read_text(encoding="utf-8")
    assert "secret_module.py" not in md and f"(https://git.example/app/commit/{sha})" in md
