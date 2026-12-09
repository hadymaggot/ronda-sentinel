"""Unit tests for multi-project (--project / SAK_PROJECT_DIR), init, file locks, and report
author metadata. No network or Docker."""
import importlib.util
import json
import shutil
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import report_files as RFN  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AU = _load("audit_proj_t", "audit.py")
RP = _load("report_proj_t", "report.py")


@pytest.fixture(autouse=True)
def _restore_project(monkeypatch):
    for k in ("SAK_PROJECT_DIR", "SAK_CALLER_CWD", "SAK_REPORT_AUTHOR", "SAK_REPORT_ORG",
              "SAK_REPORT_CONTACT"):
        monkeypatch.delenv(k, raising=False)
    yield
    AU.PROJECT = AU.ROOT
    os.environ.pop("SAK_PROJECT_DIR", None)


# project directory resolution
def test_resolve_empty_is_kit_folder():
    assert AU.resolve_project(None) == AU.ROOT
    assert AU.resolve_project("  ") == AU.ROOT


def test_resolve_name_maps_to_projects():
    assert AU.resolve_project("my-app") == (AU.ROOT / "projects" / "my-app").resolve()


def test_resolve_absolute_and_relative_path(tmp_path, monkeypatch):
    assert AU.resolve_project(str(tmp_path / "x")) == (tmp_path / "x").resolve()
    monkeypatch.setenv("SAK_CALLER_CWD", str(tmp_path))       # the ps1 wrapper changes into the kit folder
    assert AU.resolve_project("./proj-a") == (tmp_path / "proj-a").resolve()
    assert AU.resolve_project("sub/proj-b") == (tmp_path / "sub" / "proj-b").resolve()


def test_pop_project_arg_any_position():
    assert AU.pop_project_arg(["--project", "a", "all"]) == ("a", ["all"])
    assert AU.pop_project_arg(["zap", "full", "--project=b"]) == ("b", ["zap", "full"])
    assert AU.pop_project_arg(["recon", "x.com", "--project", "c", "-m", "y"]) == \
        ("c", ["recon", "x.com", "-m", "y"])
    assert AU.pop_project_arg(["headers"]) == (None, ["headers"])


def test_set_project_redirects_config_and_reports(tmp_path):
    AU.set_project(tmp_path)
    assert os.environ["SAK_PROJECT_DIR"] == str(tmp_path)
    assert AU.project_cfg("config", "targets.yml") == tmp_path / "config" / "targets.yml"
    assert AU.reports_dir() == tmp_path / "reports" and (tmp_path / "reports").is_dir()
    script, cfg, jn = AU.py_module_paths("authz")
    assert script == AU.ROOT / "tests" / "authz-matrix" / "run_authz_matrix.py"   # code stays in the kit
    assert cfg == tmp_path / "tests" / "authz-matrix" / "authz_matrix.yml"        # config lives in the project
    assert jn == "authz.json"


def test_mod_py_writes_json_to_project_reports(tmp_path, monkeypatch):
    AU.set_project(tmp_path)
    cfg = tmp_path / "c.yml"
    cfg.write_text("x: 1", encoding="utf-8")
    calls = []
    monkeypatch.setattr(AU, "run", lambda cmd: calls.append(cmd) or 0)
    AU.mod_py(Path("r.py"), cfg, "authz.json")
    assert calls[0][-1] == str(tmp_path / "reports" / "authz.json")


def test_mod_report_passes_project_dir(tmp_path, monkeypatch):
    AU.set_project(tmp_path)
    calls = []
    monkeypatch.setattr(AU, "run", lambda cmd: calls.append(cmd) or 0)
    AU.mod_report()
    assert calls[0][-2:] == ["--dir", str(tmp_path / "reports")]


# init and clean
def test_init_creates_structure_without_overwriting(tmp_path, capsys):
    AU.set_project(tmp_path / "proj")
    assert AU.mod_init("authz,upload") == 0
    t = tmp_path / "proj" / "config" / "targets.yml"
    assert t.read_text(encoding="utf-8") == (AU.ROOT / "config" / "targets.example.yml").read_text(encoding="utf-8")
    assert (tmp_path / "proj" / "tests" / "authz-matrix" / "authz_matrix.yml").exists()
    assert (tmp_path / "proj" / "tests" / "upload-safety" / "upload_safety.yml").exists()
    assert (tmp_path / "proj" / "reports").is_dir()
    t.write_text("name: milik-saya\n", encoding="utf-8")
    assert AU.mod_init("authz") == 0
    assert t.read_text(encoding="utf-8") == "name: milik-saya\n"           # not overwritten


def test_init_copies_env_and_ignores_it(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".gitignore").write_text("node_modules/", encoding="utf-8")       # no trailing newline
    AU.set_project(proj)
    assert AU.mod_init("") == 0
    assert (proj / ".env").read_text(encoding="utf-8") == (AU.ROOT / "config" / "env.example").read_text(encoding="utf-8")
    assert (proj / "config" / "remediation-form.yml").exists()
    lines = (proj / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert lines == ["node_modules/", ".env"]
    (proj / ".env").write_text("SECRET=1\n", encoding="utf-8")
    assert AU.mod_init("") == 0                                                  # idempotent
    assert (proj / ".gitignore").read_text(encoding="utf-8").splitlines() == lines
    assert (proj / ".env").read_text(encoding="utf-8") == "SECRET=1\n"          # never overwritten


def test_existing_project_env_gets_ignored_on_any_command(tmp_path, monkeypatch):
    proj = tmp_path / "old"
    proj.mkdir()
    (proj / ".env").write_text("SECRET=1\n", encoding="utf-8")
    monkeypatch.setattr(AU, "mod_report", lambda: 0)
    AU.main(["--project", str(proj), "report"])
    assert ".env" in (proj / ".gitignore").read_text(encoding="utf-8").splitlines()


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_env_ignore_is_verified_with_git(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    proj = repo / "audit"
    assert AU.ensure_env_ignored(proj) == ""
    r = subprocess.run(["git", "-C", str(proj), "check-ignore", "-q", ".env"])
    assert r.returncode == 0
    (repo / ".gitignore").write_text("!audit/.env\n", encoding="utf-8")         # negation in a parent folder
    (proj / ".gitignore").unlink()
    (proj / ".gitignore").write_text("other\n", encoding="utf-8")
    assert AU.ensure_env_ignored(proj) == ""                                     # own rule is added again
    (proj / ".gitignore").write_text(".env\n!.env\n", encoding="utf-8")
    assert "tidak diabaikan git" in AU.ensure_env_ignored(proj)


def test_init_rejects_unknown_module_and_kit_folder(tmp_path):
    AU.set_project(tmp_path)
    assert AU.mod_init("authz,tidak-ada") == 2
    AU.PROJECT = AU.ROOT
    assert AU.mod_init("") == 2                                  # init without --project is rejected


def test_clean_only_removes_project_report_files(tmp_path):
    AU.set_project(tmp_path)
    r = AU.reports_dir()
    (r / "a.json").write_text("{}")
    (r / ".gitkeep").write_text("")
    (r / "evidence").mkdir()
    AU.mod_clean()
    assert sorted(p.name for p in r.iterdir()) == [".gitkeep", "evidence"]


def test_two_projects_do_not_overwrite_each_other(tmp_path):
    """Core of parallel runs: each project keeps its reports in its own folder."""
    a, b = tmp_path / "a", tmp_path / "b"
    AU.set_project(a)
    (AU.reports_dir() / "authz.json").write_text('{"p": "a"}')
    AU.set_project(b)
    (AU.reports_dir() / "authz.json").write_text('{"p": "b"}')
    assert json.loads((a / "reports" / "authz.json").read_text())["p"] == "a"
    assert json.loads((b / "reports" / "authz.json").read_text())["p"] == "b"


# file lock (trivy queue)
def test_file_lock_queues_other_processes(tmp_path):
    lock = tmp_path / "x.lock"
    code = ("import sys,time,importlib.util as u;"
            f"s=u.spec_from_file_location('a',r'{ROOT / 'audit.py'}');m=u.module_from_spec(s);s.loader.exec_module(m);"
            f"l=m.file_lock(r'{lock}','uji',poll=0.1);l.__enter__();print('ok',flush=True);time.sleep(1.5);l.__exit__()")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ok"                 # the other process holds the lock
    t0 = time.monotonic()
    with AU.file_lock(lock, "uji", poll=0.1):
        waited = time.monotonic() - t0
    p.wait(timeout=10)
    assert waited >= 0.8                                       # must wait until it is released


def test_file_lock_is_reusable(tmp_path):
    for _ in range(2):
        with AU.file_lock(tmp_path / "y.lock"):
            pass


def test_trivy_cache_dir_default_and_override(tmp_path):
    assert AU.trivy_cache_dir({"trivy_cache_dir": str(tmp_path / "c")}) == tmp_path / "c"
    assert AU.trivy_cache_dir({}).name == "sak-trivy"


# report author metadata
def test_report_meta_default():
    m = RP.report_meta({})
    assert m["by"] == "Sapto Hadi" and m["org"] == "PT. Wahana Reka Tekindo"
    assert m["line"] == "Sapto Hadi — PT. Wahana Reka Tekindo (wahanarekatekindo@gmail.com)"
    assert m["version"] == ""        # empty: the document version is numbered automatically


def test_report_meta_from_config_and_empty_org():
    m = RP.report_meta({"report": {"operator": "Budi", "organization": "PT Contoh",
                                   "contact": "sec@contoh.id", "version": "2.1"}})
    assert m["line"] == "Budi — PT Contoh (sec@contoh.id)" and m["version"] == "2.1"
    assert RP.report_meta({"report": {"organization": ""}})["line"] == "Sapto Hadi"


def test_report_meta_default_contact_only_for_default_org():
    assert RP.report_meta({"report": {"organization": "PT Lain"}})["line"] == "Sapto Hadi — PT Lain"
    assert RP.report_meta({"report": {"contact": ""}})["line"] == "Sapto Hadi — PT. Wahana Reka Tekindo"
    assert RP.report_meta({"report": {"operator": "Budi"}})["line"] == \
        "Budi — PT. Wahana Reka Tekindo (wahanarekatekindo@gmail.com)"
    # `prepared_by` is the older name of `operator` and still works; `operator` wins when both are set
    assert RP.report_meta({"report": {"prepared_by": "Lama", "organization": ""}})["line"] == "Lama"
    assert RP.report_meta({"report": {"prepared_by": "Lama", "operator": "Baru", "organization": ""}})["line"] == "Baru"


def test_report_meta_env_overrides_config(monkeypatch):
    monkeypatch.setenv("SAK_REPORT_OPERATOR", "Ani")
    monkeypatch.setenv("SAK_REPORT_ORG", "CV Lain")
    m = RP.report_meta({"report": {"operator": "Budi", "organization": "PT Contoh"}})
    assert m["line"] == "Ani — CV Lain"
    monkeypatch.delenv("SAK_REPORT_OPERATOR")
    monkeypatch.setenv("SAK_REPORT_AUTHOR", "Lama")       # older env name still works
    assert RP.report_meta({})["line"] == "Lama — CV Lain"


def test_report_reads_project_targets_and_writes_operator(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "targets.yml").write_text(
        "name: Proyek A\nbase_url: http://a.local\nreport:\n  operator: Budi\n  organization: PT Contoh\n",
        encoding="utf-8")
    monkeypatch.setenv("SAK_PROJECT_DIR", str(tmp_path))
    assert RP.read_target() == ("Proyek A", "http://a.local")
    out = tmp_path / "reports"
    monkeypatch.setattr(sys, "argv", ["report.py", "--dir", str(out)])
    RP.main()
    md = RFN.current(out, RFN.PENTEST_REPORT, "md").read_text(encoding="utf-8")
    html = RFN.current(out, RFN.PENTEST_REPORT, "html").read_text(encoding="utf-8")
    slides = RFN.current(out, RFN.PENTEST_SLIDES, "html").read_text(encoding="utf-8")
    assert "| Operator | Budi — PT Contoh |" in md and "Disusun oleh" not in md
    assert "| Alat | Ronda Sentinel by WRT |" in md and "hadymaggot" not in md   # tool name only, no credit line
    assert "<td>Operator</td><td>Budi — PT Contoh</td>" in html and "<td>Alat</td><td>Ronda Sentinel by WRT</td>" in html
    assert "hadymaggot" not in html and "Dibuat pada" in html
    assert "PT Contoh · Dibuat" in html                                     # organization in the header
    assert "Operator Budi — PT Contoh" in slides
    assert "| Versi dokumen | 1 |" in md and "<td>Versi dokumen</td><td>1</td>" in html


def test_module_list_runs_each_module_in_order(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(AU, "mod_report", lambda: calls.append("report") or 0)
    monkeypatch.setattr(AU, "mod_clean", lambda: calls.append("clean") or 0)
    assert AU.main(["--project", str(tmp_path), "report,clean,report"]) == 0
    assert calls == ["report", "clean", "report"]
    assert AU.main(["--project", str(tmp_path), "report,nonexistent"]) == 2
