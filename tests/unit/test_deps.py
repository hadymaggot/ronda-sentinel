"""Unit tests for per-tool deps and gitleaks/semgrep ingestion into the report; no Docker."""
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AU = _load("audit_deps_t", "audit.py")
RP = _load("report_deps_t", "report.py")


# --- tool selection ---
def test_deps_selection():
    assert AU.deps_selection("gitleaks") == ("gitleaks",)
    assert AU.deps_selection("semgrep") == ("semgrep",)
    assert AU.deps_selection("trivy") == ("trivy",)
    assert AU.deps_selection("all") == ("gitleaks", "semgrep", "trivy")
    assert AU.deps_selection("baseline") == ("gitleaks", "semgrep", "trivy")   # default argparse


def _run_deps(monkeypatch, tmp_path, sub):
    calls = []
    monkeypatch.setattr(AU, "have_docker", lambda: True)
    monkeypatch.setattr(AU, "reports_dir", lambda: tmp_path)
    monkeypatch.setattr(AU, "run", lambda cmd: calls.append(cmd) or 0)
    monkeypatch.setattr(AU, "run_semgrep",
                        lambda tgt, repo, out, runner=None: calls.append(AU.semgrep_cmd(tgt, repo, out, "n")) or 0)
    monkeypatch.setattr(AU, "run_trivy",
                        lambda tgt, repo, cache, out, runner=None:
                        calls.append(AU.trivy_command(tgt, repo, cache, out, "n")) or 0)
    # Trivy cache goes to a temp dir: tests must not touch ~/.cache/sak-trivy or wait on
    # the lock of a real audit that is running trivy.
    rc = AU.mod_deps({"code_path": str(tmp_path), "trivy_cache_dir": str(tmp_path / "trivy-cache")}, sub)
    return rc, calls


def test_only_selected_tool_runs(monkeypatch, tmp_path):
    for tool, image in (("gitleaks", "gitleaks"), ("semgrep", "semgrep"), ("trivy", "trivy")):
        rc, calls = _run_deps(monkeypatch, tmp_path, tool)
        assert rc == 0 and calls, tool
        joined = " ".join(" ".join(c) for c in calls)
        assert image in joined
        others = {"gitleaks", "semgrep", "trivy"} - {tool}
        assert not any(o in joined for o in others), f"{tool} tak boleh menjalankan {others}"


def test_all_tools_when_no_selection(monkeypatch, tmp_path):
    rc, calls = _run_deps(monkeypatch, tmp_path, "all")
    joined = " ".join(" ".join(c) for c in calls)
    assert all(t in joined for t in ("gitleaks", "semgrep", "trivy"))
    assert len(calls) == 3                                     # gitleaks, semgrep, one trivy pass


def test_gitleaks_and_semgrep_json_written_to_out(monkeypatch, tmp_path):
    _, g = _run_deps(monkeypatch, tmp_path, "gitleaks")
    c = g[0]
    assert "--report-path" in c and c[c.index("--report-path") + 1] == "/out/gitleaks.json"
    assert any(x.endswith(":/out") for x in c)                 # output volume is mounted
    _, s = _run_deps(monkeypatch, tmp_path, "semgrep")
    script = s[0][-1]
    assert "--json-output /out/semgrep.json" in script and "/out" in " ".join(s[0])


def test_repo_mounted_read_only(monkeypatch, tmp_path):
    _, calls = _run_deps(monkeypatch, tmp_path, "all")
    assert all(any(x.endswith(":ro") for x in c) for c in calls)


# --- report ingestion ---
def test_report_includes_gitleaks(tmp_path):
    (tmp_path / "gitleaks.json").write_text(json.dumps([
        {"RuleID": "aws-access-token", "File": "app/cfg.py", "StartLine": 12, "Commit": "abcdef123456",
         "Description": "AWS Access Key", "Secret": "REDACTED"}]), encoding="utf-8")
    f = RP.collect(tmp_path)
    assert len(f) == 1
    g = f[0]
    assert g["kind"] == "leaked-secret" and g["severity"] == "high" and not g["passed"]
    assert "app/cfg.py:12" in g["title"] and "abcdef12" in g["evidence"]
    assert "tidak dicantumkan" in g["evidence"] and "REDACTED" not in g["evidence"]


def test_report_includes_semgrep_with_cwe_and_severity(tmp_path):
    (tmp_path / "semgrep.json").write_text(json.dumps({"results": [
        {"check_id": "php.laravel.security.sql-injection", "path": "app/Ctl.php",
         "start": {"line": 40}, "extra": {"severity": "ERROR", "message": "<p>Query rentan</p>",
                                           "metadata": {"cwe": ["CWE-89: SQL Injection"]}}},
        {"check_id": "x.y.warn-rule", "path": "a.js", "start": {"line": 3},
         "extra": {"severity": "WARNING", "message": "perhatian"}}]}), encoding="utf-8")
    f = {x["title"]: x for x in RP.collect(tmp_path)}
    sql = f["sql-injection — app/Ctl.php:40"]
    assert sql["kind"] == "sast-finding" and sql["severity"] == "high" and sql["cve"] == ["CWE-89"]
    assert "<p>" not in sql["evidence"] and "Query rentan" in sql["evidence"]
    assert f["warn-rule — a.js:3"]["severity"] == "medium"
    assert "sast-finding" in RP.KIND_LABEL and RP.cvss_for("sast-finding", "medium")[0] == 5.3


def test_report_tolerates_broken_or_empty_json(tmp_path):
    (tmp_path / "gitleaks.json").write_text("{bukan list", encoding="utf-8")
    (tmp_path / "semgrep.json").write_text(json.dumps({"results": None}), encoding="utf-8")
    assert RP.collect(tmp_path) == []


# --- semgrep: path/exclude options and timeout ---
def test_semgrep_cmd_copies_paths_then_scans_in_container():
    c = AU.semgrep_cmd({"semgrep_paths": ["services/iam/app", "frontend-vue/src"],
                        "semgrep_exclude": ["legacy"]}, "R", "O", "sak-x")
    assert c[c.index("--name") + 1] == "sak-x" and "--entrypoint" in c and c[c.index("--entrypoint") + 1] == "sh"
    script = c[-1]
    # copy only the selected paths (tar) to /tmp/scan and scan there (not from the bind-mounted repo root)
    assert "tar -C /src" in script and "services/iam/app" in script and "frontend-vue/src" in script
    assert "-C /tmp/scan -xf -" in script and "cd /tmp/scan" in script and "-w /src" not in " ".join(c)
    for e in ("vendor", "node_modules", "dist", "docs", "legacy"):
        assert f"--exclude={e}" in script and f"--exclude {e}" in script
    assert "--no-git-ignore" in script and "--timeout 20" in script
    assert AU.semgrep_cmd({}, "R", "O", "n")[-1].count(" .") >= 1               # default scans "."


def test_semgrep_cmd_quotes_paths_with_spaces():
    script = AU.semgrep_cmd({"semgrep_paths": ["dir dengan spasi/app"]}, "R", "O", "n")[-1]
    assert "'dir dengan spasi/app'" in script


def test_run_semgrep_timeout_stops_container(monkeypatch):
    import subprocess
    rm = []
    monkeypatch.setattr(subprocess, "call", lambda cmd, **k: rm.append(cmd) or 0)

    def runner(cmd, timeout):
        assert timeout == 0.6                                              # 0.01 minutes
        raise subprocess.TimeoutExpired(cmd, timeout)
    rc = AU.run_semgrep({"semgrep_timeout_minutes": 0.01}, "R", "O", runner=runner)
    assert rc == 1 and rm and rm[0][:3] == ["docker", "rm", "-f"]


def test_run_semgrep_success_returns_rc(monkeypatch):
    class R:
        returncode = 0
    assert AU.run_semgrep({}, "R", "O", runner=lambda cmd, timeout: R()) == 0


# --- trivy: one dependency pass ---
def test_trivy_runs_one_vuln_pass_and_skips_installed_packages():
    cmd = AU.trivy_command({"trivy_skip_dirs": ["dumps", ""]}, "/r", "/c", "/o")
    assert cmd.count("aquasec/trivy:latest") == 1
    script = cmd[-1]
    assert "--scanners vuln" in script                                 # secrets are gitleaks' job
    assert script.count("--skip-dirs") == 3
    for d in ("'**/node_modules'", "'**/vendor'", "--skip-dirs dumps"):
        assert d in script
    assert script.endswith("--format json --output /out/trivy.json")


def test_trivy_copies_repo_into_container_before_scanning():
    cmd = AU.trivy_command({"trivy_skip_dirs": ["services/x/tmp"]}, "/r", "/c", "/o", "sak-t")
    assert cmd[cmd.index("--name") + 1] == "sak-t" and cmd[cmd.index("--entrypoint") + 1] == "sh"
    assert "/r:/repo:ro" in cmd
    script = cmd[-1]
    # copy (without .git and installed packages) to /tmp/scan, then scan the copy, not the bind mount
    assert script.startswith("mkdir -p /tmp/scan && tar -C /repo ")
    for e in (".git", "node_modules", "vendor", "services/x/tmp", "./services/x/tmp"):
        assert f"--exclude={e}" in script
    assert "| tar -C /tmp/scan -xf - && trivy fs /tmp/scan " in script


def test_trivy_limited_to_git_tracked_files(tmp_path):
    cmd = AU.trivy_command({}, "/r", "/c", "/o", "n", file_list="/l")
    assert "/l:/list:ro" in cmd and "-cf - -T /list/files.txt |" in cmd[-1]
    assert "-cf - . |" in AU.trivy_command({}, "/r", "/c", "/o", "n")[-1]     # no list: whole folder


def test_git_tracked_list_from_git_output(tmp_path, monkeypatch):
    import subprocess
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")

    class R:
        returncode = 0
        stdout = b"package-lock.json\0gone.txt\0"                                    # gone.txt deleted locally
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: R())
    dest = AU.git_tracked_list(tmp_path, tmp_path / "list")
    assert (dest / "files.txt").read_bytes() == b"package-lock.json\n"                # LF only, no CRLF


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_git_tracked_list_writes_only_existing_tracked_files(tmp_path):
    import subprocess
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "package-lock.json").write_text("{}", encoding="utf-8")
    (repo / "gone.txt").write_text("x", encoding="utf-8")
    (repo / "old-dump").mkdir()
    (repo / "old-dump" / "composer.lock").write_text("{}", encoding="utf-8")        # untracked
    subprocess.run(["git", "-C", str(repo), "add", "package-lock.json", "gone.txt"], check=True)
    (repo / "gone.txt").unlink()                                                     # tracked, deleted locally
    dest = AU.git_tracked_list(repo, tmp_path / "list")
    assert (dest / "files.txt").read_bytes() == b"package-lock.json\n"                # LF only, no CRLF


def test_git_tracked_list_none_outside_git(tmp_path, monkeypatch):
    import subprocess

    class R:
        returncode = 128
        stdout = b""
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: R())
    assert AU.git_tracked_list(tmp_path, tmp_path / "list") is None


def test_run_trivy_uses_git_list_unless_untracked_requested(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(AU, "git_tracked_list", lambda code, dest: dest)
    monkeypatch.setattr(AU, "run_container_limited", lambda cmd, *a, **k: seen.append(cmd[-1]) or 0)
    AU.run_trivy({"code_path": str(tmp_path)}, "R", "C", "O")
    AU.run_trivy({"code_path": str(tmp_path), "trivy_untracked": True}, "R", "C", "O")
    assert "-T /list/files.txt" in seen[0] and "-T /list" not in seen[1]


def test_run_trivy_timeout_stops_container(monkeypatch):
    import subprocess
    rm = []
    monkeypatch.setattr(subprocess, "call", lambda cmd, **k: rm.append(cmd) or 0)

    def runner(cmd, timeout):
        assert timeout == 0.6
        raise subprocess.TimeoutExpired(cmd, timeout)
    monkeypatch.setattr(AU, "git_tracked_list", lambda code, dest: None)
    rc = AU.run_trivy({"trivy_timeout_minutes": 0.01}, "R", "C", "O", runner=runner)
    assert rc == 1 and rm and rm[0][:3] == ["docker", "rm", "-f"] and rm[0][3].startswith("sak-trivy-")


def test_trivy_summary_lists_fixable_high_and_critical(tmp_path, capsys):
    p = tmp_path / "trivy.json"
    vuln = lambda sev, pkg, fixed: {"Severity": sev, "PkgName": pkg, "InstalledVersion": "1.0",  # noqa: E731
                                     "FixedVersion": fixed, "VulnerabilityID": f"CVE-{pkg}"}
    p.write_text(json.dumps({"Results": [{"Target": "composer.lock", "Vulnerabilities": [
        vuln("HIGH", "b", "1.1"), vuln("CRITICAL", "a", "2.0"), vuln("HIGH", "c", ""), vuln("LOW", "d", "1.2")]}]}),
        encoding="utf-8")
    assert [r[1] for r in AU.trivy_findings(p)] == ["a", "b"]           # critical first; unfixed and low left out
    AU.print_trivy_summary(p)
    out = capsys.readouterr().out
    assert "2 kerentanan HIGH/CRITICAL" in out and "CVE-a" in out
    AU.print_trivy_summary(tmp_path / "missing.json")
    assert "tidak ada hasil" in capsys.readouterr().out


def test_gitleaks_normal_repo_scans_history(tmp_path):
    (tmp_path / ".git").mkdir()
    cmd = AU.gitleaks_command(tmp_path, "R", "O")
    assert "--log-opts=--no-renames" in cmd and "--no-git" not in cmd
    assert not any(a.startswith("GIT_DIR=") for a in cmd)


def test_gitleaks_linked_worktree_mounts_common_git_dir(tmp_path):
    (tmp_path / ".git").write_text("gitdir: C:/elsewhere/.git/worktrees/wt\n")
    common = tmp_path.parent / "main" / ".git"
    cmd = AU.gitleaks_command(tmp_path, "R", "O", dirs=(common, common / "worktrees" / "wt"))
    assert f"{AU.dockervol(common)}:/gitcommon:ro" in cmd
    assert "GIT_DIR=/gitcommon/worktrees/wt" in cmd and "GIT_WORK_TREE=/repo" in cmd
    assert cmd.index("-e") < cmd.index("zricethezav/gitleaks:latest")
    assert "--log-opts=--no-renames" in cmd


def test_gitleaks_unresolvable_worktree_falls_back_to_files(tmp_path, capsys):
    (tmp_path / ".git").write_text("gitdir: C:/missing\n")
    cmd = AU.gitleaks_command(tmp_path, "R", "O", dirs=())
    assert "--no-git" in cmd and "--log-opts=--no-renames" not in cmd
    assert "--no-git" in capsys.readouterr().err


def test_gitleaks_without_git_scans_files(tmp_path):
    assert "--no-git" in AU.gitleaks_command(tmp_path, "R", "O")


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_linked_git_dirs_real_worktree(tmp_path):
    import subprocess
    main = tmp_path / "main"
    main.mkdir()
    run = lambda *a, cwd=main: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)
    run("init", "-q")
    (main / "a.txt").write_text("x")
    run("add", "a.txt")
    run("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init")
    run("worktree", "add", "-q", str(tmp_path / "wt"))
    common, gitdir = AU.linked_git_dirs(tmp_path / "wt")
    assert gitdir.relative_to(common).as_posix().startswith("worktrees/")
    assert AU.linked_git_dirs(main) is None
