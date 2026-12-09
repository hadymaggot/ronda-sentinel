"""Technology inventory of the reports (stack.py) and its masking. No network."""
import json
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import report_files as RFN  # noqa: E402

import importlib.util  # noqa: E402

import stack as S  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RP = _load("report_stack_t", "report.py")
AU = _load("audit_stack_t", "audit.py")


def write(d, name, data):
    (d / name).write_text(json.dumps(data), encoding="utf-8")


def test_header_stack_reads_the_announced_components():
    got = S.header_stack({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2", "Via": "1.1 varnish", "Date": "x"})
    assert got == {"server": "nginx/1.18.0", "runtime": "PHP/8.1.2", "proxy": "1.1 varnish"}
    assert S.header_stack({}) == {}


def test_probe_tls_skips_plain_http_and_unreachable_hosts(monkeypatch):
    assert S.probe_tls("http://example.test/") == {}

    def refuse(*a, **k):
        raise OSError("down")
    monkeypatch.setattr(socket, "create_connection", refuse)
    assert S.probe_tls("https://example.test/") == {}


def test_collect_keeps_every_service_apart(tmp_path):
    write(tmp_path, "headers.json", {"stack": {"url": "http://gw:18880/", "server": "Traefik"}})
    write(tmp_path, "webstack.json", {"stack": [
        {"url": "http://gw:18880", "server": "Traefik", "http2": False},
        {"url": "http://gw:18001", "server": "nginx/1.18.0", "runtime": "PHP/8.2.1", "http2": True},
        {"url": "http://gw:18002", "server": "nginx/1.18.0", "runtime": "PHP/8.2.1", "http2": True}]})
    inv = S.collect(tmp_path)
    servers = {(r["target"], r["value"]) for r in inv["detected"] if r["kind"] == "server"}
    assert servers == {("gw:18880", "Traefik"), ("gw:18001", "nginx/1.18.0"), ("gw:18002", "nginx/1.18.0")}
    gateway = [r for r in inv["detected"] if r["kind"] == "server" and r["target"] == "gw:18880"]
    assert gateway[0]["source"] == "headers, webstack"          # same service seen by two modules: one row


def test_collect_declared_and_load_sources(tmp_path):
    write(tmp_path, "load.json", {"capacity": {"environment": {"stack": {"url": "https://x.test", "server": "nginx"}}}})
    cap = {"capacity": {"plan": {"system": "2 vCPU, 4 GB"}}}
    cfg = {"stack": {"Database": "PostgreSQL 16"}}
    pentest = S.collect(tmp_path, cfg)
    assert not [r for r in pentest["detected"] if r["source"] == "load"]          # the load test stays out of the pentest
    capacity = S.collect(tmp_path, cfg, cap, sources=("load",), scanners=False)
    assert [r["value"] for r in capacity["detected"]] == ["nginx"]
    assert {r["value"] for r in capacity["declared"]} == {"PostgreSQL 16", "2 vCPU, 4 GB"}


def test_tool_versions_come_from_the_tool_output(tmp_path):
    write(tmp_path, "zap-baseline.json", {"@version": "2.17.0", "site": []})
    write(tmp_path, "trivy.json", {"Trivy": {"Version": "0.58.1"}})
    write(tmp_path, "semgrep.json", {"version": "1.99.0", "results": []})
    tools = {t["tool"]: t["version"] for t in S.collect(tmp_path)["tools"]}
    assert tools["OWASP ZAP"] == "2.17.0" and tools["Trivy"] == "0.58.1" and tools["semgrep"] == "1.99.0"
    assert "Security Audit Kit" in tools and "Python" in tools
    only = {t["tool"] for t in S.collect(tmp_path, scanners=False)["tools"]}
    assert only == {"Security Audit Kit", "Python"}


def test_redaction_masks_versions_but_keeps_names_and_protocol_facts(tmp_path):
    write(tmp_path, "webstack.json", {"stack": [{"url": "http://a:1", "server": "nginx/1.18.0", "http2": True}]})
    write(tmp_path, "headers.json", {"stack": {"url": "https://a:1/", "server": "nginx/1.18.0", "tls": "TLSv1.3",
                                               "cipher": "TLS_AES_256_GCM_SHA384"}})
    write(tmp_path, "trivy.json", {"Trivy": {"Version": "0.58.1"}})
    findings = [{"module": "webstack", "title": "Versi rentan: nginx 1.18.0", "evidence": "nginx/1.18.0 (Server)"},
                {"module": "authz-matrix", "title": "nginx 1.18.0 disebut di sini", "evidence": ""}]
    masked = S.apply_redaction(S.collect(tmp_path), findings)
    values = {r["kind"]: r["value"] for r in masked["detected"]}
    assert values["server"] == "nginx/[x.x.x]" and values["tls"].startswith("TLSv1.3")   # protocol facts stay
    assert all(t["version"] == S.MASK for t in masked["tools"])
    assert "1.18.0" not in findings[0]["title"] + findings[0]["evidence"]
    assert "1.18.0" in findings[1]["title"]                  # only the modules that quote a banner are rewritten


def test_redact_enabled_from_env_and_config(monkeypatch):
    monkeypatch.delenv("SAK_REDACT", raising=False)
    assert not S.redact_enabled({}) and S.redact_enabled({"report": {"redact": True}})
    monkeypatch.setenv("SAK_REDACT", "1")
    assert S.redact_enabled({})
    monkeypatch.setenv("SAK_REDACT", "0")
    assert not S.redact_enabled({"report": {"redact": True}})        # the flag wins over the file


def _run_report(tmp_path, monkeypatch, extra=()):
    monkeypatch.delenv("SAK_PROJECT_DIR", raising=False)
    out = tmp_path / "reports"
    out.mkdir()
    write(out, "webstack.json", {"module": "webstack", "failures": 1, "stack": [
        {"url": "http://gw:18001", "server": "nginx/1.18.0", "runtime": "PHP/8.2.1", "http2": True}],
        "results": [{"check": "Versi rentan: nginx 1.18.0", "status": 200, "ok": False,
                     "note": "nginx/1.18.0 (Server) dalam rentang rentan", "url": "GET http://gw:18001"}]})
    write(out, "trivy.json", {"Trivy": {"Version": "0.58.1"}, "Results": []})
    monkeypatch.setattr(sys, "argv", ["report.py", "--dir", str(out), *extra])
    RP.main()
    return RFN.current(out, RFN.PENTEST_REPORT, "md").read_text(encoding="utf-8"), RFN.current(out, RFN.PENTEST_REPORT, "html").read_text(encoding="utf-8")


def test_report_shows_the_stack_in_full_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("SAK_REDACT", raising=False)
    md, html = _run_report(tmp_path, monkeypatch)
    assert "### Technology and Environment" in md and "<h3>Technology and Environment</h3>" in html
    assert "| Web server | nginx/1.18.0 | gw:18001 | Detected | webstack |" in md
    assert "PHP/8.2.1" in md and "| Trivy | 0.58.1 | trivy.json |" in md
    assert "nginx/1.18.0" in html and "disamarkan" not in md


def test_report_redact_masks_stack_tools_and_quoted_banners(tmp_path, monkeypatch):
    monkeypatch.delenv("SAK_REDACT", raising=False)
    md, html = _run_report(tmp_path, monkeypatch, ["--redact"])
    monkeypatch.delenv("SAK_REDACT", raising=False)
    for text in (md, html):
        assert "1.18.0" not in text and "8.2.1" not in text and "0.58.1" not in text
        assert "[x.x.x]" in text and "disamarkan" in text
    assert "nginx/[x.x.x]" in md and "| Trivy | [x.x.x] |" in md


def test_audit_redact_option_sets_the_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("SAK_REDACT", raising=False)
    monkeypatch.setattr(AU, "mod_report", lambda: 0)
    assert AU.main(["--project", str(tmp_path), "--redact", "report"]) == 0
    import os
    assert os.environ.get("SAK_REDACT") == "1"
    monkeypatch.delenv("SAK_REDACT", raising=False)


def test_testing_approach_is_derived_from_modules():
    mods = lambda *m: [{"module": x} for x in m]  # noqa: E731
    label, rows = RP.approach_info(mods("headers", "cors"))
    assert label == "Blackbox" and [r[1] for r in rows] == [True, False, False]
    label, _ = RP.approach_info(mods("headers", "authz-matrix"))
    assert label == "Blackbox + Greybox"
    label, rows = RP.approach_info(mods("headers", "authz-matrix", "semgrep"))
    assert label == "Blackbox + Greybox + Whitebox" and rows[2][2] == ["semgrep"]
    md = "\n".join(RP.approach_md(mods("headers", "authz-matrix")))
    assert "### Testing approach" in md and "| Greybox | ✅ | authz-matrix |" in md and "| Whitebox | ❌ | - |" in md
    assert "Testing approach" in RP.approach_html(mods("headers"))


def test_audit_identity_options_set_the_environment(tmp_path, monkeypatch):
    import os
    for k in ("SAK_REPORT_OPERATOR", "SAK_REPORT_ORG", "SAK_REPORT_CONTACT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(AU, "mod_report", lambda: 0)
    assert AU.main(["--project", str(tmp_path), "--operator", "Jane Doe", "--org=", "--contact",
                    "a@example.com", "report"]) == 0
    assert os.environ["SAK_REPORT_OPERATOR"] == "Jane Doe"
    assert os.environ["SAK_REPORT_ORG"] == "" and os.environ["SAK_REPORT_CONTACT"] == "a@example.com"
    assert RP.report_meta({})["line"] == "Jane Doe (a@example.com)"
    for k in ("SAK_REPORT_OPERATOR", "SAK_REPORT_ORG", "SAK_REPORT_CONTACT"):
        monkeypatch.delenv(k, raising=False)
