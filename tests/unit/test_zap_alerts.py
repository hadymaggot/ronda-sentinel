"""ZAP alerts reported one by one, with the detail ZAP itself gives (no network)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import remediation_form as RF  # noqa: E402
import report as RP  # noqa: E402

CSP = {
    "pluginid": "10055", "alertRef": "10055-6", "alert": "CSP: style-src unsafe-inline", "riskcode": "2",
    "confidence": "3", "riskdesc": "Medium (High)", "cweid": "693", "wascid": "15", "count": "2",
    "desc": "<p>Content Security Policy (CSP) is an added layer of security.</p>",
    "solution": "<p>Set the Content-Security-Policy header.</p><p>Avoid unsafe-inline.</p>",
    "reference": "<p>https://www.w3.org/TR/CSP/</p><p>https://content-security-policy.com/</p>",
    "otherinfo": "<p>style-src includes unsafe-inline.</p>",
    "instances": [
        {"uri": "https://t/", "method": "GET", "param": "Content-Security-Policy", "attack": "",
         "evidence": "style-src 'self' 'unsafe-inline'", "otherinfo": "style-src includes unsafe-inline."},
        {"uri": "https://t/login", "method": "GET", "param": "Content-Security-Policy", "attack": "",
         "evidence": "style-src 'self' 'unsafe-inline'", "otherinfo": ""},
    ],
}
COEP = {"pluginid": "90004", "alertRef": "90004-1", "alert": "Cross-Origin-Embedder-Policy Header Missing or Invalid",
        "riskcode": "1", "confidence": "2", "riskdesc": "Low (Medium)", "cweid": "693", "wascid": "14", "count": "1",
        "desc": "<p>COEP header is missing.</p>", "solution": "", "reference": "", "otherinfo": "",
        "instances": [{"uri": "https://t/", "method": "GET", "param": "Cross-Origin-Embedder-Policy", "attack": "",
                       "evidence": "", "otherinfo": ""}]}
COMMENTS = {"pluginid": "10027", "alertRef": "10027", "alert": "Information Disclosure - Suspicious Comments",
            "riskcode": "0", "confidence": "1", "riskdesc": "Informational (Low)", "cweid": "615", "wascid": "13",
            "count": "5", "desc": "<p>The response appears to contain suspicious comments.</p>",
            "solution": "<p>Remove all comments that return information.</p>", "reference": "", "otherinfo": "",
            "instances": [{"uri": "https://t/app.js", "method": "GET", "param": "", "attack": "",
                           "evidence": "TODO admin", "otherinfo": "pattern ADMIN"}]}


def _write(d, name, alerts):
    (d / name).write_text(json.dumps({"site": [{"alerts": alerts}]}), encoding="utf-8")


def _alerts(tmp_path, *alerts):
    _write(tmp_path, "zap-baseline.json", list(alerts))
    findings = RP.collect(tmp_path)
    return findings, RP.group_alerts([f for f in findings if not f["passed"]])


def test_each_zap_alert_is_its_own_finding_with_zap_detail(tmp_path):
    findings, alerts = _alerts(tmp_path, CSP, COEP, COMMENTS)
    assert len(findings) == 4                             # one finding per instance
    by_kind = {a["kind"]: a for a in alerts}
    assert list(by_kind) == ["zap-10055-6", "zap-90004-1", "zap-10027"]
    csp = by_kind["zap-10055-6"]
    assert csp["name"] == "CSP: style-src unsafe-inline" and csp["severity"] == "medium"
    assert csp["confidence"] == "High" and csp["cve"] == ["CWE-693", "WASC-15"]
    assert len(csp["instances"]) == 2 and csp["instances"][0]["url"] == "https://t/"
    assert csp["instances"][0]["title"] == "GET · Content-Security-Policy"
    assert "unsafe-inline" in csp["instances"][0]["evidence"]
    kb = csp["kb"]
    assert kb["description"].startswith("Content Security Policy (CSP) is an added layer of security.")
    assert "style-src includes unsafe-inline." in kb["description"]
    assert kb["recommendation"] == ["Set the Content-Security-Policy header.", "Avoid unsafe-inline."]
    assert kb["references"] == ["https://www.w3.org/TR/CSP/", "https://content-security-policy.com/",
                                "https://www.zaproxy.org/docs/alerts/10055-6/"]
    assert "10055-6" in kb["severity_basis"] and "MEDIUM" in kb["impact"]
    assert by_kind["zap-90004-1"]["severity"] == "low" and by_kind["zap-90004-1"]["confidence"] == "Medium"
    assert by_kind["zap-90004-1"]["kb"]["recommendation"]          # ZAP gave no solution: a pointer instead
    info = by_kind["zap-10027"]
    assert info["severity"] == "info" and info["confidence"] == "Low"
    assert "5 instance" in info["kb"]["description"] and "1" in info["kb"]["description"]


def test_executive_summary_names_low_and_info_alerts(tmp_path):
    findings, alerts = _alerts(tmp_path, CSP, COEP, COMMENTS)
    text = RP.exec_summary(alerts, RP.summarize(findings))
    assert "Medium: CSP: style-src unsafe-inline" in text
    assert "Low: Cross-Origin-Embedder-Policy Header Missing or Invalid" in text
    assert "Info: Information Disclosure - Suspicious Comments" in text
    assert "Temuan Info" in text


def test_same_instance_from_two_scans_is_counted_once(tmp_path):
    _write(tmp_path, "zap-full.json", [CSP])
    findings, alerts = _alerts(tmp_path, CSP)
    assert len(findings) == 2 and len(alerts) == 1


def test_xss_alert_keeps_its_own_detail(tmp_path):
    xss = dict(COEP, pluginid="40012", alertRef="40012", alert="Cross Site Scripting (Reflected)", riskcode="3",
               desc="<p>Reflected XSS.</p>")
    _, alerts = _alerts(tmp_path, xss)
    assert alerts[0]["kind"] == "zap-40012" and alerts[0]["severity"] == "high"
    assert alerts[0]["kb"]["description"] == "Reflected XSS."


def test_report_renders_zap_detail(tmp_path):
    findings, _ = _alerts(tmp_path, CSP, COMMENTS)
    counts = RP.summarize(findings)
    RP.write_md(tmp_path / "m.md", findings, counts, "2026-01-01", [])
    md = (tmp_path / "m.md").read_text(encoding="utf-8")
    assert "Avoid unsafe-inline." in md and "https://www.zaproxy.org/docs/alerts/10027/" in md
    assert "Temuan pemindai pasif (ZAP)" not in md


def test_legacy_baseline_zap_group_is_split_per_alert():
    base = [{"kind": "zap-generic", "name": "x", "severity": "medium", "modules": ["zap"],
             "instances": [{"module": "zap", "title": "CSP: style-src unsafe-inline", "url": "", "evidence": ""},
                           {"module": "zap", "title": "Sub Resource Integrity Attribute Missing", "url": "",
                            "evidence": ""}]},
            {"kind": "idor", "name": "IDOR", "severity": "high", "modules": ["bola"], "instances": []}]
    now = [{"kind": "zap-10055-6", "name": "CSP: style-src unsafe-inline", "severity": "medium",
            "modules": ["zap"], "instances": []}]
    split = RF.split_legacy_zap(base, now)
    assert [a["kind"] for a in split] == ["zap-10055-6", "zap-generic:Sub Resource Integrity Attribute Missing",
                                          "idor"]
    assert split[1]["name"] == "Sub Resource Integrity Attribute Missing" and split[1]["severity"] == "medium"
