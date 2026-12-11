#!/usr/bin/env python3
"""Merge all module results in reports/ into one defensible report.

Covers methodology, evidence, severity justification, per-finding recommendation + sample fix,
CVE list and limitations. Writes the pentest report (md, html, slides), the capacity report when the load
module ran, and the remediation form to reports/, named as report_files.py describes (cross-platform).

Reads the JSON written by the modules:
  authz.json, upload.json, auth_policy.json   (this kit's test runners)
  zap-baseline.json / zap-api.json / zap-full.json  (OWASP ZAP)
  trivy.json                                   (dependency CVEs)
  testssl.json                                 (TLS, partly CVE-tagged)

Usage: python report.py [--dir reports]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import sys
from pathlib import Path

import capacity_report as CAP
import glossary
import i18n
import remediation as R
import remediation_form as RF
import report_files as RFN
import stack as STACK
from i18n import T

sys.path.insert(0, str(Path(__file__).resolve().parent / "tests"))
import _color as C  # noqa: E402  (console ANSI colors; terminal summary only)

_TAG_RE = re.compile(r"</?[A-Za-z][^>]*>")


def plain_text(s, limit=None):
    """Plain text from a string that may contain HTML entities/tags (e.g. a ZAP alert description
    '&lt;p&gt;...&lt;/p&gt;'): unescape, strip tags, collapse whitespace, so raw tags do not leak
    into the Markdown/HTML/slide report."""
    t = str(s or "")
    for _ in range(3):                        # double-encoded entities (&amp;lt;) -> repeat until stable
        u = html.unescape(t)
        if u == t:
            break
        t = u
    t = _TAG_RE.sub(" ", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t[:limit] if limit else t


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "passed": 5}
SEV_COLOR = {"critical": "#c0392b", "high": "#e8710a", "medium": "#d4a017",
             "low": "#2f6feb", "info": "#6b7280", "passed": "#1f9d57"}
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡",
             "low": "🔵", "info": "⚪", "passed": "🟢"}
# Severity labels shown to the reader (passed control = PASS).
SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
             "low": "LOW", "info": "INFO", "passed": "PASS"}
def sev_label(s):
    return SEV_LABEL.get(s, str(s).upper())


def load(path: Path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return None


CLIENT_LEAK_KIND = {"cache": "client-cache", "browser-cache": "client-cache", "js": "js-leak",
                    "html": "info-exposure", "file": "info-exposure"}


def norm(module, title, status, evidence, passed, override_sev=None, cve=None,
         kind_hint=None, url=None, screenshot=None):
    kind = kind_hint or R.classify(module, title)
    kb = R.lookup(kind)
    sev = "passed" if passed else (override_sev or kb["severity"]).lower()
    return {
        "module": module, "title": i18n.dynamic(title), "kind": kind, "passed": passed,   # classified on the source text
        "severity": sev, "status": status, "evidence": i18n.dynamic(evidence),
        "url": url or "", "screenshot": screenshot or "", "cve": cve or [], "kb": kb,
    }


ZAP_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
ZAP_DOCS = "https://www.zaproxy.org/docs/alerts/{ref}/"
_ZAP_SPLIT_RE = re.compile(r"</p>|<br\s*/?>|\n", re.I)


def zap_paragraphs(value):
    """Plain text paragraphs of a ZAP HTML field ('<p>..</p><p>..</p>'), empty ones dropped."""
    return [p for p in (plain_text(x) for x in _ZAP_SPLIT_RE.split(str(value or ""))) if p]


def _zap_id(value):
    value = str(value if value is not None else "").strip()
    return value if value and value not in ("-1", "0") else ""


def zap_alert(alert, source):
    """Fields of one ZAP alert kept on its findings, so the report shows ZAP's own detail per alert."""
    severity = ZAP_RISK.get(str(alert.get("riskcode", "")).strip())
    if not severity:
        word = (str(alert.get("riskdesc") or "info").split(" ")[0] or "info").lower()
        severity = word if word in SEV_ORDER else "info"
    plugin = str(alert.get("pluginid") or "").strip()
    instances = [i for i in alert.get("instances") or [] if isinstance(i, dict)]
    try:
        count = int(alert.get("count") or len(instances))
    except (TypeError, ValueError):
        count = len(instances)
    return {
        "plugin": plugin, "ref": str(alert.get("alertRef") or plugin or "unknown").strip(),
        "name": plain_text(alert.get("alert") or alert.get("name") or "?"),
        "severity": severity, "confidence": str(alert.get("confidence", "")).strip(),
        "description": " ".join(zap_paragraphs(alert.get("desc"))),
        "otherinfo": " ".join(zap_paragraphs(alert.get("otherinfo"))),
        "solution": zap_paragraphs(alert.get("solution")),
        "references": zap_paragraphs(alert.get("reference")),
        "cwe": _zap_id(alert.get("cweid")), "wasc": _zap_id(alert.get("wascid")),
        "count": count, "listed": len(instances), "source": source,
    }


def zap_context(inst, meta):
    """Context column of a ZAP instance: request method and the parameter or header ZAP flagged."""
    parts = [str(inst.get(k) or "").strip() for k in ("method", "param")]
    return " · ".join(p for p in parts if p) or meta["name"]


def zap_evidence(inst):
    """Evidence of a ZAP instance: what ZAP matched in the response, its attack, and its note."""
    parts = []
    for key, label in (("evidence", ""), ("attack", "attack: "), ("otherinfo", "")):
        text = plain_text(inst.get(key))
        if text and label + text not in parts:
            parts.append(label + text)
    return " — ".join(parts)


def zap_confidence(code):
    """ZAP confidence code as a report label."""
    return {"0": T("False Positive"), "1": T("Low"), "2": T("Medium"), "3": T("High"),
            "4": T("Confirmed")}.get(str(code), T("Medium"))


def zap_kb(meta):
    """Knowledge base entry of one ZAP alert, built from the alert itself rather than a generic text."""
    description = meta["description"] or meta["name"]
    if meta["otherinfo"] and meta["otherinfo"] not in description:
        description += " " + T("Informasi tambahan dari ZAP: {info}").format(info=meta["otherinfo"])
    if meta["count"] > meta["listed"]:
        description += " " + T("ZAP mencatat {count} instance; file hasilnya memuat {listed} di antaranya.").format(
            count=meta["count"], listed=meta["listed"])
    refs = list(meta["references"])
    refs.append(ZAP_DOCS.format(ref=meta["ref"]))
    return {
        "description": description,
        "impact": T("Dampak mengikuti uraian alert di atas; OWASP ZAP menilai risikonya {risk}. Konfirmasi "
                    "dampaknya pada konteks aplikasi sebelum menetapkan prioritas perbaikan.").format(
                        risk=sev_label(meta["severity"])),
        "severity": meta["severity"].capitalize(),
        "severity_basis": T("Severity dan confidence diambil langsung dari penilaian OWASP ZAP (risiko {risk}, "
                            "confidence {confidence}, plugin {plugin}), bukan penilaian manual.").format(
                                risk=sev_label(meta["severity"]), confidence=zap_confidence(meta["confidence"]),
                                plugin=meta["ref"]),
        "recommendation": meta["solution"] or [T("OWASP ZAP tidak memberikan solusi untuk alert ini; tinjau "
                                                 "referensi di bawah.")],
        "references": refs,
    }


# Result file of each kit runner and the module name its findings carry.
RUNNER_FILES = (("authz.json", "authz-matrix"),
                ("upload.json", "upload-safety"),
                ("mass_assignment.json", "mass-assignment"),
                ("auth_policy.json", "auth-policy"),
                ("client_leak.json", "client-leak"),
                ("cors.json", "cors"),
                ("open_redirect.json", "open-redirect"),
                ("webstack.json", "webstack"),
                ("injection.json", "injection"),
                ("cookie_flags.json", "cookie-flags"),
                ("response_leak.json", "response-leak"),
                ("openapi_coverage.json", "openapi-coverage"),
                ("ratelimit.json", "ratelimit"),
                ("session_mgmt.json", "session-mgmt"),
                ("captcha.json", "captcha"),
                ("jwt.json", "jwt"),
                ("ssrf.json", "ssrf"),
                ("role_escalation.json", "role-escalation"),
                ("bola.json", "bola"),
                ("llm_injection.json", "llm-injection"),
                ("load.json", "load"),
                ("headers.json", "headers"))
# Every result file per module name, used to tell whether a module was run again (remediation form).
MODULE_FILES = {module: [name] for name, module in RUNNER_FILES}
MODULE_FILES.update({"zap": ["zap-baseline.json", "zap-api.json", "zap-full.json"], "trivy-cve": ["trivy.json"],
                     "gitleaks": ["gitleaks.json"], "semgrep": ["semgrep.json"], "testssl": ["testssl.json"],
                     "recon": ["recon.json"]})


def collect(d: Path):
    findings = []

    # --- kit runners ---
    for name, module in RUNNER_FILES:
        data = load(d / name)
        if not data:
            continue
        rows = data.get("results", data) if isinstance(data, dict) else data
        for r in rows:
            ok = r.get("ok", True)
            label = (r.get("endpoint") or r.get("case") or r.get("check")
                     or r.get("label") or "?")
            role = r.get("role")
            ev = r.get("note") or ""
            if r.get("status") not in (None, ""):
                ev = (f"Role '{role}', " if role else "") + f"response HTTP {r.get('status')}. " + ev
            hint = None
            if module == "client-leak":
                hint = CLIENT_LEAK_KIND.get(r.get("kind"))
            elif module in ("response-leak", "openapi-coverage", "ratelimit", "session-mgmt",
                           "captcha", "jwt", "ssrf", "role-escalation", "bola", "llm-injection", "load"):
                hint = r.get("kind")
            elif module == "headers":
                hint = "missing-header"
            findings.append(norm(module, label, r.get("status"), ev.strip(), ok,
                                 kind_hint=hint, url=r.get("url"),
                                 screenshot=r.get("screenshot")))

    # --- OWASP ZAP: one finding per alert instance, the alert detail taken from ZAP itself ---
    seen = set()
    for zf in ("zap-baseline.json", "zap-api.json", "zap-full.json"):
        data = load(d / zf)
        if not data:
            continue
        for site in data.get("site", []):
            for alert in site.get("alerts", []):
                meta = zap_alert(alert, zf)
                ids = [x for x in (f"CWE-{meta['cwe']}" if meta["cwe"] else "",
                                   f"WASC-{meta['wasc']}" if meta["wasc"] else "") if x]
                for inst in [i for i in alert.get("instances") or [] if isinstance(i, dict)] or [{}]:
                    key = (meta["ref"], inst.get("uri"), inst.get("method"), inst.get("param"),
                           inst.get("attack"), inst.get("evidence"))
                    if key in seen:          # the same instance reported by two scans (baseline + full)
                        continue
                    seen.add(key)
                    f = norm("zap", zap_context(inst, meta), None, zap_evidence(inst), passed=False,
                             override_sev=meta["severity"], cve=ids, kind_hint=f"zap-{meta['ref']}",
                             url=inst.get("uri"))
                    f["zap"] = meta
                    findings.append(f)

    # --- dependency CVEs (trivy) ---
    data = load(d / "trivy.json")
    if data:
        for res in data.get("Results", []) or []:
            tgt = res.get("Target", "")
            for v in res.get("Vulnerabilities", []) or []:
                sev = (v.get("Severity", "UNKNOWN") or "info").lower()
                sev = sev if sev in SEV_ORDER else "info"
                pkg = v.get("PkgName", "?")
                fixed = v.get("FixedVersion") or "belum ada perbaikan"
                ev = (f"Paket {pkg} {v.get('InstalledVersion','?')} di {tgt}. "
                      f"Perbaikan: {fixed}. {plain_text(v.get('Title',''), 200)}")
                findings.append(norm("trivy-cve", f"{v.get('VulnerabilityID')} — {pkg}",
                                     None, ev, passed=False, override_sev=sev,
                                     cve=[v.get("VulnerabilityID")]))

    # --- gitleaks (secrets in code/git history; values are already redacted by gitleaks) ---
    data = load(d / "gitleaks.json")
    if isinstance(data, list):
        for g in data:
            where = f"{g.get('File', '?')}:{g.get('StartLine', '?')}"
            ev = (f"Aturan {g.get('RuleID', '?')} cocok di {where}"
                  + (f" (commit {str(g.get('Commit'))[:8]})" if g.get("Commit") else "") + ". "
                  + plain_text(g.get("Description", ""), 160) + " Nilai secret tidak dicantumkan.")
            findings.append(norm("gitleaks", f"{g.get('RuleID', 'secret')} — {where}", None, ev,
                                 passed=False, override_sev="high", kind_hint="leaked-secret",
                                 url=where))

    # --- semgrep (SAST) ---
    data = load(d / "semgrep.json")
    if isinstance(data, dict):
        sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
        for r in data.get("results", []) or []:
            ex = r.get("extra", {}) or {}
            where = f"{r.get('path', '?')}:{(r.get('start') or {}).get('line', '?')}"
            short = str(r.get("check_id", "?")).split(".")[-1]
            cwe = ex.get("metadata", {}).get("cwe", []) if isinstance(ex.get("metadata"), dict) else []
            cwe = [cwe] if isinstance(cwe, str) else list(cwe or [])
            cwe = [re.match(r"CWE-\d+", c).group(0) for c in cwe if re.match(r"CWE-\d+", str(c))]
            findings.append(norm("semgrep", f"{short} — {where}", None,
                                 plain_text(ex.get("message", ""), 300), passed=False,
                                 override_sev=sev_map.get(str(ex.get("severity", "")).upper(), "medium"),
                                 cve=cwe, kind_hint="sast-finding", url=where))

    # --- testssl (partly CVE-tagged) ---
    data = load(d / "testssl.json")
    if data and isinstance(data, list):
        for item in data:
            sev = (item.get("severity", "INFO") or "info").lower()
            if sev in ("ok", "info", "low", "") or sev not in SEV_ORDER:
                continue
            cve = item.get("cve") or ""
            findings.append(norm("testssl", item.get("id", "TLS"), None,
                                 plain_text(item.get("finding", ""), 200),
                                 passed=False, override_sev=sev,
                                 cve=[c for c in cve.split() if c.startswith("CVE")]))

    # --- recon (OSINT/infra/vuln; severity is carried per row) ---
    data = load(d / "recon.json")
    if data:
        for r in data.get("results", data) if isinstance(data, dict) else data:
            ok = r.get("ok", True)
            sev = (r.get("severity", "info") or "info").lower()
            sev = sev if sev in SEV_ORDER else "info"
            findings.append(norm("recon", r.get("check") or r.get("label") or "?",
                                 r.get("status"), (r.get("note") or "").strip(), ok,
                                 override_sev=None if ok else sev,
                                 cve=r.get("cve") or [], kind_hint=r.get("kind"),
                                 url=r.get("url")))
    return findings


def summarize(findings):
    c = {k: 0 for k in SEV_ORDER}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


METHODOLOGY = (
    "Pengujian dijalankan secara otomatis dan non-destruktif terhadap target yang "
    "berwenang diuji. Acuannya OWASP Top 10 2021, OWASP ASVS, dan OWASP Risk Rating "
    "Methodology (severity = Likelihood x Impact). Tooling yang digunakan OWASP ZAP, "
    "Trivy, dan testssl.sh, ditambah rangkaian regression test untuk access control, "
    "upload, dan password policy."
)
LIMITATIONS = (
    "Laporan ini merupakan hasil automation, bukan pengganti pentest manual. Temuan "
    "scanner (misalnya ZAP) dapat berupa false positive dan wajib diverifikasi sebelum "
    "severity final ditetapkan. Celah logika bisnis hanya terdeteksi apabila test-nya "
    "ditulis secara khusus. Cakupan pengujian terbatas pada target dan endpoint yang "
    "dikonfigurasi saat dijalankan. "
    "Uji destruktif (mis. mass-assignment) menulis ke target lalu DIPULIHKAN otomatis "
    "ke keadaan semula sebagai fase terakhir setelah laporan ini dibuat; log pemulihan "
    "ada di reports/rollback.json, dan `python audit.py rollback` memulihkan ulang bila perlu."
)

# Kit author credit: included in EVERY report (the "Alat" row) regardless of who uses
# it. Hardcoded here, not in config, so configuration cannot remove it.
# The report preparer (tester/organization) is separate and dynamic: see report_meta().
KIT_NAME = "Ronda Sentinel by WRT"
KIT_AUTHOR = "hadymaggot"
KIT_URL = "https://github.com/hadymaggot/ronda-sentinel"


VERSION_FILE = RFN.VERSION_FILE          # in reports/; `audit.py clean` keeps it so the numbering continues

# Default report operator, organization and contact; override per project in targets.yml
# (`report:` block) or via env SAK_REPORT_OPERATOR / SAK_REPORT_ORG / SAK_REPORT_CONTACT.
# DEFAULT_CONTACT applies only when the organization is also DEFAULT_ORG (it is that organization's contact).
DEFAULT_OPERATOR = "Sapto Hadi"
DEFAULT_ORG = "PT. Wahana Reka Tekindo"
DEFAULT_CONTACT = "wahanarekatekindo@gmail.com"

# Human-readable alert name per 'kind' (ZAP style: one alert, many instances).
KIND_LABEL = {
    "broken-access": "Access control rusak (role rendah membuka area terbatas)",
    "forged-header": "Header identitas (X-Auth-*) dipercaya dari klien",
    "idor": "IDOR — akses objek milik entitas lain",
    "info-exposure": "File/informasi sensitif exposed",
    "client-cache": "Response sensitif dapat di-cache",
    "js-leak": "Exposure secret/endpoint di aset klien",
    "upload-accepted": "Upload file berbahaya diterima",
    "mass-assignment": "Mass assignment / eskalasi properti objek (BOPLA)",
    "weak-password": "Kebijakan password lemah",
    "captcha-static": "Captcha tidak regenerasi",
    "missing-header": "Header keamanan tidak diset",
    "tls-weak": "Konfigurasi TLS lemah",
    "server-vuln": "Web server versi rentan (CVE diketahui)",
    "sql-injection": "SQL Injection (A03)",
    "vuln-dependency": "Dependency dengan kerentanan (CVE)",
    "cors-misconfig": "CORS salah konfigurasi",
    "open-redirect": "Open redirect",
    "cookie-flags": "Atribut keamanan cookie tidak lengkap",
    "ssrf": "Server-Side Request Forgery (server menembak URL yang dikendalikan penyerang)",
    "role-escalation": "Eskalasi role (akun dapat memberikan role di atas kewenangannya)",
    "llm-injection": "Prompt injection pada fitur berbasis LLM",
    "load-unrecovered": "Layanan tidak pulih setelah beban maksimum",
    "load-below-target": "Hasil uji kapasitas tidak memenuhi kriteria penerimaan",
    "load-degradation": "Kinerja menurun pada beban berkelanjutan",
    "load-no-ratelimit": "Rate limiter tidak efektif menahan banjir request",
    "rate-limit-spoof": "Pembatasan laju dapat dilewati dengan header IP palsu",
    "jwt-forgery": "Server menerima JWT yang dipalsukan",
    "jwt-weak-secret": "Secret JWT lemah dapat ditebak",
    "jwt-weak-config": "Konfigurasi JWT tidak aman",
    "captcha-answer-leak": "Captcha expose jawabannya di response",
    "captcha-not-enforced": "Captcha tidak ditegakkan di sisi server",
    "captcha-no-attempt-limit": "Tantangan captcha tanpa batas percobaan",
    "captcha-solvable": "Captcha dapat dipecahkan otomatis",
    "captcha-replay": "Payload captcha proof-of-work dapat dipakai ulang",
    "captcha-pow-tamper": "Parameter tantangan proof-of-work dapat dimanipulasi klien",
    "session-not-revoked": "Session lain tidak dicabut setelah ganti password",
    "logout-no-invalidate": "Logout tidak mencabut session di server",
    "old-password-accepted": "Password lama masih diterima setelah penggantian",
    "no-rate-limit": "Tidak ada pembatasan laju pada endpoint sensitif",
    "weak-lockout": "Penguncian akun tidak sesuai kebijakan",
    "lockout-bypass": "Penguncian akun dapat dilewati dengan password benar",
    "user-enumeration": "Akun terdaftar dapat dibedakan dari response (enumerasi akun)",
    "auth-coverage-gap": "Endpoint terlindungi menurut spesifikasi namun terbuka tanpa login",
    "unauthenticated-endpoint": "Endpoint terbuka tanpa autentikasi (perlu ditinjau)",
    "spec-mismatch": "Spesifikasi OpenAPI tidak akurat terhadap perilaku nyata",
    "anon-server-error": "Error server (5xx) pada request anonim",
    "gateway-upstream-error": "Rute API tidak diteruskan gateway (502/503/504)",
    "sensitive-data-exposure": "Data sensitif exposed di response API",
    "verbose-error": "Response verbose/debug expose detail implementasi",
    "internal-info-leak": "Alamat/hostname internal exposed di response",
    "recon-subdomain": "Aset/subdomain terpetakan (recon)",
    "exposed-service": "Port/layanan exposed ke publik",
    "leaked-secret": "Kredensial/secret exposed di source/aset",
    "recon-finding": "Temuan recon aktif (nuclei)",
    "sast-finding": "Temuan analisis statis kode (SAST/semgrep)",
    "zap-generic": "Temuan pemindai pasif (ZAP)",
}


def _confidence(modules):
    """Confidence: deterministic checks (direct request/response) = Tinggi; passive scanner
    findings (ZAP) = Sedang (need manual verification)."""
    return T("Medium") if modules == {"zap"} else T("High")


def group_alerts(failed):
    """Group findings by 'kind' into ZAP-style alerts (one alert, many instances).

    Sorted by highest severity, then by most instances. Each alert:
    {kind, nama, kb, severity, keyakinan, instances, cve, moduls}.
    """
    groups = {}
    for f in failed:
        groups.setdefault(f["kind"], []).append(f)
    alerts = []
    for kind, items in groups.items():
        sev = min((i["severity"] for i in items), key=lambda s: SEV_ORDER.get(s, 9))
        modules = {i["module"] for i in items}
        cve = []
        for i in items:
            for c in i["cve"]:
                if c and c not in cve:
                    cve.append(c)
        zap = items[0].get("zap")
        if zap:     # a ZAP alert carries its own name, detail, and confidence
            name, kb, confidence = zap["name"], zap_kb(zap), zap_confidence(zap["confidence"])
        else:
            name = T(KIND_LABEL[kind]) if kind in KIND_LABEL else (items[0]["title"] if len(items) == 1 else kind)
            kb, confidence = i18n.kb_entry(kind, R.lookup(kind)), _confidence(modules)
        alerts.append({
            "kind": kind, "name": name, "kb": kb, "severity": sev,
            "confidence": confidence, "instances": items,
            "cve": cve, "modules": sorted(modules),
        })
    alerts.sort(key=lambda a: (SEV_ORDER.get(a["severity"], 9), -len(a["instances"])))
    return alerts


CLASSIFICATION = "RAHASIA / CONFIDENTIAL"
TOOLS = ["OWASP ZAP (DAST)", "Trivy (SCA/CVE)", "semgrep (SAST)", "gitleaks (secret)",
         "testssl.sh (TLS)",
         "runner internal Ronda Sentinel (authz, mass-assignment, upload, auth-policy, "
         "client-leak, cors, open-redirect, webstack, injection)"]
# Indicative CVSS v3.1: representative score + vector per finding kind. A starting point only;
# the final vector must still be verified in the target's context.
KIND_CVSS = {
    "broken-access": (9.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N"),
    "forged-header": (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"),
    "idor": (8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "sql-injection": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "upload-accepted": (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "mass-assignment": (8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "leaked-secret": (8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"),
    "server-vuln": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "vuln-dependency": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "exposed-service": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "recon-finding": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "sast-finding": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "cors-misconfig": (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"),
    "open-redirect": (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "tls-weak": (5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "weak-password": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "info-exposure": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "js-leak": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "recon-subdomain": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "client-cache": (4.3, "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"),
    "cookie-flags": (4.2, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
    "ssrf": (8.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N"),
    "role-escalation": (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "llm-injection": (5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"),
    "load-unrecovered": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    "load-below-target": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"),
    "load-degradation": (5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    "load-no-ratelimit": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
    "rate-limit-spoof": (4.8, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
    "jwt-forgery": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "jwt-weak-secret": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "jwt-weak-config": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "captcha-answer-leak": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    "captcha-not-enforced": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    "captcha-no-attempt-limit": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    "captcha-solvable": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    "captcha-replay": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    "captcha-pow-tamper": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
    "session-not-revoked": (6.8, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "logout-no-invalidate": (6.8, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "old-password-accepted": (8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "no-rate-limit": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "weak-lockout": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "lockout-bypass": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "user-enumeration": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "auth-coverage-gap": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "unauthenticated-endpoint": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "spec-mismatch": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "anon-server-error": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
    "gateway-upstream-error": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"),
    "sensitive-data-exposure": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "verbose-error": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "internal-info-leak": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "missing-header": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "captcha-static": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"),
}
# Representative fallback per severity when the kind is not registered.
CVSS_NOTE = ("Skor CVSS bersifat indikatif (pemetaan kualitatif dari OWASP Risk Rating + vektor v3.1 "
             "representatif per jenis temuan); skor+vektor final tetap perlu diverifikasi manual per konteks target.")
REFERENCE_NOTE = "Acuan: OWASP Top 10 2021, OWASP API Security Top 10 2023, OWASP ASVS, OWASP Risk Rating Methodology."
CVSS_REP = {"critical": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            "high": (8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
            "medium": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
            "low": (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
            "info": (0.0, "-"), "passed": (0.0, "-")}


def cvss_for(kind, severity):
    """Indicative CVSS v3.1 (score, vector) for a finding."""
    if kind in KIND_CVSS:
        return KIND_CVSS[kind]
    return CVSS_REP.get((severity or "info").lower(), (0.0, "-"))


def cvss_score(kind, severity):
    return f"{cvss_for(kind, severity)[0]:.1f}"


def cvss_full(kind, severity):
    score, vector = cvss_for(kind, severity)
    return f"{score:.1f} — {vector}" if vector and vector != "-" else f"{score:.1f}"


def finding_id(i):
    return f"SAK-{i:03d}"


def targets_path():
    """config/targets.yml of the active project (SAK_PROJECT_DIR from `audit.py --project`),
    or of the kit folder when unset."""
    base = os.environ.get("SAK_PROJECT_DIR") or Path(__file__).resolve().parent
    return Path(base) / "config" / "targets.yml"


def read_config():
    """Contents of targets.yml (best-effort; {} if missing or broken)."""
    try:
        import yaml
        p = targets_path()
        cfg = yaml.safe_load(p.read_text(encoding="utf-8")) if p.exists() else {}
        return cfg if isinstance(cfg, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def read_target():
    """Target name and base_url from the active project's targets.yml (best-effort)."""
    cfg = read_config()
    return cfg.get("name") or "-", cfg.get("base_url") or "-"


def report_meta(cfg=None):
    """Report operator and organization, dynamic per project.

    Sources (by priority): env SAK_REPORT_OPERATOR / SAK_REPORT_ORG / SAK_REPORT_CONTACT, then the
    `report:` block in targets.yml (operator, organization, contact, version). `prepared_by` and
    SAK_REPORT_AUTHOR still work as older names of the operator. `version` is optional: without it the
    document version is numbered automatically, see doc_version(). The organization
    defaults to DEFAULT_ORG when not set at all; set an empty string to hide it. The contact
    defaults to DEFAULT_CONTACT only when the organization is DEFAULT_ORG and no contact is set."""
    rc = ((read_config() if cfg is None else cfg) or {}).get("report") or {}
    rc = rc if isinstance(rc, dict) else {}

    def pick(env, key, default=""):
        if env in os.environ:
            return os.environ[env].strip()
        return str(rc[key]).strip() if key in rc and rc[key] is not None else default

    legacy = pick("SAK_REPORT_AUTHOR", "prepared_by", DEFAULT_OPERATOR)
    by = pick("SAK_REPORT_OPERATOR", "operator", legacy)
    org = pick("SAK_REPORT_ORG", "organization", DEFAULT_ORG)
    contact = pick("SAK_REPORT_CONTACT", "contact", DEFAULT_CONTACT if org == DEFAULT_ORG else "")
    line = " — ".join(x for x in (by, org) if x)
    if line and contact:
        line = f"{line} ({contact})"
    return {"by": by, "org": org, "line": line, "version": str(rc.get("version") or ""),
            "custom": bool(line)}


def _digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
                          .encode("utf-8")).hexdigest()


def findings_digest(findings):
    """Fingerprint of what a report states (not of its volatile evidence text): a fix changes it, a rerun with the
    same outcome does not."""
    return _digest(sorted([f["module"], f["title"], f["kind"], bool(f["passed"]), f["severity"],
                           f["status"], f["url"]] for f in findings))


def doc_version(d, key, digest, configured=""):
    """Document version of one report ("pentest" or "capacity"): 1 for the first run, +1 each time a run
    changes what the report states (digest differs), unchanged when the same result is only rebuilt.
    `report.version` in targets.yml overrides the numbering. State lives in reports/document-versions.json."""
    if configured:
        return configured
    RFN.migrate_version_file(d)
    path = Path(d) / VERSION_FILE
    state = load(path) or {}
    state = state if isinstance(state, dict) else {}
    cur = state.get(key) if isinstance(state.get(key), dict) else {}
    ver = int(cur.get("version") or 0)
    if not ver:
        ver = 1
    elif cur.get("digest") != digest:
        ver += 1
    state[key] = {"version": ver, "digest": digest}
    path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return str(ver)


STACK_KIND = {"server": "Web server", "runtime": "Runtime/framework", "proxy": "Proxy/CDN", "tls": "TLS protocol",
              "http2": "HTTP/2", "system": "System specification"}


def stack_table(inv):
    """Rows (category, value, target, origin, source) of the technology table, detected first, then declared."""
    rows = []
    for row in (inv.get("detected") or []) + (inv.get("declared") or []):
        label = row.get("label") or T(STACK_KIND.get(row["kind"], row["kind"]))
        value = T("Supported" if row["value"] == "yes" else "Not supported") if row["kind"] == "http2" else row["value"]
        rows.append((label, value, row.get("target") or "-",
                     T("Detected" if row["origin"] == "detected" else "Declared"), row["source"]))
    return rows


def stack_md(inv, redacted):
    """Markdown body of the technology and environment section (no heading)."""
    I = glossary.italic_md
    L = [I(T(STACK_INTRO)), ""]
    if redacted:
        L += ["_" + T(STACK_REDACTED) + "_", ""]
    rows = stack_table(inv)
    if rows:
        L += [f"| {T('Category')} | {T('Value')} | {T('Target')} | {T('Origin')} | {T('Source')} |", "|---|---|---|---|---|"]
        L += [f"| {I(a)} | {b.replace('|', '/')} | {t} | {c} | {d} |" for a, b, t, c, d in rows] + [""]
    else:
        L += [T(STACK_EMPTY), ""]
    L += [f"**{T('Test tools')}**", "", f"| Tool | {T('Version')} | {T('Source')} |", "|---|---|---|"]
    L += [f"| {t['tool']} | {t['version']} | {t['source']} |" for t in inv.get("tools") or []] + [""]
    return L


def stack_html(inv, redacted):
    """HTML body of the technology and environment section (no heading)."""
    esc = html.escape
    out = [f"<p>{glossary.italic_html(esc(T(STACK_INTRO)))}</p>"]
    if redacted:
        out.append(f"<p><em>{esc(T(STACK_REDACTED))}</em></p>")
    rows = stack_table(inv)
    if rows:
        body = "".join(f"<tr><td>{glossary.italic_html(esc(a))}</td><td>{esc(b)}</td><td><code>{esc(t)}</code></td>"
                       f"<td>{esc(c)}</td><td>{esc(d)}</td></tr>" for a, b, t, c, d in rows)
        out.append(f"<table><thead><tr><th>{esc(T('Category'))}</th><th>{esc(T('Value'))}</th><th>{esc(T('Target'))}</th>"
                   f"<th>{esc(T('Origin'))}</th><th>{esc(T('Source'))}</th></tr></thead><tbody>{body}</tbody></table>")
    else:
        out.append(f"<p>{esc(T(STACK_EMPTY))}</p>")
    body = "".join(f"<tr><td>{esc(t['tool'])}</td><td>{esc(t['version'])}</td><td>{esc(t['source'])}</td></tr>"
                   for t in inv.get("tools") or [])
    out.append(f"<p><b>{esc(T('Test tools'))}</b></p><table><thead><tr><th>Tool</th><th>{esc(T('Version'))}</th>"
               f"<th>{esc(T('Source'))}</th></tr></thead><tbody>{body}</tbody></table>")
    return "".join(out)


STACK_INTRO = ("Detected berarti dibaca langsung dari target oleh modul uji. Declared berarti dinyatakan oleh pemilik "
               "sistem dan tidak diverifikasi oleh pengujian. Test tools mencatat versi alat yang menghasilkan data "
               "laporan ini, agar hasil dapat ditelusuri dan diulang.")
STACK_EMPTY = ("Belum ada stack yang terdeteksi. Jalankan modul headers atau webstack, atau isi blok stack di "
               "targets.yml.")
STACK_REDACTED = "Nomor versi pada stack Detected dan Test tools disamarkan pada laporan ini."

# Testing approach: which knowledge level each module worked at. Grey = needs test accounts (authenticated access),
# white = reads the source code or its dependencies; every other module probes from outside (black).
APPROACH_GREY = {"authz-matrix", "upload-safety", "mass-assignment", "session-mgmt", "role-escalation", "bola"}
APPROACH_WHITE = {"gitleaks", "semgrep", "trivy-cve"}
APPROACH_LEVELS = ("blackbox", "greybox", "whitebox")
APPROACH_LABEL = {"blackbox": "Blackbox", "greybox": "Greybox", "whitebox": "Whitebox"}
APPROACH_INTRO = ("Pendekatan pengujian dibedakan menurut informasi yang tersedia bagi penguji (NIST SP 800-115, "
                  "OWASP WSTG). Tabel ini menunjukkan perspektif yang benar-benar dijalankan pada pengujian ini, "
                  "berdasarkan modul yang menghasilkan temuan.")
APPROACH_DEF = {
    "blackbox": "Tanpa informasi internal dan tanpa kredensial; sistem diuji dari luar seperti pihak yang tidak "
                "dikenal.",
    "greybox": "Dengan informasi parsial, yaitu akun uji per role dan atau spesifikasi API, sehingga akses "
               "terautentikasi dan otorisasi antar role ikut diuji.",
    "whitebox": "Dengan akses ke source code dan dependency; analisis statis (SAST, SCA, secret scan) menemukan "
                "kelemahan yang tidak terlihat dari luar.",
}


def approach_info(findings):
    """Testing approach of a pentest: (label, rows). Rows are (level label, executed, modules, definition).
    Derived from the modules that produced findings, never set by the operator: the label lists the levels
    that actually ran."""
    mods = {f["module"] for f in findings}
    used = {"greybox": sorted(mods & APPROACH_GREY), "whitebox": sorted(mods & APPROACH_WHITE)}
    used["blackbox"] = sorted(mods - APPROACH_GREY - APPROACH_WHITE)
    rows = [(APPROACH_LABEL[k], bool(used[k]), used[k], APPROACH_DEF[k]) for k in APPROACH_LEVELS]
    return " + ".join(r[0] for r in rows if r[1]), rows


def approach_md(findings):
    I = glossary.italic_md
    label, rows = approach_info(findings)
    if not findings:
        return []
    L = [f"### {T('Testing approach')}", "", f"**{T('Approach')}:** {label}", "", I(T(APPROACH_INTRO)), "",
         f"| {T('Approach')} | {T('Executed')} | {T('Modules')} | {T('Definition')} |", "|---|---|---|---|"]
    L += [f"| {n} | {'✅' if ok else '❌'} | {', '.join(m) or '-'} | {I(T(APPROACH_DEF[k]))} |"
          for (n, ok, m, _), k in zip(rows, APPROACH_LEVELS)]
    return L + [""]


def approach_html(findings):
    esc = html.escape
    if not findings:
        return ""
    label, rows = approach_info(findings)
    body = "".join(f"<tr><td>{esc(n)}</td><td>{'✅' if ok else '❌'}</td><td>{esc(', '.join(m) or '-')}</td>"
                   f"<td>{glossary.italic_html(esc(T(APPROACH_DEF[k])))}</td></tr>"
                   for (n, ok, m, _), k in zip(rows, APPROACH_LEVELS))
    return (f"<h3>{esc(T('Testing approach'))}</h3><p><b>{esc(T('Approach'))}.</b> {esc(label)}</p>"
            f"<p>{glossary.italic_html(esc(T(APPROACH_INTRO)))}</p><table><thead><tr><th>{esc(T('Approach'))}</th>"
            f"<th>{esc(T('Executed'))}</th><th>{esc(T('Modules'))}</th><th>{esc(T('Definition'))}</th></tr></thead>"
            f"<tbody>{body}</tbody></table>")


def exec_summary(alerts, counts):
    """Short executive summary in non-technical, management language."""
    total = sum(counts[s] for s in ("critical", "high", "medium", "low", "info"))
    if total == 0:
        return T("Tidak ditemukan temuan pada cakupan yang diuji; seluruh kontrol yang diuji "
                 "berperilaku sesuai harapan. Pemeriksaan yang lolos dirinci pada bagian "
                 "Kontrol yang Lolos sebagai bukti cakupan uji.")
    levels = ("critical", "high", "medium", "low", "info")
    per = ", ".join(f"{counts[s]} {s.capitalize()}" for s in levels if counts[s])
    # Every alert named under its severity, Low and Info included, so no level is left unexplained.
    detail = "; ".join(f"{s.capitalize()}: {', '.join(a['name'] for a in alerts if a['severity'] == s)}"
                       for s in levels if any(a["severity"] == s for a in alerts))
    if counts["critical"] or counts["high"]:
        priority = T("Critical dan High")
    elif counts["medium"]:
        priority = T("Medium dan Low")
    else:       # severity names stay as they are in every language, like "Critical dan High"
        priority = "Low" if counts["low"] else "Info"
    text = T("Pengujian menemukan {total} instance temuan ({per}) yang tergolong dalam "
             "{kinds} jenis alert. Alert per severity: {detail}. Perbaikan "
             "disarankan memprioritaskan temuan {priority} terlebih dahulu. Rincian teknis, "
             "bukti endpoint, dan rekomendasi tersedia pada bagian Rincian Temuan."
             ).format(total=total, per=per, kinds=len(alerts), detail=detail, priority=priority)
    if counts["info"]:
        text += " " + T("Temuan Info bersifat informasi pendukung, bukan kerentanan langsung; tinjau untuk "
                        "memastikan tidak ada data yang tidak semestinya exposed.")
    return text


def write_md(path, findings, counts, when, cves, capacity=None, scope="pentest", version=None, inventory=None,
             redacted=False):
    """Markdown report. scope="capacity" renders the standalone capacity test report instead of the pentest one."""
    cap_mode = scope == "capacity"
    I = glossary.italic_md  # technical terms in *italics*; see glosarium.yml
    failed = [f for f in findings if not f["passed"]]
    alerts = group_alerts(failed)
    tgt_name, tgt_url = read_target()
    meta = report_meta()
    modules = sorted({f["module"] for f in findings})
    L = [
        "# " + (T("Laporan Uji Kapasitas") if cap_mode else T("Laporan Hasil Uji Keamanan")),
        "", f"**{T('Klasifikasi')}:** {T(CLASSIFICATION)}", "",
        "| | |", "|---|---|",
        f"| {T('Dibuat pada')} | {when} |",
    ] + ([f"| {T('Operator')} | {meta['line']} |"] if meta["line"] else []) + [
        f"| {T('Alat')} | {KIT_NAME} |",
        f"| Target | {tgt_name} ({tgt_url}) |",
        f"| {T('Versi dokumen')} | {version or meta['version'] or '1'} |", "",
    ]
    if cap_mode:    # the capacity chapter is the body; the findings of the load module follow it
        L += CAP.capacity_md(capacity, 1, chart_stem=Path(path).stem) if capacity else []
        L += ["## 2. " + T("Technology and Environment"), ""] + (stack_md(inventory, redacted) if inventory else [])
        L += ["## 3. " + T("Temuan Uji Kapasitas"), ""]
    else:
        L += [
        "## 1. " + T("Ringkasan Eksekutif"), "", I(exec_summary(alerts, counts)), "",
        f"| Severity | {T('Instance count')} |", "|---|---|",
        f"| {SEV_EMOJI['critical']} Critical | {counts['critical']} |",
        f"| {SEV_EMOJI['high']} High | {counts['high']} |",
        f"| {SEV_EMOJI['medium']} Medium | {counts['medium']} |",
        f"| {SEV_EMOJI['low']} Low | {counts['low']} |",
        f"| {SEV_EMOJI['info']} Info | {counts['info']} |",
        f"| {SEV_EMOJI['passed']} PASS ({T('kontrol lolos')}) | {counts['passed']} |",
        "", f"Total alert: **{len(alerts)}** · Total CVE: **{len(cves)}**.", "",
        "## 2. " + T("Ruang Lingkup & Metodologi"), "",
        f"- **Target:** {tgt_name} ({tgt_url}).",
        f"- **{T('Modul/teknik yang dijalankan')}:** {', '.join(modules) if modules else '-'}.",
        f"- **{T('Metodologi')}:** " + I(T(METHODOLOGY)), "",
        *approach_md(findings),
        f"### {T('Technology and Environment')}", "", *(stack_md(inventory, redacted) if inventory else []),
        "## 3. " + T("Ringkasan Risiko"), "",
    ]
    # Alert list (ToC): finding ID, risk, indicative CVSS, confidence, instances.
    if alerts:
        L += [f"| ID | Alert | {T('Risk')} | CVSS v3.1 | {T('Confidence')} | Instance |",
              "|---|---|---|---|---|---|"]
        for i, a in enumerate(alerts, 1):
            L.append(f"| {finding_id(i)} | {I(a['name'])} | {SEV_EMOJI.get(a['severity'], '')} "
                     f"{a['severity'].upper()} | {cvss_score(a['kind'], a['severity'])} | "
                     f"{a['confidence']} | {len(a['instances'])} |")
        L.append("")
    else:
        L += ["_" + T("Tidak ada temuan — seluruh kontrol yang diuji lolos.") + "_", ""]

    if not cap_mode:
        L += ["## 4. " + T("Rincian Temuan"), ""]
    for i, a in enumerate(alerts, 1):
        kb = a["kb"]
        L += [
            f"### {finding_id(i)} — {SEV_EMOJI.get(a['severity'], '')} {I(a['name'])}", "",
            f"- **Severity:** {a['severity'].upper()} &nbsp; **CVSS v3.1 ({T('indicative')}):** "
            f"{cvss_full(a['kind'], a['severity'])}",
            f"- **{T('Confidence')}:** {a['confidence']}",
            f"- **Status:** {T('Open')}",
            f"- **{T('Source/plugin')}:** {', '.join(a['modules'])} (`{a['kind']}`)",
            f"- **{T('Description')}:** {I(kb['description'])}",
            f"- **{T('Tested instances')} ({len(a['instances'])}):**", "",
            f"  | # | {T('Tested endpoint')} | {T('Context')} | HTTP | {T('Evidence')} |",
            "  |---|---|---|---|---|",
        ]
        for j, inst in enumerate(a["instances"], 1):
            ctx = I(inst.get("title", ""))
            st = inst["status"] if inst["status"] not in (None, "") else "-"
            ev = (inst.get("evidence") or "").replace("|", "\\|").replace("\n", " ")[:160]
            if inst.get("screenshot"):
                ev = (ev + f" ![{T('evidence')}]({inst['screenshot']})").strip()
            url = (inst.get("url") or "-").replace("|", "\\|")
            L.append(f"  | {j} | `{url}` | {ctx} | {st} | {ev} |")
        L += [
            "",
            (f"- **CVE/CWE:** {', '.join(a['cve'])}" if a["cve"] else "- **CVE/CWE:** -"),
            f"- **{T('Impact')}:** {I(kb['impact'])}",
            f"- **{T('Severity justification')}:** {I(kb['severity_basis'])}",
            f"- **{T('Recommendation & sample fix')}:**",
        ]
        for rec in kb["recommendation"]:
            if "\n" in rec or "    " in rec:
                L += ["", "  ```", *("  " + ln for ln in rec.splitlines()), "  ```", ""]
            else:
                L.append(f"  - {I(rec)}")
        L.append(f"- **{T('References')}:** {'; '.join(kb['references'])}")
        L.append("")

    # Passed controls: evidence of test coverage.
    passed = [f for f in findings if f["passed"]]
    if passed:
        L += [f"### {T('Kontrol yang Lolos')} (PASS: {len(passed)})", "",
              T("Pemeriksaan yang diuji dan berperilaku benar (bukan temuan) — bukti cakupan uji."), "",
              f"| {T('Pemeriksaan')} | {T('Modul')} | {T('Tested endpoint')} | HTTP |", "|---|---|---|---|"]
        for f in passed:
            url = (f.get("url") or "-").replace("|", "\\|")
            st = f["status"] if f["status"] not in (None, "") else "-"
            L.append(f"| {I(f['title'])} | {f['module']} | `{url}` | {st} |")
        L.append("")
    if cves and not cap_mode:
        L += ["## 5. " + T("Daftar CVE"), "", f"| CVE | {T('Paket/Lokasi')} | Severity |", "|---|---|---|"]
        for c in cves:
            L.append(f"| {c['id']} | {c['where']} | {SEV_EMOJI.get(c['sev'], '')} {c['sev'].upper()} |")
        L.append("")
    # A capacity report has no CVSS scores, and the pentest tooling and limitations do not apply to it: no appendix.
    if not cap_mode:
        L += [
            "## 6. " + T("Lampiran"), "",
            f"**{T('Tooling & acuan')}.** " + "; ".join(T(x) for x in TOOLS) + ". " + T(REFERENCE_NOTE), "",
            f"**{T('Catatan CVSS')}.** " + T(CVSS_NOTE), "",
            f"**{T('Batasan & pertanggungjawaban')}.** " + I(T(LIMITATIONS)), "",
        ]
    path.write_text("\n".join(L), encoding="utf-8")


def write_html(path, findings, counts, when, cves, capacity=None, charts=None, scope="pentest", version=None,
               inventory=None, redacted=False):
    """HTML report. scope="capacity" renders the standalone capacity test report instead of the pentest one."""
    cap_mode = scope == "capacity"

    def esc(x):
        return html.escape(str(x))

    def rich(x):
        return glossary.italic_html(esc(x))

    failed = [f for f in findings if not f["passed"]]
    alerts = group_alerts(failed)
    capacity_block = CAP.capacity_html(capacity, 1, charts) if cap_mode and capacity and charts else ""
    n_app = 6

    cards = "".join(
        f"<div class='card{' zero' if not counts[s] else ''}'>"
        f"<div class='n' style='color:{SEV_COLOR[s]}'>{counts[s]}</div>"
        f"<div class='l'>{sev_label(s)}</div></div>" for s in SEV_ORDER)

    tgt_name, tgt_url = read_target()
    modules = sorted({f["module"] for f in findings})

    # Alert list (ToC): finding ID, risk, indicative CVSS, confidence, instances.
    toc_rows = "".join(
        f"<tr><td><a href='#alert-{i}'>{esc(finding_id(i))}</a></td><td>{rich(a['name'])}</td>"
        f"<td><span class='badge' style='background:{SEV_COLOR[a['severity']]}'>"
        f"{esc(a['severity'].upper())}</span></td><td>{esc(cvss_score(a['kind'], a['severity']))}</td>"
        f"<td>{esc(a['confidence'])}</td><td>{len(a['instances'])}</td></tr>"
        for i, a in enumerate(alerts, 1)) or \
        "<tr><td colspan='6'>" + esc(T("Tidak ada temuan — semua kontrol yang diuji lolos.")) + "</td></tr>"

    blocks = ""
    for i, a in enumerate(alerts, 1):
        kb = a["kb"]
        recs = ""
        for rec in kb["recommendation"]:
            recs += (f"<pre>{esc(rec)}</pre>" if ("\n" in rec or "    " in rec)
                     else f"<li>{rich(rec)}</li>")
        def _cell(inst):
            cell = esc(inst.get("evidence") or "")
            ss = inst.get("screenshot")
            if ss:
                cell += (f"<div class='shotwrap'><a href='{esc(ss)}' target='_blank' "
                         f"rel='noopener'><img class='shot' src='{esc(ss)}' alt='{esc(T('evidence'))}'></a></div>")
            return cell
        inst_rows = "".join(
            f"<tr><td>{j}</td><td><code>{esc(inst.get('url') or '-')}</code></td>"
            f"<td>{rich(inst.get('title', ''))}</td>"
            f"<td>{esc(inst['status'] if inst['status'] not in (None, '') else '-')}</td>"
            f"<td>{_cell(inst)}</td></tr>"
            for j, inst in enumerate(a["instances"], 1))
        cve = ", ".join(a["cve"]) if a["cve"] else "-"
        col = SEV_COLOR[a["severity"]]
        blocks += f"""
        <div class="finding" id="alert-{i}">
          <h3><span class="badge" style="background:{col}">{esc(a['severity'].upper())}</span>
              {esc(finding_id(i))} — {rich(a['name'])}</h3>
          <p><b>Severity:</b> {esc(a['severity'].upper())} &nbsp;·&nbsp;
             <b>CVSS v3.1 ({esc(T('indicative'))}):</b> {esc(cvss_full(a['kind'], a['severity']))}<br>
             <b>{esc(T('Confidence'))}:</b> {esc(a['confidence'])}<br>
             <b>Status:</b> {esc(T('Open'))}</p>
          <p><b>{esc(T('Source/plugin'))}:</b> {esc(', '.join(a['modules']))} (<code>{esc(a['kind'])}</code>)
             &nbsp;·&nbsp; <b>CVE/CWE:</b> {esc(cve)}</p>
          <p><b>{esc(T('Description'))}.</b> {rich(kb['description'])}</p>
          <p><b>{esc(T('Tested instances'))} ({len(a['instances'])}):</b></p>
          <table class="inst"><thead><tr><th>#</th><th>{esc(T('Tested endpoint (evidence)'))}</th>
            <th>{esc(T('Context'))}</th><th>HTTP</th><th>{esc(T('Catatan'))}</th></tr></thead>
            <tbody>{inst_rows}</tbody></table>
          <p><b>{esc(T('Impact'))}.</b> {rich(kb['impact'])}</p>
          <p><b>{esc(T('Severity justification'))}.</b> {rich(kb['severity_basis'])}</p>
          <p><b>{esc(T('Recommendation & sample fix'))}.</b></p><ul>{recs}</ul>
          <p class="ref"><b>{esc(T('References'))}:</b> {esc('; '.join(kb['references']))}</p>
        </div>"""
    if not alerts:
        blocks = "<p>" + esc(T("Tidak ada temuan — semua kontrol yang diuji lolos.")) + "</p>"

    passed = [f for f in findings if f["passed"]]
    passed_rows = "".join(
        f"<tr><td>{rich(f['title'])}</td><td>{esc(f['module'])}</td>"
        f"<td><code>{esc(f.get('url') or '-')}</code></td>"
        f"<td>{esc(f['status'] if f['status'] not in (None, '') else '-')}</td></tr>"
        for f in passed)
    passed_section = (
        f"<h2>{esc(T('Kontrol yang Lolos'))} (PASS: {len(passed)})</h2>"
        "<p>" + esc(T("Pemeriksaan yang diuji dan berperilaku benar (bukan temuan) — bukti cakupan uji.")) + "</p>"
        f"<table><thead><tr><th>{esc(T('Pemeriksaan'))}</th><th>{esc(T('Modul'))}</th>"
        f"<th>{esc(T('Tested endpoint'))}</th><th>HTTP</th></tr></thead><tbody>{passed_rows}</tbody></table>"
    ) if passed else ""

    cve_rows = "".join(
        f"<tr><td><a href='https://nvd.nist.gov/vuln/detail/{esc(c['id'])}' "
        f"target='_blank' rel='noopener'>{esc(c['id'])}</a></td><td>{esc(c['where'])}</td>"
        f"<td><span class='badge' style='background:{SEV_COLOR.get(c['sev'],'#555')}'>{esc(c['sev'].upper())}</span></td></tr>"
        for c in cves) or "<tr><td colspan='3'>" + esc(T("Tidak ada CVE terdeteksi.")) + "</td></tr>"

    page_title = T("Laporan Uji Kapasitas") if cap_mode else T("Laporan Hasil Uji Keamanan")
    tab_title = T("Laporan Uji Kapasitas") if cap_mode else T("Laporan Uji Keamanan")
    meta = report_meta()
    author_rows = (f"<tr><td>{esc(T('Dibuat pada'))}</td><td>{esc(when)}</td></tr>"
                   + (f"<tr><td>{esc(T('Operator'))}</td><td>{esc(meta['line'])}</td></tr>" if meta["line"] else "")
                   + f"<tr><td>{esc(T('Alat'))}</td><td>{esc(KIT_NAME)}</td></tr>")

    tech_html = stack_html(inventory, redacted) if inventory else ""
    cvss_note = f"<p><b>{esc(T('Catatan CVSS'))}.</b> {esc(T(CVSS_NOTE))}</p>"
    appendix_body = ("" if cap_mode else  # no CVSS, tooling or pentest limitations in a capacity report
        f"""<h2>{n_app}. {esc(T('Lampiran'))}</h2>
<div class="note"><p><b>{esc(T('Tooling & acuan'))}.</b> {esc('; '.join(T(x) for x in TOOLS))}. {esc(T(REFERENCE_NOTE))}</p>
{cvss_note}
<p><b>{esc(T('Batasan & pertanggungjawaban'))}.</b> {glossary.italic_html(html.escape(T(LIMITATIONS)))}</p></div>""")
    if cap_mode:
        main_body = f"""{capacity_block}
<h2>2. {esc(T('Technology and Environment'))}</h2>{tech_html}
<h2>3. {esc(T('Temuan Uji Kapasitas'))}</h2>
<table><thead><tr><th>ID</th><th>Alert</th><th>{esc(T('Risk'))}</th><th>CVSS v3.1</th><th>{esc(T('Confidence'))}</th><th>Instance</th></tr></thead>
<tbody>{toc_rows}</tbody></table>
{blocks}
{passed_section}"""
    else:
        main_body = f"""<h2>1. {esc(T('Ringkasan Eksekutif'))}</h2>
<div class="exec">{rich(exec_summary(alerts, counts))}</div>
<div class="cards">{cards}</div>
<p>Total alert: <b>{len(alerts)}</b> · Total CVE: <b>{len(cves)}</b>.</p>
<h2>2. {esc(T('Ruang Lingkup & Metodologi'))}</h2>
<div class="note"><p><b>Target.</b> {esc(tgt_name)} (<code>{esc(tgt_url)}</code>)</p>
<p><b>{esc(T('Modul/teknik'))}.</b> {esc(', '.join(modules) if modules else '-')}</p>
<p><b>{esc(T('Metodologi'))}.</b> {glossary.italic_html(html.escape(T(METHODOLOGY)))}</p></div>
{approach_html(findings)}<h3>{esc(T('Technology and Environment'))}</h3>{tech_html}
<h2>3. {esc(T('Ringkasan Risiko'))}</h2>
<table><thead><tr><th>ID</th><th>Alert</th><th>{esc(T('Risk'))}</th><th>CVSS v3.1</th><th>{esc(T('Confidence'))}</th><th>Instance</th></tr></thead>
<tbody>{toc_rows}</tbody></table>
<h2>4. {esc(T('Rincian Temuan'))}</h2>{blocks}
{passed_section}
<h2>5. {esc(T('Daftar CVE'))}</h2>
<table><thead><tr><th>CVE</th><th>{esc(T('Paket/Lokasi'))}</th><th>Severity</th></tr></thead><tbody>{cve_rows}</tbody></table>"""

    doc = f"""<!doctype html><html lang="{i18n.language()}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(tab_title)}</title>
<style>
 body{{font-family:system-ui,Segoe UI,sans-serif;margin:0;background:#f6f7f9;color:#1b1f24;line-height:1.5}}
 header{{background:#14233b;color:#fff;padding:24px 20px}} h1{{margin:0;font-size:20px}}
 .sub{{opacity:.85;font-size:13px;margin-top:4px}} .sub a{{color:#9ec5ff}}
 main{{max-width:1000px;margin:0 auto;padding:20px}}
 h2{{border-bottom:2px solid #e3e7ec;padding-bottom:6px;margin-top:32px}}
 .note{{background:#fff;border:1px solid #e3e7ec;padding:12px 14px;border-radius:6px;font-size:14px}}
 .cards{{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}}
 .card{{flex:1;min-width:110px;background:#fff;border:1px solid #e3e7ec;border-radius:8px;padding:12px 14px;box-shadow:0 1px 2px rgba(0,0,0,.06)}}
 .card .n{{font-size:26px;font-weight:700}} .card .l{{font-size:11px;letter-spacing:.05em;color:#555}}
 .card.zero{{opacity:.45}}
 .finding{{background:#fff;border-radius:8px;padding:14px 16px;margin:14px 0;box-shadow:0 1px 2px rgba(0,0,0,.06)}}
 .finding h3{{margin:0 0 8px;font-size:16px}} .finding p{{margin:6px 0;font-size:14px}}
 .badge{{color:#fff;font-size:11px;padding:2px 8px;border-radius:10px;margin-right:8px;vertical-align:middle}}
 pre{{background:#0f1b2d;color:#e6edf3;padding:10px 12px;border-radius:6px;overflow:auto;font-size:13px}}
 code{{background:#eef1f5;padding:1px 5px;border-radius:4px;font-size:12px;word-break:break-all}}
 .ref{{color:#555;font-size:12px}} table{{width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.06);margin:8px 0}}
 th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #eceff3;font-size:14px;vertical-align:top}} th{{background:#eef1f5;font-size:12px;text-transform:uppercase}}
 table.inst td{{font-size:13px}} table.inst code{{background:#f3f5f8}}
 .shot{{max-width:280px;max-height:170px;border:1px solid #ccd;border-radius:6px;margin-top:6px;display:block}}
 .shotwrap{{margin-top:4px}}
 .klas{{display:inline-block;background:#b4232a;color:#fff;font-size:11px;font-weight:700;letter-spacing:.08em;padding:3px 10px;border-radius:4px;margin-top:8px}}
 .meta td{{font-size:13px}} .meta td:first-child{{color:#555;width:160px;white-space:nowrap}}
 .exec{{background:#fff;border:1px solid #e3e7ec;padding:14px 16px;border-radius:6px;font-size:14px}}
</style>
<header><h1>{esc(page_title)}</h1>
<div class="sub">{(esc(meta['org']) + ' · ') if meta['org'] else ''}{esc(T('Dibuat'))} {esc(when)}</div>
<div class="klas">{esc(T(CLASSIFICATION))}</div></header>
<main>
<table class="meta"><tbody>
{author_rows}
<tr><td>Target</td><td>{esc(tgt_name)} (<code>{esc(tgt_url)}</code>)</td></tr>
<tr><td>{esc(T('Versi dokumen'))}</td><td>{esc(version or meta['version'] or '1')}</td></tr>
</tbody></table>
{main_body}
{appendix_body}
</main>
</html>"""
    path.write_text(doc, encoding="utf-8")


def write_slides(path, findings, counts, when, cves, full_report="pentest-report.html"):
    """Report variant as a standalone slide deck (inline HTML+CSS+JS, no dependencies).

    Navigate with the left/right arrows or by clicking. Meant for a short stakeholder
    presentation; the full report stays in the html report (full_report).
    """
    def esc(x):
        return html.escape(str(x))

    def rich(x):
        return glossary.italic_html(esc(x))

    alerts = group_alerts([f for f in findings if not f["passed"]])
    tgt_name, tgt_url = read_target()
    meta = report_meta()
    by_html = f"<p class='meta'>{esc(T('Operator'))} {esc(meta['line'])}</p>" if meta["line"] else ""
    total = sum(counts[s] for s in ("critical", "high", "medium", "low", "info"))

    slides = [f"""<section class="slide cover">
      <div class="klas">{esc(T(CLASSIFICATION))}</div>
      <h1>{esc(T('Laporan Hasil Uji Keamanan'))}</h1>
      <p class="tgt">{esc(tgt_name)} <span class="u">{esc(tgt_url)}</span></p>
      <p class="meta">{esc(when)}</p>{by_html}</section>"""]

    cards = "".join(
        f"<div class='scard'>"
        f"<div class='n' style='color:{SEV_COLOR[s]}'>{counts[s]}</div>"
        f"<div class='l'>{sev_label(s)}</div></div>"
        for s in ("critical", "high", "medium", "low", "info"))
    slides.append(f"""<section class="slide"><h2>{esc(T('Ringkasan Risiko'))}</h2>
      <div class="scards">{cards}</div>
      <p class="big">{total} {esc(T('instance temuan'))} · {len(alerts)} alert · {len(cves)} CVE · {counts['passed']} {esc(T('kontrol lolos'))}</p></section>""")

    slides.append(f"""<section class="slide"><h2>{esc(T('Ringkasan Eksekutif'))}</h2>
      <p class="exec">{rich(exec_summary(alerts, counts))}</p></section>""")

    for i, a in enumerate(alerts, 1):
        kb = a["kb"]
        rec1 = rich(kb["recommendation"][0]) if kb.get("recommendation") else ""
        col = SEV_COLOR[a["severity"]]
        shot = next((inst["screenshot"] for inst in a["instances"]
                     if inst.get("screenshot")), "")
        shot_html = (f"<div class='shotwrap'><img class='shot' src='{esc(shot)}' "
                     f"alt='{esc(T('evidence'))}'></div>" if shot else "")
        slides.append(f"""<section class="slide" style="border-top:7px solid {col}">
          <div class="fid">{esc(finding_id(i))} &nbsp;·&nbsp;
            <span class="badge" style="background:{col}">{esc(a['severity'].upper())}</span>
            &nbsp;·&nbsp; CVSS {esc(cvss_score(a['kind'], a['severity']))} &nbsp;·&nbsp;
            {len(a['instances'])} instance</div>
          <h2>{rich(a['name'])}</h2>
          <p><b>{esc(T('Impact'))}.</b> {rich(kb['impact'])}</p>
          <p><b>{esc(T('Rekomendasi utama'))}.</b> {rec1}</p>{shot_html}</section>""")

    slides.append(f"""<section class="slide cover"><h2>{esc(T('Terima kasih'))}</h2>
      <p class="meta">{esc(T('Laporan lengkap'))}: <code>{esc(full_report)}</code>. {esc(T('Dokumen bersifat'))} {esc(T(CLASSIFICATION))}.</p></section>""")

    deck = "".join(slides)
    doc = f"""<!doctype html><html lang="{i18n.language()}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(T('Laporan Uji Keamanan'))} — {esc(T('Presentasi'))}</title>
<style>
 *{{box-sizing:border-box}} body{{margin:0;font-family:system-ui,Segoe UI,sans-serif;background:#0b1626;color:#1b1f24;overflow:hidden}}
 .slide{{display:none;position:fixed;inset:0;padding:6vh 8vw;flex-direction:column;justify-content:center;background:#f6f7f9}}
 .slide.active{{display:flex}}
 .slide.cover{{background:#14233b;color:#fff;align-items:flex-start}}
 .slide.cover h1{{font-size:5vh;margin:.2em 0}} .slide h2{{font-size:4.2vh;margin:.1em 0 .4em}}
 .slide p{{font-size:2.6vh;line-height:1.5;max-width:60ch}} .slide .big{{font-size:3vh;font-weight:600}}
 .klas{{display:inline-block;background:#b4232a;color:#fff;font-size:1.8vh;font-weight:700;letter-spacing:.08em;padding:4px 12px;border-radius:4px}}
 .tgt{{font-size:3vh;font-weight:600}} .tgt .u{{opacity:.7;font-weight:400;font-size:2.2vh}}
 .meta{{opacity:.8}}
 .scards{{display:flex;gap:2vw;margin:3vh 0}}
 .scard{{flex:1;background:#fff;border:1px solid #e3e7ec;border-radius:10px;padding:2.5vh 2vw;text-align:center;box-shadow:0 2px 6px rgba(0,0,0,.08)}}
 .scard .n{{font-size:6vh;font-weight:800}} .scard .l{{font-size:1.6vh;letter-spacing:.05em;color:#555}}
 .badge{{color:#fff;font-size:1.8vh;padding:2px 10px;border-radius:12px}}
 .fid{{font-size:2vh;color:#555;margin-bottom:1vh}} code{{background:#0003;padding:1px 6px;border-radius:4px}}
 #nav{{position:fixed;bottom:2vh;right:3vw;color:#8aa;font-size:1.8vh;z-index:9}}
 #nav button{{background:#ffffff22;color:inherit;border:1px solid #ffffff44;border-radius:6px;padding:4px 10px;cursor:pointer;font-size:1.8vh}}
 .shot{{max-height:34vh;max-width:70vw;border:1px solid #ccd;border-radius:8px;margin-top:2vh}} .shotwrap{{margin-top:1vh}}
</style>
<div id="deck">{deck}</div>
<div id="nav"><button onclick="go(-1)">‹</button> <span id="pg"></span> <button onclick="go(1)">›</button></div>
<script>
 var s=[].slice.call(document.querySelectorAll('.slide')),i=0;
 function show(n){{i=Math.max(0,Math.min(s.length-1,n));s.forEach(function(e,k){{e.classList.toggle('active',k===i)}});document.getElementById('pg').textContent=(i+1)+' / '+s.length}}
 function go(d){{show(i+d)}}
 document.addEventListener('keydown',function(e){{if(e.key==='ArrowRight'||e.key===' ')go(1);if(e.key==='ArrowLeft')go(-1)}});
 document.getElementById('deck').addEventListener('click',function(e){{if(e.target.tagName!=='BUTTON'&&!e.target.closest('a'))go(1)}});
 show(0);
</script></html>"""
    path.write_text(doc, encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(Path(os.environ.get("SAK_PROJECT_DIR") or ".") / "reports"))
    ap.add_argument("--redact", action="store_true", help="mask version numbers of the detected stack and the tools")
    args = ap.parse_args()
    if args.redact:
        os.environ["SAK_REDACT"] = "1"
    d = Path(args.dir)
    d.mkdir(parents=True, exist_ok=True)
    # Include the UTC offset so the report time is unambiguous across regions.
    now = dt.datetime.now().astimezone()
    off = now.strftime("%z")                     # e.g. +0700
    off_fmt = f"UTC{off[:3]}:{off[3:]}" if off else "UTC"
    tzname = now.strftime("%Z")
    when = now.strftime("%Y-%m-%d %H:%M") + f" ({off_fmt}" + (f" {tzname}" if tzname else "") + ")"

    # The capacity test (module "load") is a separate engagement: it never mixes into the pentest report.
    all_findings = collect(d)
    cfg = read_config()
    redacted = STACK.redact_enabled(cfg)
    inv = STACK.collect(d, cfg)
    capacity = CAP.load_capacity(d)
    cap_inv = STACK.collect(d, cfg, capacity, sources=("load", "headers", "webstack"), scanners=False)
    if redacted:    # one pass: the banner versions found by the modules also leave the findings that quote them
        STACK.apply_redaction(STACK.collect(d, cfg, capacity, sources=("load", "headers", "webstack")), all_findings)
        inv, cap_inv = STACK.apply_redaction(inv, []), STACK.apply_redaction(cap_inv, [])
    findings = [f for f in all_findings if f["module"] != "load"]
    load_findings = [f for f in all_findings if f["module"] == "load"]
    counts = summarize(findings)
    # Unique CVEs for the table.
    cves = []
    seen = set()
    for f in findings:
        for c in f["cve"]:
            if c and c.startswith("CVE") and c not in seen:
                seen.add(c)
                cves.append({"id": c, "where": f["title"], "sev": f["severity"]})

    configured = report_meta()["version"]
    ver = doc_version(d, "pentest", findings_digest(findings), configured)
    project_dir = targets_path().parent.parent
    pfx = RFN.prefix(cfg, project_dir)
    report_md, report_html = RFN.place(d, pfx, RFN.PENTEST_REPORT, ver)
    (slides_html,) = RFN.place(d, pfx, RFN.PENTEST_SLIDES, ver, exts=("html",))
    write_md(report_md, findings, counts, when, cves, version=ver, inventory=inv, redacted=redacted)
    write_html(report_html, findings, counts, when, cves, version=ver, inventory=inv, redacted=redacted)
    write_slides(slides_html, findings, counts, when, cves, full_report=report_html.name)

    capacity_files, versions = "", f"pentest {ver}"
    if capacity or load_findings:
        charts = CAP.build_charts(capacity) if capacity else None
        raw = (d / "load.json").read_bytes() if (d / "load.json").exists() else b""
        cap_ver = doc_version(d, "capacity", hashlib.sha256(raw).hexdigest(), configured)
        cap_md, cap_html = RFN.place(d, pfx, RFN.CAPACITY_REPORT, cap_ver)
        if charts:          # after place(): the charts of earlier releases are archived with the old report
            CAP.write_chart_files(d, charts, cap_md.stem)
        write_md(cap_md, load_findings, summarize(load_findings), when, [], capacity, scope="capacity",
                 version=cap_ver, inventory=cap_inv, redacted=redacted)
        write_html(cap_html, load_findings, summarize(load_findings), when, [], capacity, charts,
                   scope="capacity", version=cap_ver, inventory=cap_inv, redacted=redacted)
        capacity_files = f"\nLaporan kapasitas: {cap_html} & {cap_md}"
        versions += f", kapasitas {cap_ver}"
    else:   # no capacity test in this project any more: archive the report of an earlier run
        RFN.retire(d, RFN.CAPACITY_REPORT)

    failed = sum(1 for f in findings if not f["passed"])
    target_name, base_url = read_target()
    form = RF.generate(d, findings, group_alerts([f for f in findings if not f["passed"]]), ver, MODULE_FILES,
                       lambda sev: sev.capitalize(), target_name, base_url, report_meta()["org"], project_dir,
                       targets=cfg, prefix=pfx)
    print(f"Laporan: {report_html} & {report_md} & {slides_html}" + capacity_files)
    if form:
        print(f"Formulir perbaikan: {form[1]} & {form[0]}")
    print(f"Versi dokumen: {versions}")
    needs_action = C.bad(failed) if failed else C.good(failed)
    print(f"Total {len(findings)} item, {needs_action} perlu tindak lanjut, {len(cves)} CVE.")
    # Color a severity only when it has findings; dim the zero ones.
    summary_text = " · ".join(
        C.severity(s, f"{s.capitalize()} {counts[s]}") if counts[s] else C.dim(f"{s.capitalize()} {counts[s]}")
        for s in ("critical", "high", "medium", "low", "info"))
    print(f"  {summary_text}")
    return 0


if __name__ == "__main__":
    main()
