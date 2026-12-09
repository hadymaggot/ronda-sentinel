"""Technology and environment inventory for the reports.

Reports follow the usual consultancy practice (PTES, NIST SP 800-115, OWASP WSTG fingerprinting and the test
environment of ISO/IEC/IEEE 29119-3): they state which technology was tested and with which tool versions, so a finding
or a capacity figure can be read, compared and repeated.

Three groups, kept apart so the reader knows what is proven and what is only declared:
  * detected  : read from the target by the modules (`headers`, `webstack`, `load`): Server/X-Powered-By/Via banners,
                the negotiated TLS version and HTTP/2 (ALPN).
  * declared  : stated by the system owner: the `stack:` block of targets.yml and `plan.system` of the load test.
  * tools     : versions of the scanners that produced the results, and of the kit itself.

Versions can be masked (`audit.py --redact`, env SAK_REDACT=1 or `report.redact: true` in targets.yml) when the
report leaves the engagement: the version numbers of the detected stack and of the tools are replaced, the component
names stay.
"""
from __future__ import annotations

import json
import os
import re
import socket
import ssl
import sys
from pathlib import Path

VERSION_RE = re.compile(r"\d+(?:\.\d+)+(?:[-+~][\w.]+)?")
MASK = "[x.x.x]"

# Header -> kind of component it announces.
HEADER_KINDS = (("server", "server"), ("x-powered-by", "runtime"), ("via", "proxy"))

# Docker images of the scanners without a version in their output (the tag is what was run).
IMAGES = {"gitleaks": ("Gitleaks", "zricethezav/gitleaks:latest"),
          "testssl": ("testssl.sh", "drwetter/testssl.sh:latest")}


def header_stack(headers) -> dict:
    """The announced stack from response headers: {"server": ..., "runtime": ..., "proxy": ...} (present ones only)."""
    low = {str(k).lower(): v for k, v in dict(headers or {}).items()}
    return {kind: str(low[h]).strip() for h, kind in HEADER_KINDS if low.get(h)}


def probe_tls(url, insecure=False, timeout=10) -> dict:
    """Negotiated TLS version and cipher of an https URL ({} for http or when the handshake fails)."""
    from urllib.parse import urlparse
    parts = urlparse(url)
    if parts.scheme != "https" or not parts.hostname:
        return {}
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=parts.hostname) as tls:
                cipher = tls.cipher()
                return {"tls": tls.version() or "", "cipher": cipher[0] if cipher else ""}
    except (OSError, ssl.SSLError, ValueError):
        return {}


def detect(url, headers, insecure=False) -> dict:
    """Stack announced by one response plus the TLS handshake of the same URL; `url` says which service it is."""
    return {"url": url, **header_stack(headers), **probe_tls(url, insecure)}


def _read(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def kit_version(root: Path | None = None) -> str:
    """Version of the kit from CITATION.cff ("" when unknown)."""
    path = (root or Path(__file__).resolve().parent) / "CITATION.cff"
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("version:"):
                return line.split(":", 1)[1].strip().strip("\"'")
    except OSError:
        pass
    return ""


def target_of(url) -> str:
    """host:port of a URL: the service a detected component belongs to."""
    from urllib.parse import urlparse
    parts = urlparse(str(url or ""))
    return parts.netloc or str(url or "")


def _add(rows, kind, value, source, origin, target=""):
    """Append one row, or merge the source into an identical one found by another module."""
    value = str(value or "").strip()
    if not value:
        return
    for row in rows:
        if (row["kind"], row["value"], row["origin"], row.get("target", "")) == (kind, value, origin, target):
            if source not in row["source"].split(", "):
                row["source"] += f", {source}"
            return
    rows.append({"kind": kind, "value": value, "source": source, "origin": origin, "target": target})


def _add_stack(rows, stack, source):
    target = target_of((stack or {}).get("url"))
    for kind in ("server", "runtime", "proxy"):
        _add(rows, kind, (stack or {}).get(kind), source, "detected", target)
    tls = (stack or {}).get("tls")
    if tls:
        cipher = (stack or {}).get("cipher")
        _add(rows, "tls", f"{tls} ({cipher})" if cipher else tls, source, "detected", target)


def collect(d: Path, cfg: dict | None = None, capacity: dict | None = None,
            sources=("headers", "webstack"), scanners=True) -> dict:
    """The inventory of one reports folder.

    {"detected": [...], "declared": [...], "tools": [{"tool", "version", "source"}]}; every stack row is
    {"kind", "value", "source", "origin"}. `capacity` is the data of load.json when the capacity report is built.
    `sources` are the modules whose detected stack is read (the pentest report leaves out "load" and the capacity
    report adds it); `scanners=False` lists only the kit and Python as tools (a capacity test uses no scanner).
    """
    d = Path(d)
    cfg = cfg or {}
    rows = []
    for name in (f"{m}.json" for m in ("load", "headers", "webstack") if m in sources):
        data = _read(d / name)
        if not isinstance(data, dict):
            continue
        source = name.split(".")[0]
        if source == "load":
            _add_stack(rows, ((data.get("capacity") or {}).get("environment") or {}).get("stack"), source)
            continue
        stack = data.get("stack")
        for item in (stack if isinstance(stack, list) else [stack] if isinstance(stack, dict) else []):
            _add_stack(rows, item, source)
            if item.get("http2") is not None:
                _add(rows, "http2", "yes" if item["http2"] else "no", source, "detected", target_of(item.get("url")))
    declared = (cfg.get("stack") or {}) if isinstance(cfg.get("stack"), dict) else {}
    for label, value in declared.items():
        rows.append({"kind": "custom", "label": str(label), "value": str(value), "source": "targets.yml",
                     "origin": "declared"})
    system = (((capacity or {}).get("capacity") or {}).get("plan") or {}).get("system")
    if system:
        rows.append({"kind": "system", "value": str(system), "source": "plan.system", "origin": "declared"})
    return {"detected": [r for r in rows if r["origin"] == "detected"],
            "declared": [r for r in rows if r["origin"] == "declared"],
            "tools": collect_tools(d, scanners)}


def collect_tools(d: Path, scanners=True) -> list:
    """Scanner versions found in their own output, plus the kit and Python."""
    tools = []
    for name in (() if not scanners else ("zap-baseline.json", "zap-api.json", "zap-full.json")):
        data = _read(d / name)
        if isinstance(data, dict) and data.get("@version"):
            tools.append({"tool": "OWASP ZAP", "version": str(data["@version"]), "source": name})
            break
    data = _read(d / "trivy.json") if scanners else None
    if isinstance(data, dict) and (data.get("Trivy") or {}).get("Version"):
        tools.append({"tool": "Trivy", "version": str(data["Trivy"]["Version"]), "source": "trivy.json"})
    data = _read(d / "semgrep.json") if scanners else None
    if isinstance(data, dict) and data.get("version"):
        tools.append({"tool": "semgrep", "version": str(data["version"]), "source": "semgrep.json"})
    for key, (tool, image) in IMAGES.items():
        fname = "gitleaks.json" if key == "gitleaks" else "testssl.json"
        if scanners and (d / fname).exists():
            tools.append({"tool": tool, "version": f"image {image}", "source": fname})
    kit = kit_version()
    tools.append({"tool": "Security Audit Kit", "version": kit or "-", "source": "CITATION.cff"})
    tools.append({"tool": "Python", "version": ".".join(str(x) for x in sys.version_info[:3]), "source": "runtime"})
    return tools


def redact_enabled(cfg: dict | None = None) -> bool:
    """True when SAK_REDACT is set (by `--redact`) or targets.yml has `report.redact: true`."""
    env = os.environ.get("SAK_REDACT")
    if env is not None:
        return env.strip().lower() not in ("", "0", "false", "no")
    report = (cfg or {}).get("report") or {}
    return bool(report.get("redact")) if isinstance(report, dict) else False


def redact_text(text, versions=()) -> str:
    """`text` with the given version strings (and nothing else) replaced by the mask."""
    out = str(text or "")
    for v in sorted({v for v in versions if v}, key=len, reverse=True):
        out = out.replace(v, MASK)
    return out


def redact_value(value) -> str:
    """A component string with every version number masked: "nginx/1.18.0" -> "nginx/[x.x.x]"."""
    return VERSION_RE.sub(MASK, str(value or ""))


def banner_versions(inventory) -> set:
    """Version strings announced by the target (server, runtime, proxy banners): the ones findings must not repeat."""
    found = set()
    for row in (inventory or {}).get("detected", []):
        if row["kind"] in ("server", "runtime", "proxy"):
            found.update(VERSION_RE.findall(row["value"]))
    return found


def apply_redaction(inventory, findings) -> dict:
    """Mask versions in the inventory and in the findings that quote a banner (modules webstack and headers).

    Returns the masked inventory; `findings` are changed in place. Protocol facts (TLS version, HTTP/2) stay, because
    the conclusions about them depend on it. Dependency CVE tables and third-party scanner text are not touched.
    """
    versions = banner_versions(inventory)
    masked = {"declared": inventory.get("declared", []), "detected": [], "tools": []}
    for row in inventory.get("detected", []):
        masked["detected"].append({**row, "value": redact_value(row["value"])
                                   if row["kind"] in ("server", "runtime", "proxy") else row["value"]})
    for tool in inventory.get("tools", []):
        masked["tools"].append({**tool, "version": MASK})
    for f in findings:
        if f.get("module") in ("webstack", "headers") and versions:
            for key in ("title", "evidence"):
                f[key] = redact_text(f.get(key), versions)
    return masked
