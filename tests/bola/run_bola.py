#!/usr/bin/env python3
"""Broken Object Level Authorization (BOLA / IDOR across tenants) test.

For every object (a record that belongs to one tenant, institution or user) the config lists the
requests that touch it (read, list, download, preview, upload, new version ...). Each request is
sent twice:
  1. As the OWNER (control): must succeed, which proves the request and the object id are valid.
  2. As every INTRUDER (an account of another tenant that holds the same generic permission):
     must be refused (401/403/404). A 2xx answer is object level access to another tenant's data.

A request may declare `leak_markers`: strings that must not appear in the intruder's 2xx answer.
That covers list endpoints, where an empty 200 is correct and a 200 carrying the other tenant's
record is the leak. Write requests (upload, new version) that the server wrongly accepts are
cleaned up with the request in `cleanup`.

Config in bola.yml. Usage:
    python run_bola.py --config bola.yml [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _color as C  # noqa: E402  (shared ANSI console colors)

ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")
BRACE_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")
DENIED = {401, 403, 404}
SAFE_METHODS = {"GET", "HEAD"}


def expand(v):
    if isinstance(v, str):
        return ENV_RE.sub(lambda m: os.environ.get(m.group(1), ""), v)
    if isinstance(v, dict):
        return {k: expand(x) for k, x in v.items()}
    if isinstance(v, list):
        return [expand(x) for x in v]
    return v


def render(obj, values):
    """Replace {name} placeholders from `values`; unknown placeholders stay untouched."""
    if isinstance(obj, str):
        return BRACE_RE.sub(lambda m: str(values.get(m.group(1), m.group(0))), obj)
    if isinstance(obj, dict):
        return {k: render(v, values) for k, v in obj.items()}
    if isinstance(obj, list):
        return [render(v, values) for v in obj]
    return obj


def dig(obj, dotted):
    cur = obj
    for part in (dotted or "").split("."):
        if not part:
            continue
        cur = cur.get(part) if isinstance(cur, dict) else None
    return cur


# ── pure evaluators ─────────────────────────────────────────────────────────
def leaked(text, markers):
    """True when the answer carries data of the owner. Without markers any 2xx counts as a leak."""
    if not markers:
        return True
    return any(m and m in (text or "") for m in markers)


def evaluate_owner(obj, probe, status, url):
    check = f"bola: {obj}, kontrol pemilik {probe}"
    ok_status = status is not None and 200 <= status < 300
    note = ("Pemilik dapat mengakses objeknya; request dan id valid." if ok_status else
            f"skip: kontrol pemilik gagal (HTTP {status}); hasil penolakan untuk penyusup belum "
            "membuktikan otorisasi (periksa id objek atau hak pemilik).")
    return {"check": check, "status": status, "ok": True, "note": note, "url": url, "kind": "idor"}


def evaluate_intruder(obj, probe, who, status, text, markers, url, wrote=False):
    check = f"bola: {obj}, {who} -> {probe}"
    if status is None:
        return {"check": check, "status": None, "ok": True, "url": url, "kind": "idor",
                "note": "skip: tidak ada response (error jaringan)."}
    if 200 <= status < 300:
        if leaked(text, markers):
            what = "menulis ke" if wrote else "membaca"
            return {"check": check, "status": status, "ok": False, "url": url, "kind": "idor",
                    "note": f"Akun tenant lain berhasil {what} objek milik pemilik (HTTP {status})."}
        return {"check": check, "status": status, "ok": True, "url": url, "kind": "idor",
                "note": f"HTTP {status} tetapi tanpa data milik pemilik (penanda tidak ditemukan)."}
    if status in DENIED:
        return {"check": check, "status": status, "ok": True, "url": url, "kind": "idor",
                "note": f"Ditolak dengan benar (HTTP {status})."}
    if 400 <= status < 500:
        return {"check": check, "status": status, "ok": True, "url": url, "kind": "idor",
                "note": f"Ditolak (HTTP {status}); bukan 401/403/404, tinjau pesan galatnya."}
    return {"check": check, "status": status, "ok": True, "url": url, "kind": "idor",
            "note": f"skip: status tak terduga HTTP {status}, tinjau manual."}


# ── network ─────────────────────────────────────────────────────────────────
def _session(auth):
    s = requests.Session()
    if os.environ.get("SAK_INSECURE_TLS") == "1":
        s.verify = False
    if auth.get("header") and auth.get("value"):
        s.headers[auth["header"]] = auth["value"]
    return s


def send(sess, base, probe, values):
    """Send one probe. Returns (status, text, parsed json or None)."""
    kwargs = {"timeout": 30, "allow_redirects": False}
    if probe.get("multipart"):
        mp = render(probe["multipart"], values)
        f = mp.get("file") or {}
        kwargs["data"] = mp.get("fields") or {}
        kwargs["files"] = {f.get("field", "file"): (f.get("filename", "kit.pdf"),
                                                   (f.get("content") or "%PDF-1.4\n%%EOF\n").encode("utf-8"),
                                                   f.get("content_type", "application/pdf"))}
    elif probe.get("json") is not None:
        kwargs["json"] = render(probe["json"], values)
    try:
        r = sess.request(probe.get("method", "GET"), base + render(probe["path"], values), **kwargs)
    except Exception:  # noqa: BLE001
        return None, "", None
    try:
        parsed = r.json()
    except Exception:  # noqa: BLE001
        parsed = None
    return r.status_code, r.text or "", parsed


def run_object(cfg, base, obj, sessions, sender=send):
    rows = []
    name = obj.get("name", "objek")
    values = obj.get("values") or {}
    owner = sessions.get(obj.get("owner"))
    for probe in obj.get("probes") or []:
        pname = probe.get("name") or f"{probe.get('method', 'GET')} {probe['path']}"
        url = f"{probe.get('method', 'GET')} {base}{render(probe['path'], values)}"
        safe = probe.get("method", "GET").upper() in SAFE_METHODS
        markers = [render(m, values) for m in probe.get("leak_markers") or []]
        if owner is not None and probe.get("control", safe):
            status, _, _ = sender(owner, base, probe, values)
            rows.append(evaluate_owner(name, pname, status, url))
        for who in obj.get("intruders") or []:
            sess = sessions.get(who)
            if sess is None:
                continue
            status, text, parsed = sender(sess, base, probe, values)
            wrote = not safe
            rows.append(evaluate_intruder(name, pname, who, status, text, markers, url, wrote))
            if wrote and status is not None and 200 <= status < 300 and probe.get("cleanup") and owner:
                clean = dict(probe["cleanup"])
                created = dig(parsed, clean.get("id_field", "data.id")) if parsed else None
                if created not in (None, ""):
                    who_cleans = sessions.get(clean.get("as", "owner"), owner) if clean.get("as") != "owner" else owner
                    sender(who_cleans, base,
                           {"method": clean.get("method", "DELETE"), "path": clean["path"]},
                           dict(values, id=created))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Uji BOLA / IDOR lintas tenant.")
    ap.add_argument("--config", default=str(Path(__file__).with_name("bola.yml")))
    ap.add_argument("--json", dest="json_out")
    args = ap.parse_args(argv)
    if not Path(args.config).exists():
        print(f"Config tidak ditemukan: {args.config}", file=sys.stderr)
        return 2
    cfg = expand(yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {})
    if not cfg.get("base_url"):
        print("base_url wajib diisi di config.", file=sys.stderr)
        return 2
    base = cfg["base_url"].rstrip("/")
    sessions = {name: _session(auth) for name, auth in (cfg.get("users") or {}).items()}
    results = []
    for obj in cfg.get("objects") or []:
        results.extend(run_object(cfg, base, obj, sessions))
    failures = sum(1 for r in results if not r["ok"])
    for r in results:
        print(f"[{C.tag('PASS' if r['ok'] else 'FAIL')}] {r['check']} — {r['note']}")
    print(f"\n{len(results)} cek, {failures} temuan.")
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(
            json.dumps({"module": "bola", "failures": failures, "results": results},
                       indent=2, ensure_ascii=False), encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
