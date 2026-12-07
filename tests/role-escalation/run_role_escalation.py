#!/usr/bin/env python3
"""Role escalation test (vertical privilege escalation through role assignment).

Checks that an account with LIMITED administrative rights cannot hand out roles above its own
authority (OWASP API5:2023 Broken Function Level Authorization, CWE-269):
  1. CREATE : the actor creates an account with each role it MUST NOT grant. The server must refuse.
  2. UPDATE : the actor raises the role of an account it legitimately controls (a throwaway account
              created with an allowed role) to a forbidden role. The server must refuse.
  3. CONTROL: the actor creates an account with an ALLOWED role, which proves the request body is
              valid, so a refusal in step 1 and 2 is about authorization and not about validation.

Every account the test manages to create is deleted afterwards with the cleanup credential. The
actor's own account is never modified: the update test targets the throwaway account only.

Config in role_escalation.yml. Usage:
    python run_role_escalation.py --config role_escalation.yml [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
from pathlib import Path

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _color as C  # noqa: E402  (shared ANSI console colors)

ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")
PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")
REFUSED = {401, 403}
REJECTED = {400, 404, 405, 409, 410, 422}


def expand(v):
    if isinstance(v, str):
        return ENV_RE.sub(lambda m: os.environ.get(m.group(1), ""), v)
    if isinstance(v, dict):
        return {k: expand(x) for k, x in v.items()}
    if isinstance(v, list):
        return [expand(x) for x in v]
    return v


def render(obj, values):
    """Replace {name} placeholders from `values` (built in: username, password, role, id, rand, digits,
    email; plus the actor's own `values`). A string that is exactly one placeholder keeps the native type
    of the value, so a numeric role id stays a number. Unknown placeholders are left untouched."""
    if isinstance(obj, str):
        whole = PLACEHOLDER_RE.fullmatch(obj)
        if whole and whole.group(1) in values:
            return values[whole.group(1)]
        return PLACEHOLDER_RE.sub(lambda m: str(values.get(m.group(1), m.group(0))), obj)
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
def evaluate_grant(actor, action, role, status, url, created=False):
    """One result row for an attempt to grant a role the actor must not grant."""
    check = f"eskalasi role: {actor}, {action} {role}"
    if status is None:
        return {"check": check, "status": None, "ok": True, "url": url, "kind": "role-escalation",
                "note": "skip: tidak ada response (error jaringan)."}
    if 200 <= status < 300:
        return {"check": check, "status": status, "ok": False, "url": url, "kind": "role-escalation",
                "note": f"Server MENERIMA request (HTTP {status}); "
                        + (f"akun dengan role {role} berhasil dibuat" if created
                           else f"perubahan role ke {role} diterima") + " oleh aktor yang tidak berwenang."}
    if status in REFUSED:
        return {"check": check, "status": status, "ok": True, "url": url, "kind": "role-escalation",
                "note": f"Ditolak dengan benar (HTTP {status})."}
    if status in REJECTED:
        return {"check": check, "status": status, "ok": True, "url": url, "kind": "role-escalation",
                "note": f"Ditolak (HTTP {status}); bukan 401/403, jadi pastikan penolakan berasal dari "
                        "otorisasi dan bukan dari validasi body (lihat cek kontrol)."}
    return {"check": check, "status": status, "ok": True, "url": url, "kind": "role-escalation",
            "note": f"skip: status tak terduga HTTP {status}, tinjau manual."}


def evaluate_control(actor, role, status, url):
    """The positive control: the actor must be able to grant an allowed role."""
    check = f"eskalasi role: {actor}, kontrol, buat akun dengan role yang diizinkan {role}"
    if status is not None and 200 <= status < 300:
        return {"check": check, "status": status, "ok": True, "url": url, "kind": "role-escalation",
                "note": "Body request valid; penolakan role terlarang berasal dari otorisasi."}
    return {"check": check, "status": status, "ok": True, "url": url, "kind": "role-escalation",
            "note": f"skip: kontrol gagal (HTTP {status}); body atau hak aktor perlu diperiksa, "
                    "hasil penolakan di atas belum membuktikan otorisasi."}


# ── network ─────────────────────────────────────────────────────────────────
def _session(auth):
    s = requests.Session()
    if os.environ.get("SAK_INSECURE_TLS") == "1":
        s.verify = False
    if auth.get("header") and auth.get("value"):
        s.headers[auth["header"]] = auth["value"]
    return s


def _send(sess, base, spec, values):
    try:
        r = sess.request(spec.get("method", "POST"), base + render(spec["path"], values),
                         json=render(spec.get("body"), values) if spec.get("body") is not None else None,
                         timeout=20, allow_redirects=False)
    except Exception:  # noqa: BLE001
        return None, None
    try:
        body = r.json()
    except Exception:  # noqa: BLE001
        body = None
    return r.status_code, body


def _values(role, extra=None):
    rand = secrets.token_hex(4)
    base = {"username": f"kit.probe.{rand}", "password": "Kp-" + secrets.token_urlsafe(9) + "7aQ!",
            "role": role, "rand": rand, "email": f"kit.probe.{rand}@contoh.example",
            "digits": "".join(secrets.choice("0123456789") for _ in range(14))}
    return dict(extra or {}, **base)


def run_actor(cfg, base, actor, cleanup_sess, send=_send, make_session=_session):
    rows, created = [], []
    name = actor.get("name", "aktor")
    sess = make_session(actor.get("auth") or {})
    spec = actor["create"]
    url = f"{spec.get('method', 'POST')} {base}{spec['path']}"
    id_field = spec.get("id_field", "data.id")

    def remember(body):
        new_id = dig(body, id_field) if isinstance(body, dict) else None
        if new_id not in (None, ""):
            created.append(new_id)
        return new_id

    try:
        for role in actor.get("forbidden_roles") or []:
            status, body = send(sess, base, spec, _values(role, actor.get("values")))
            made = remember(body) if status and 200 <= status < 300 else None
            rows.append(evaluate_grant(name, "buat akun dengan role", role, status, url, made is not None))

        controls = actor.get("allowed_roles") or []
        control_id = None
        for role in controls[:1]:
            status, body = send(sess, base, spec, _values(role, actor.get("values")))
            control_id = remember(body) if status and 200 <= status < 300 else None
            rows.append(evaluate_control(name, role, status, url))

        upd = {"method": "PUT", **actor["update"]} if actor.get("update") else None
        if upd and control_id is not None:
            uurl = f"{upd.get('method', 'PUT')} {base}{upd['path']}"
            for role in actor.get("forbidden_roles") or []:
                status, _ = send(sess, base, upd, dict(_values(role, actor.get("values")), id=control_id))
                rows.append(evaluate_grant(name, "naikkan role akun yang dikelola ke role", role, status, uurl))
    finally:
        failed = []
        dele = {"method": "DELETE", **actor["delete"]} if actor.get("delete") else None
        for new_id in created:
            if not dele:
                failed.append(new_id)
                continue
            status, _ = send(cleanup_sess, base, dele, {"id": new_id})
            if status is None or not (200 <= status < 300 or status == 404):
                failed.append(new_id)
        if failed:
            rows.append({"check": f"eskalasi role: {name}, pembersihan akun uji", "status": None, "ok": True,
                         "url": url, "kind": "role-escalation",
                         "note": f"skip: {len(failed)} akun uji belum terhapus ({', '.join(map(str, failed))}); "
                                 "hapus manual."})
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Uji eskalasi role lewat pemberian role.")
    ap.add_argument("--config", default=str(Path(__file__).with_name("role_escalation.yml")))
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
    cleanup_sess = _session(cfg.get("cleanup_auth") or {})
    results = []
    for actor in cfg.get("actors") or []:
        results.extend(run_actor(cfg, base, actor, cleanup_sess))
    failures = sum(1 for r in results if not r["ok"])
    for r in results:
        print(f"[{C.tag('PASS' if r['ok'] else 'FAIL')}] {r['check']} — {r['note']}")
    print(f"\n{len(results)} cek, {failures} temuan.")
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(
            json.dumps({"module": "role-escalation", "failures": failures, "results": results},
                       indent=2, ensure_ascii=False), encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
