#!/usr/bin/env python3
"""Captcha checks: answer leaks in the challenge, server-side enforcement, attempt limit.

Static analysis of a challenge (GET) checks whether the RESPONSE itself leaks the answer,
so the captcha can be passed without "seeing" the image:
  1. JSON keys named answer/solution/target/expected/x_position/... holding a number;
  2. SVG slider captcha: a `translate(-X,-Y)` offset on the puzzle layer (and
     `translate(X,Y)` on the background) reveals target position X, especially when Y
     equals the `y_position` already sent to the client;
  3. a fixed (non-random) target position across challenges.
The challenge type is detected automatically (slider puzzle, arithmetic question, text image,
proof-of-work such as ALTCHA v1/v2, or a third-party service such as reCAPTCHA, hCaptcha, or
Turnstile); `pages` lists pages to scan for third-party widgets. A proof-of-work challenge is
also checked for a leaked solution (counter, number, derivedKey).
Optional dynamic checks (blocks in captcha.yml):
  4. `enforcement`: each listed endpoint must refuse a request without a captcha token and
     with a forged one, and the refusal must come from the captcha check;
  5. `attempt_limit`: one challenge receives deliberately wrong answers; after
     `max_attempts` failures the challenge must be invalidated;
  6. `solve`: robustness test (OWASP OAT-009). The kit solves the detected type the way a
     bot would: a slider by template matching the piece shape against the background plus a
     generated drag trajectory, an arithmetic question by computing it, a text image by OCR
     (pytesseract + Tesseract), a proof-of-work by brute forcing the counter. For
     proof-of-work the cost per solve is reported, the first accepted payload is replayed at once
     (it must be refused as used; a refusal for expiry is inconclusive), and each tamper case
     changes one challenge parameter (cost, keyPrefix) under the original signature (it must be
     refused);
     `attempt_limit` does not apply to proof-of-work and is skipped. Third-party services are
     never attacked. The hit budget
     (challenges, delay, stop on HTTP 429) comes from the config; a token obtained this way
     is discarded and never used to log in. Images need Pillow and numpy.
Request bodies of `enforcement` are built so that nothing is stored even when the captcha is
not enforced.

Configured in captcha.yml. Usage:
    python run_captcha.py --config captcha.yml [--json out.json]
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
import time
from pathlib import Path

import requests
import yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _color as C  # noqa: E402  (shared console ANSI colors in tests/)

ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")
ANSWER_KEY_RE = re.compile(r"(answer|solution|jawaban|expected|correct|target|gap_?x|x_?pos(ition)?)",
                           re.I)
SAFE_KEY_RE = re.compile(r"(width|height|size|y_?pos|captcha_?key|token|id$|message)", re.I)
TRANSLATE_RE = re.compile(r"translate\(\s*(-?\d+(?:\.\d+)?)\s*[, ]\s*(-?\d+(?:\.\d+)?)\s*\)")


def expand(v):
    if isinstance(v, str):
        return ENV_RE.sub(lambda m: os.environ.get(m.group(1), ""), v)
    if isinstance(v, dict):
        return {k: expand(x) for k, x in v.items()}
    if isinstance(v, list):
        return [expand(x) for x in v]
    return v


def walk(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else str(k)
            yield p, str(k), v
            yield from walk(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            yield from walk(v, f"{path}[{i}]")


def find_answer_keys(data):
    """[(path, value)] for keys that look like answers and hold a number."""
    out = []
    for path, key, val in walk(data):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            continue
        if ANSWER_KEY_RE.search(key) and not SAFE_KEY_RE.search(key):
            out.append((path, val))
    return out


def decode_svg_layers(data):
    """{path: svg_text} for base64 / data-URI / raw strings containing SVG."""
    layers = {}
    for path, _key, val in walk(data):
        if not isinstance(val, str) or len(val) < 40:
            continue
        txt = None
        s = val.split(",", 1)[1] if val.startswith("data:") and "," in val else val
        if "<svg" in s:
            txt = s
        else:
            try:
                dec = base64.b64decode(s, validate=False).decode("utf-8", "ignore")
                if "<svg" in dec:
                    txt = dec
            except (binascii.Error, ValueError):
                txt = None
        if txt:
            layers[path] = txt
    return layers


def translates(svg_text):
    return [(float(x), float(y)) for x, y in TRANSLATE_RE.findall(svg_text or "")]


def find_translate_leak(layers, data):
    """Find a translate(-X,-Y) on one layer paired with translate(X,Y) on another
    (or Y equal to a numeric value in the response, e.g. y_position). Returns candidates."""
    numbers = {float(v) for _p, _k, v in walk(data)
               if isinstance(v, (int, float)) and not isinstance(v, bool)}
    img_w = next((float(v) for _p, k, v in walk(data)
                  if re.search(r"image_?width|^width$", k, re.I) and isinstance(v, (int, float))),
                 None)
    pos = {p: translates(t) for p, t in layers.items()}
    found = []
    for p_neg, lst in pos.items():
        for x, y in lst:
            if x >= 0 or y > 0:                       # puzzle layer candidates have a negative offset
                continue
            cx, cy = -x, -y
            if cx <= 0 or (img_w and cx > img_w):
                continue
            counter = [q for q, other in pos.items() if q != p_neg and (cx, cy) in other]
            y_matches = cy in numbers
            if counter or y_matches:
                found.append({"x": cx, "y": cy, "layer": p_neg, "mirror": counter,
                              "y_position": y_matches})
    return found


def analyze_challenge(data):
    """Result rows for one challenge (pure)."""
    rows = []
    if isinstance(data, str):
        found = detect_third_party(data)
        return [{"check": "jenis captcha pada endpoint", "status": 200, "ok": True, "url": "",
                 "kind": "captcha-answer-leak",
                 "note": ("Endpoint mengembalikan halaman, bukan tantangan JSON"
                          + (f"; layanan pihak ketiga terdeteksi: {', '.join(found)}." if found else "."))}]
    if pow_version(data):
        # The secret is the counter (v2) or number (v1); keyPrefix and signatures are public by design.
        leaked = [(p, v) for p, k, v in walk(data)
                  if k.lower() in ("counter", "number", "solution", "derivedkey")]
        base = {"check": "kunci jawaban di response", "status": 200, "url": "", "kind": "captcha-answer-leak"}
        if leaked:
            return [{**base, "ok": False,
                     "note": "Tantangan proof-of-work memuat jawabannya: "
                             + ", ".join(f"{p}={v}" for p, v in leaked[:5]) + "."}]
        return [{**base, "ok": True,
                 "note": f"Tantangan {TYPE_LABEL['pow']} v{pow_version(data)}: counter rahasia tidak "
                         "dikirim; keyPrefix dan tanda tangan memang publik menurut rancangannya."}]
    keys = find_answer_keys(data)
    if keys:
        rows.append({"check": "kunci jawaban di response", "status": 200, "ok": False,
                     "note": "Response memuat kunci yang tampak seperti jawaban: "
                             + ", ".join(f"{p}={v}" for p, v in keys[:5]) + ".",
                     "url": "", "kind": "captcha-answer-leak"})
    else:
        rows.append({"check": "kunci jawaban di response", "status": 200, "ok": True,
                     "note": "Tidak ada kunci jawaban eksplisit di response.", "url": "",
                     "kind": "captcha-answer-leak"})

    layers = decode_svg_layers(data)
    leaks = find_translate_leak(layers, data)
    if leaks:
        l = leaks[0]
        mirror = (f" dan translate({l['x']:g},{l['y']:g}) pada {', '.join(l['mirror'])}"
                  if l["mirror"] else "")
        ypos = f"; Y={l['y']:g} sama dengan y_position yang dikirim" if l["y_position"] else ""
        rows.append({"check": "SVG expose posisi target", "status": 200, "ok": False,
                     "note": f"Offset translate(-{l['x']:g},-{l['y']:g}) pada lapisan "
                             f"'{l['layer']}'{mirror}{ypos} — posisi target X={l['x']:g} dapat "
                             "dibaca langsung dari SVG tanpa melihat gambar.",
                     "url": "", "kind": "captcha-answer-leak", "x": l["x"]})
    else:
        rows.append({"check": "SVG expose posisi target", "status": 200, "ok": True,
                     "note": f"Tidak ditemukan offset yang expose posisi pada "
                             f"{len(layers)} lapisan SVG." if layers else
                             "Tidak ada lapisan SVG untuk dianalisis.",
                     "url": "", "kind": "captcha-answer-leak"})
    return rows


def evaluate_randomness(xs):
    """xs: leaked target positions from several challenges."""
    if len(xs) < 2:
        return None
    if len(set(xs)) == 1:
        return {"check": "posisi target tetap antar tantangan", "status": 200, "ok": False,
                "note": f"Posisi target identik ({xs[0]:g}) pada {len(xs)} tantangan berturut — "
                        "tidak acak.", "url": "", "kind": "captcha-answer-leak"}
    return {"check": "posisi target tetap antar tantangan", "status": 200, "ok": True,
            "note": f"Posisi target bervariasi antar tantangan ({', '.join(f'{x:g}' for x in xs)}).",
            "url": "", "kind": "captcha-answer-leak"}


def dig(obj, path):
    cur = obj
    for part in (path or "").split("."):
        if part:
            cur = cur.get(part) if isinstance(cur, dict) else None
    return cur


def fill(value, mapping):
    """Replace {name} placeholders in strings of a nested body; a lone placeholder keeps its type."""
    if isinstance(value, str):
        whole = re.fullmatch(r"\{([a-z_]+)\}", value)
        if whole and whole.group(1) in mapping:
            return mapping[whole.group(1)]
        return re.sub(r"\{([a-z_]+)\}", lambda m: str(mapping.get(m.group(1), m.group(0))), value)
    if isinstance(value, dict):
        return {k: fill(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [fill(v, mapping) for v in value]
    return value


def _body_text(resp):
    try:
        return resp.text or ""
    except Exception:  # noqa: BLE001
        return ""


# ---- server-side enforcement ----

def evaluate_enforcement(name, variant, status, body, cfg):
    """Row for one request sent without a valid captcha token (pure).

    Passed when the status is a refusal AND the refusal mentions the captcha, so a request
    refused only because another field is invalid does not count as enforcement."""
    reject = set(cfg.get("reject_statuses") or [400, 403, 409, 410, 422])
    field = cfg.get("token_field", "captcha_token")
    regex = cfg.get("reject_regex") or rf"captcha|{re.escape(field)}"
    base = {"check": f"captcha ditegakkan: {name} ({variant})", "status": status,
            "kind": "captcha-not-enforced"}
    if status == 429:
        return {**base, "ok": True, "skipped": True,
                "note": "skip: HTTP 429 (rate limit) sebelum captcha diperiksa, juga setelah menunggu "
                        "jendela rate limit; ulangi setelah jeda."}
    if status is None or status < 0:
        return {**base, "ok": True, "skipped": True, "note": "skip: request gagal terkirim."}
    mentions = re.search(regex, body or "", re.I) is not None
    if status in reject and mentions:
        return {**base, "ok": True, "note": f"Ditolak HTTP {status} oleh pemeriksaan captcha."}
    why = (f"request diproses (HTTP {status})" if 200 <= status < 300 else
           f"HTTP {status} tanpa menyebut captcha: pemeriksaan lain berjalan lebih dulu atau captcha "
           "tidak diwajibkan")
    return {**base, "ok": False,
            "note": f"Request tanpa token captcha yang sah tidak ditolak oleh captcha: {why}."}


def send_with_rate_limit_retry(s, method, url, body, headers, block, sleep):
    """Send one request; on HTTP 429 wait (Retry-After, capped) and retry.

    A rate limiter that answers first must not hide whether the captcha is enforced, so the
    check is repeated after the limiter window instead of being skipped. Config (in the block):
    rate_limit_retries (default 2), rate_limit_wait_seconds when no Retry-After (default 61),
    max_rate_limit_wait_seconds (default 120)."""
    retries = int(block.get("rate_limit_retries", 2))
    fallback = float(block.get("rate_limit_wait_seconds", 61))
    cap = float(block.get("max_rate_limit_wait_seconds", 120))
    # A missing Retry-After falls back to one full limiter window (per-minute limits).
    for attempt in range(retries + 1):
        try:
            r = s.request(method, url, json=body, headers=headers, timeout=20)
        except requests.RequestException:
            return -1, ""
        if r.status_code != 429 or attempt == retries:
            return r.status_code, _body_text(r)
        sleep(retry_after(r, default=fallback, cap=cap) + 1)
    return -1, ""  # not reached


def run_enforcement(cfg, base_url, sess_factory, sleep=lambda s: None):
    enf = cfg.get("enforcement") or {}
    field = enf.get("token_field", "captcha_token")
    forged = enf.get("forged_token", "sak-forged-captcha-token")
    rows = []
    for ep in enf.get("endpoints") or []:
        for variant, token in (("tanpa token", None), ("token palsu", forged)):
            s = sess_factory()
            headers = prepare_session(s, enf, base_url)
            body = dict(ep.get("body") or {})
            body.pop(field, None)
            if token is not None:
                body[field] = token
            url = base_url + ep["path"]
            status, text = send_with_rate_limit_retry(s, ep.get("method", "POST"), url, body,
                                                      headers, enf, sleep)
            row = evaluate_enforcement(ep.get("name", ep["path"]), variant, status, text, enf)
            row["url"] = f"{ep.get('method', 'POST')} {url}"
            rows.append(row)
            sleep(float(enf.get("delay_seconds", 0)))
    return rows


def prepare_session(s, block, base_url):
    """Optional Laravel Sanctum handshake: CSRF cookie + Origin, returns extra headers."""
    san = block.get("sanctum") or {}
    if not san.get("enabled"):
        return {}
    origin = san.get("origin") or base_url
    headers = {"Origin": origin, "Referer": origin.rstrip("/") + "/", "Accept": "application/json"}
    try:
        s.get(base_url + san.get("csrf_path", "/sanctum/csrf-cookie"), headers=headers, timeout=20)
    except requests.RequestException:
        return headers
    from urllib.parse import unquote
    token = s.cookies.get("XSRF-TOKEN")
    if token:
        headers["X-XSRF-TOKEN"] = unquote(token)
    return headers


# ---- captcha type detection ----

THIRD_PARTY = (
    ("reCAPTCHA", re.compile(r"google\.com/recaptcha|recaptcha\.net|g-recaptcha|grecaptcha", re.I)),
    ("hCaptcha", re.compile(r"hcaptcha\.com|h-captcha", re.I)),
    ("Cloudflare Turnstile", re.compile(r"challenges\.cloudflare\.com/turnstile|cf-turnstile", re.I)),
    ("Friendly Captcha", re.compile(r"friendlycaptcha|frc-captcha", re.I)),
    ("GeeTest", re.compile(r"geetest", re.I)),
    ("ALTCHA", re.compile(r"altcha", re.I)),
    ("AWS WAF CAPTCHA", re.compile(r"awswaf|captcha\.awswaf", re.I)),
)
IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF")
PIECE_KEY_RE = re.compile(r"piece|puzzle|block|slider|jigsaw|tile|potongan", re.I)
KEY_FIELD_RE = re.compile(r"^(captcha_?key|captcha_?id|captcha_?token|key|uuid|challenge_?id|id|token)$", re.I)
Y_FIELD_RE = re.compile(r"^(y|y_?pos(ition)?|top|offset_?y)$", re.I)
QUESTION_KEY_RE = re.compile(r"question|soal|challenge|expression|prompt|text|label|math", re.I)
MATH_RE = re.compile(r"(-?\d{1,6})\s*([+\-*/x×÷:])\s*(-?\d{1,6})(?:\s*([+\-*/x×÷:])\s*(-?\d{1,6}))?\s*(?:=\s*)?\??")
TYPE_LABEL = {"slider": "slider puzzle", "math": "soal aritmetika", "text-image": "gambar teks (OCR)",
              "pow": "proof-of-work (ALTCHA)"}


def detect_third_party(text):
    """Names of third-party captcha services referenced in a page or response."""
    return [name for name, rx in THIRD_PARTY if rx.search(text or "")]


def _image_layer(value):
    """True when a string holds an image: data URI, base64 PNG/JPEG/GIF/WebP, or SVG."""
    if not isinstance(value, str) or len(value) < 40:
        return False
    if value.startswith("data:image/"):
        return True
    if "<svg" in value[:400]:
        return True
    try:
        head = base64.b64decode(value[:64] + "=" * (-len(value[:64]) % 4), validate=False)
    except (binascii.Error, ValueError):
        return False
    return head.startswith(IMAGE_MAGIC) or b"<svg" in head or b"<?xml" in head


def _image_size(value):
    try:
        img, _ = _layer_image(value)
        return img.width * img.height if img is not None else 0
    except Exception:  # noqa: BLE001 - size is only a tie breaker
        return 0


def evaluate_math(text):
    """Integer result of a simple arithmetic question such as '7 + 5 = ?' (no eval)."""
    text = text or ""
    m = MATH_RE.search(text)
    if not m:
        return None
    # "2026-12" or "A1-B2" are not questions: require "=" / "?" or spaced operators.
    if not re.search(r"[=?]", text) and not re.search(r"\d\s+[+\-*/x×÷:]\s+-?\d", m.group(0)):
        return None
    ops = {"+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b,
           "x": lambda a, b: a * b, "×": lambda a, b: a * b,
           "/": lambda a, b: a // b if b else None, "÷": lambda a, b: a // b if b else None,
           ":": lambda a, b: a // b if b else None}
    a, op1, b, op2, c = m.groups()
    val = ops[op1](int(a), int(b))
    if op2 and val is not None:
        # Respect precedence for the common "a + b * c" form.
        if op2 in "*x×/÷:" and op1 in "+-":
            right = ops[op2](int(b), int(c))
            val = None if right is None else ops[op1](int(a), right)
        else:
            val = ops[op2](val, int(c))
    return val


def detect_type(data, hints=None):
    """Classify a challenge response and locate its fields (pure).

    Returns {"type": slider|math|text-image|pow|third-party|unknown, "key": path, "background": path,
    "piece": path, "y": path, "question": path, "service": [...]}. Paths given in `hints`
    (the solve block: key_path, background_path, ...) win over detection."""
    hints = hints or {}
    out = {"type": "unknown"}
    version = pow_version(data)
    if version:
        out.update(type="pow", pow_version=version)
        return out
    flat = list(walk(data))
    images = [(p, v) for p, _k, v in flat if _image_layer(v)]
    out["key"] = hints.get("key_path") or next(
        (p for p, k, v in flat if KEY_FIELD_RE.match(k) and isinstance(v, (str, int))
         and not _image_layer(v)), None)
    out["y"] = hints.get("y_path") or next(
        (p for p, k, v in flat if Y_FIELD_RE.match(k) and isinstance(v, (int, float))
         and not isinstance(v, bool)), None)
    if hints.get("background_path") and hints.get("piece_path"):
        out.update(type="slider", background=hints["background_path"], piece=hints["piece_path"])
        return out
    if len(images) >= 2:
        piece = next((p for p, _v in images if PIECE_KEY_RE.search(p.rsplit(".", 1)[-1])), None)
        if piece is None:
            piece = min(images, key=lambda pv: _image_size(pv[1]))[0]
        background = max((pv for pv in images if pv[0] != piece), key=lambda pv: _image_size(pv[1]))[0]
        out.update(type="slider", background=background, piece=piece)
        return out
    question = hints.get("question_path") or next(
        (p for p, k, v in flat if isinstance(v, str) and len(v) < 200 and QUESTION_KEY_RE.search(k)
         and evaluate_math(v) is not None), None)
    if question:
        out.update(type="math", question=question)
        return out
    if len(images) == 1:
        out.update(type="text-image", image=images[0][0])
        return out
    services = detect_third_party(json.dumps(data) if not isinstance(data, str) else data)
    if services:
        out.update(type="third-party", service=services)
    return out


def ocr_text(img):
    """Text read from a captcha image with Tesseract; None when OCR is not installed."""
    try:
        import pytesseract
        from PIL import ImageFilter, ImageOps
    except ImportError:
        return None
    gray = ImageOps.autocontrast(img.convert("L")).filter(ImageFilter.MedianFilter(3))
    gray = gray.resize((gray.width * 2, gray.height * 2))
    try:
        txt = pytesseract.image_to_string(
            gray, config="--psm 7 -c tessedit_char_whitelist=ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789+-=x?")
    except Exception:  # noqa: BLE001 - Tesseract binary missing
        return None
    return re.sub(r"\s+", "", txt or "")


# ---- solve: robustness against an automated solver ----

def _layer_image(value):
    """PIL image embedded in a captcha layer: an SVG with a base64 <image>, a data URI, or raw
    base64 image bytes. Returns (image, svg_text)."""
    from PIL import Image
    import io
    raw = value.split(",", 1)[1] if value.startswith("data:") and "," in value else value
    if "<svg" in raw[:400]:
        data = raw.encode()
    else:
        try:
            data = base64.b64decode(raw, validate=False)
        except (binascii.Error, ValueError):
            data = raw.encode()
    text = data.decode("utf-8", "ignore") if b"<svg" in data[:2000] else ""
    if text:
        m = re.search(r'href="data:image/[a-z+]+;base64,([^"]+)"', text)
        img = Image.open(io.BytesIO(base64.b64decode(m.group(1)))) if m else None
        return img, text
    return Image.open(io.BytesIO(data)), ""


def piece_mask(piece_img, piece_svg, size):
    """Boolean mask of the puzzle shape: the image alpha when it is transparent, else the
    first M/L polygon path of the SVG, else the full square."""
    import numpy as np
    from PIL import Image, ImageDraw
    if piece_img is not None and piece_img.mode in ("RGBA", "LA", "P"):
        alpha = np.asarray(piece_img.convert("RGBA").resize((size, size)))[:, :, 3]
        if (alpha < 128).mean() > 0.05:
            return alpha >= 128
    m = re.search(r'<path[^>]*\sd="([^"]+)"', piece_svg or "")
    vb = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', piece_svg or "")
    if m and re.fullmatch(r"[\sMLZ\d.,-]+", m.group(1)):
        nums = [float(n) for n in re.findall(r"-?\d+(?:\.\d+)?", m.group(1))]
        scale = size / float(vb.group(1)) if vb else 1.0
        pts = [(nums[i] * scale, nums[i + 1] * scale) for i in range(0, len(nums) - 1, 2)]
        canvas = Image.new("L", (size, size), 0)
        ImageDraw.Draw(canvas).polygon(pts, fill=255)
        return np.asarray(canvas) >= 128
    return np.ones((size, size), dtype=bool)


def locate_gap(background, mask, y=None):
    """Left x of the gap: the window whose masked pixels are darkest and flattest (a cut-out is
    usually a shaded, uniform area). `background` is a 2-D grayscale array in answer units."""
    import numpy as np
    h, w = mask.shape
    bg = background.astype(float)
    rows = [int(round(y))] if y is not None else range(0, bg.shape[0] - h + 1)
    best = (float("inf"), 0, 0)
    for top in rows:
        top = max(0, min(top, bg.shape[0] - h))
        for x in range(0, bg.shape[1] - w + 1):
            inside = bg[top:top + h, x:x + w][mask]
            score = inside.mean() + 0.5 * inside.std()
            if score < best[0]:
                best = (score, x, top)
    return best[1], best[2]


def human_trajectory(x, rng=None, points=24):
    """Drag samples from 0 to `x`: ease-in-out progress, vertical wobble, 0.6 to 1.6 s."""
    import random
    rng = rng or random.Random()
    duration = rng.uniform(600, 1600)
    out, t = [], 0.0
    for i in range(points):
        p = i / (points - 1)
        ease = p * p * (3 - 2 * p)
        t = duration * p
        px = 0.0 if i == 0 else (x if i == points - 1 else x * ease + rng.uniform(-0.8, 0.8))
        out.append({"t": round(t), "x": round(px, 1), "y": round(rng.uniform(-2.5, 2.5), 1)})
    return out


def solve_slider(data, sv, det=None):
    """(x, y) guessed for one slider challenge."""
    import numpy as np
    det = det or detect_type(data, sv)
    bg_img, _ = _layer_image(dig(data, det["background"]))
    piece_img, piece_svg = _layer_image(dig(data, det["piece"]))
    width = int(dig(data, sv.get("width_path", "image_width")) or bg_img.width)
    height = int(dig(data, sv.get("height_path", "image_height")) or bg_img.height)
    size = int(dig(data, sv.get("piece_size_path", "piece_size")) or (piece_img.width if piece_img else 50))
    y = dig(data, det["y"]) if det.get("y") else None
    gray = np.asarray(bg_img.convert("L").resize((width, height)))
    mask = piece_mask(piece_img, piece_svg, size)
    x, top = locate_gap(gray, mask, y)
    return x + float(sv.get("x_offset", 0)), top


solve_challenge = solve_slider   # backward-compatible name


# ---- proof-of-work (ALTCHA v1 and v2) ----
# A PoW captcha does not tell humans from bots: every client, scripted or not, pays CPU time per
# challenge. A solver passing is therefore expected; what is tested is the cost per challenge,
# that a solved payload cannot be replayed, and that the server does not trust tampered
# challenge parameters (e.g. a lower cost) without its own signature.

def pow_version(data):
    """2 for ALTCHA v2 ({parameters: {algorithm, nonce, salt, keyPrefix, ...}, signature}),
    1 for ALTCHA v1 ({algorithm, challenge, salt, signature, maxnumber}), else None (pure)."""
    if not isinstance(data, dict):
        return None
    params = data.get("parameters")
    if (isinstance(params, dict) and "signature" in data
            and {"algorithm", "nonce", "salt", "keyPrefix"} <= set(params)):
        return 2
    if {"algorithm", "challenge", "salt", "signature"} <= set(data):
        return 1
    return None


def _pow_hash(algorithm):
    """hashlib name for 'SHA-256' or 'PBKDF2/SHA-256', else None."""
    name = algorithm.split("/", 1)[1] if algorithm.upper().startswith("PBKDF2/") else algorithm
    name = name.replace("-", "").lower()
    return name if name in ("sha1", "sha256", "sha384", "sha512") else None


def pow_derive(params, counter):
    """Derived key for one counter of an ALTCHA v2 challenge; None for an unsupported algorithm
    (Scrypt, Argon2id). Password = nonce bytes + counter as uint32 big-endian."""
    import hashlib
    import struct
    algorithm = str(params.get("algorithm", ""))
    hname = _pow_hash(algorithm)
    if hname is None:
        return None
    salt = bytes.fromhex(params["salt"])
    password = bytes.fromhex(params["nonce"]) + struct.pack(">I", counter)
    cost = int(params.get("cost", 1))
    length = int(params.get("keyLength", 32))
    if algorithm.upper().startswith("PBKDF2/"):
        return hashlib.pbkdf2_hmac(hname, password, salt, cost, length)
    key = salt + password
    for _ in range(max(1, cost)):
        key = hashlib.new(hname, key).digest()
    return key[:length]


def _pow_search(params, prefix, max_counter, timeout, clock):
    """First counter whose derived key starts with `prefix`: (counter, key hex) or None."""
    start = clock()
    for counter in range(max_counter):
        key = pow_derive(params, counter).hex()
        if key.startswith(prefix):
            return counter, key
        if counter % 64 == 0 and clock() - start > timeout:
            break
    return None


def solve_pow(data, max_counter=10_000_000, timeout=120.0, clock=time.monotonic):
    """Solve one ALTCHA challenge the way the browser widget does.

    Returns {"payload": base64 JSON, "iterations": n, "seconds": s}, or {"reason": text} when
    the algorithm is unsupported or no answer is found within the limits."""
    version = pow_version(data)
    start = clock()
    if version == 2:
        params = data["parameters"]
        if pow_derive(params, 0) is None:
            return {"reason": f"algoritme {params.get('algorithm')} belum didukung solver kit"}
        found = _pow_search(params, str(params["keyPrefix"]).lower(), max_counter, timeout, clock)
        if found is None:
            return {"reason": "solusi tidak ditemukan dalam batas waktu"}
        counter, key = found
        seconds = clock() - start
        payload = {"challenge": data,
                   "solution": {"counter": counter, "derivedKey": key, "time": round(seconds * 1000, 1)}}
        return {"payload": _b64json(payload), "iterations": counter + 1, "seconds": seconds,
                "counter": counter, "derived_key": key}
    if version == 1:
        import hashlib
        hname = _pow_hash(str(data["algorithm"]))
        if hname is None:
            return {"reason": f"algoritme {data.get('algorithm')} belum didukung solver kit"}
        limit = min(int(data.get("maxnumber") or data.get("maxNumber") or max_counter), max_counter)
        target, salt = str(data["challenge"]).lower(), str(data["salt"])
        for number in range(limit + 1):
            if hashlib.new(hname, (salt + str(number)).encode()).hexdigest() == target:
                seconds = clock() - start
                payload = {"algorithm": data["algorithm"], "challenge": data["challenge"],
                           "number": number, "salt": salt, "signature": data["signature"],
                           "took": round(seconds * 1000)}
                return {"payload": _b64json(payload), "iterations": number + 1, "seconds": seconds}
            if number % 4096 == 0 and clock() - start > timeout:
                break
        return {"reason": "solusi tidak ditemukan dalam batas waktu"}
    return {"reason": "bukan tantangan proof-of-work yang dikenali"}


TAMPER_CASES = ("cost", "key_prefix")


def tamper_pow(data, field, cost=1, max_counter=10_000_000, timeout=120.0, clock=time.monotonic, max_prefix=6):
    """Payload of an ALTCHA v2 challenge with ONE parameter changed by the client, sent with the
    original signature (and keySignature), so a refusal shows that this parameter is bound to it.

      cost        the cost is lowered and a counter is searched that matches the ORIGINAL keyPrefix
                  at the lowered cost, as an attacker would do; only for a keyPrefix of at most
                  `max_prefix` hex characters (a long prefix, e.g. half the key in counter mode, can
                  not be matched without changing it, which would test two parameters at once)
      key_prefix  only keyPrefix is replaced by the prefix of counter 0's key at the original cost

    Returns {"payload": ...} or {"reason": text}."""
    if pow_version(data) != 2:
        return {"reason": "hanya didukung untuk tantangan ALTCHA v2"}
    params = dict(data["parameters"])
    if pow_derive(params, 0) is None:
        return {"reason": f"algoritme {params.get('algorithm')} belum didukung solver kit"}
    prefix = str(params["keyPrefix"]).lower()
    if field == "cost":
        if int(params.get("cost", 1)) <= cost:
            return {"reason": f"cost tantangan sudah {params.get('cost')}, tidak dapat diturunkan"}
        if len(prefix) > max_prefix:
            return {"reason": f"keyPrefix {len(prefix)} karakter heksadesimal tidak dapat dicocokkan pada cost "
                              "yang diturunkan tanpa ikut diubah; keterikatan parameter diuji pada kasus key_prefix"}
        params["cost"] = cost
        found = _pow_search(params, prefix, max_counter, timeout, clock)
        if found is None:
            return {"reason": "solusi untuk cost yang diturunkan tidak ditemukan dalam batas waktu"}
        counter, key = found
    elif field == "key_prefix":
        counter, key = 0, pow_derive(params, 0).hex()
        if key.startswith(prefix):
            counter, key = 1, pow_derive(params, 1).hex()
        params["keyPrefix"] = key[:len(prefix)]
    else:
        return {"reason": f"kasus tamper tidak dikenal: {field}"}
    forged = {**data, "parameters": params}
    return {"payload": _b64json({"challenge": forged, "solution": {"counter": counter, "derivedKey": key}})}


def _b64json(obj):
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()


def _accepted(resp, success_regex, fail_regex):
    text = _body_text(resp)
    return (200 <= resp.status_code < 300 and bool(re.search(success_regex, text))
            and not re.search(fail_regex, text))


USED_REGEX = r"already used|sudah dipakai|sudah digunakan|replay|reused|bereits verwendet"
EXPIRED_REGEX = r"expired|kedaluwarsa|kadaluarsa|kadaluwarsa|abgelaufen"


def run_solve_pow(cfg, base_url, sess, first, sleep=lambda s: None, clock=time.monotonic):
    """Solver, replay, and tamper checks for a proof-of-work captcha. `first` is the challenge
    already fetched by run_solve. The replay is sent right after the first accepted payload, so
    a short challenge lifetime cannot pass for replay protection."""
    sv = cfg.get("solve") if isinstance(cfg.get("solve"), dict) else {}
    ep = sv.get("verify") or {"method": "POST", "path": "/api/captcha/verify"}
    ctx = {"sess": sess, "method": ep.get("method", "POST"), "url": base_url + ep["path"],
           "template": sv.get("body") or {"payload": "{payload}"},
           "success": sv.get("success_regex") or r'"verified"\s*:\s*true|"success"\s*:\s*true|captcha_token',
           "fail": sv.get("fail_regex") or r'"verified"\s*:\s*false|"success"\s*:\s*false',
           "used": sv.get("replay_used_regex") or USED_REGEX,
           "expired": sv.get("expired_regex") or EXPIRED_REGEX,
           "sleep": sleep, "clock": clock}
    ctx["where"] = f"{ctx['method']} {ctx['url']}"
    budget = int(sv.get("max_challenges", 3))
    delay = float(sv.get("delay_seconds", 7))
    limits = {"max_counter": int(sv.get("pow_max_counter", 10_000_000)),
              "timeout": float(sv.get("pow_timeout_seconds", 120))}
    base = {"check": "ketangguhan captcha terhadap solver otomatis", "kind": "captcha-solvable"}
    label = TYPE_LABEL["pow"]

    solved = tried = 0
    costs, replay_row, stopped, data = [], None, "", first
    for i in range(budget):
        if i:
            try:
                data, _ = fetch(cfg, sess, sleep)
            except RuntimeError as exc:
                stopped = str(exc)
                break
        res = solve_pow(data, **limits)
        if "payload" not in res:
            return [{**base, "status": None, "ok": True, "skipped": True, "url": ctx["where"],
                     "note": f"skip: jenis captcha terdeteksi {label}; {res['reason']}."}]
        costs.append(res)
        try:
            r = _pow_send(ctx, res["payload"])
        except requests.RequestException as exc:
            stopped = f"request gagal: {exc}"
            break
        if r.status_code == 429:
            stopped = "HTTP 429 (batas laju), uji dihentikan"
            break
        tried += 1
        if _accepted(r, ctx["success"], ctx["fail"]):
            solved += 1
            if replay_row is None and sv.get("replay", True):
                replay_row = _pow_replay(ctx, res["payload"], clock(), float(sv.get("replay_delay_seconds", 1)))
        sleep(delay)

    tail = f" Uji berhenti lebih awal: {stopped}." if stopped else ""
    if not costs:
        return [{**base, "status": None, "ok": True, "skipped": True, "url": ctx["where"],
                 "note": f"skip: jenis captcha terdeteksi {label}; tidak ada tantangan yang diproses.{tail}"}]
    avg_it = sum(c["iterations"] for c in costs) / len(costs)
    avg_s = sum(c["seconds"] for c in costs) / len(costs)
    params = first.get("parameters", first)
    algo = f"{params.get('algorithm')}" + (f", cost {params.get('cost')}" if params.get("cost") else "")
    rows = [{**base, "status": 200 if solved else None, "ok": True, "url": ctx["where"],
             "pow": {"algorithm": algo, "avg_iterations": round(avg_it), "avg_seconds": round(avg_s, 3)},
             "note": (f"Jenis captcha terdeteksi: {label} ({algo}). Solver kit lolos {solved} dari {tried} "
                      f"tantangan; sesuai rancangan, proof-of-work tidak membedakan manusia dari bot, "
                      f"melainkan membebankan biaya komputasi per tantangan: rata-rata {avg_it:.0f} "
                      f"iterasi atau {avg_s:.2f} detik di mesin penguji (Python, satu inti). "
                      f"Perlindungan utamanya tetap rate limit dan lockout.{tail}")}]

    if sv.get("replay", True):
        rows.append(replay_row or {"check": "payload proof-of-work tidak dapat dipakai ulang",
                                   "kind": "captcha-replay", "url": ctx["where"], "status": None, "ok": True,
                                   "skipped": True,
                                   "note": "skip: tidak ada payload yang lolos verifikasi untuk diuji ulang."})
    if sv.get("tamper", True):
        cases = [c for c in (sv.get("tamper_cases") or TAMPER_CASES) if c in TAMPER_CASES]
        for n, field in enumerate(cases):
            if stopped.startswith("HTTP 429"):
                # The test stops on HTTP 429: no further challenge is fetched.
                rows.append({"check": f"parameter tantangan proof-of-work tidak dapat dimanipulasi ({field})",
                             "kind": "captcha-pow-tamper", "url": ctx["where"], "tamper": field, "status": 429,
                             "ok": True, "skipped": True,
                             "note": "skip: HTTP 429 (batas laju) sebelum tantangan palsu dikirim."})
                continue
            if field == "cost" and pow_version(first) == 2:
                # The first challenge already shows the prefix length: skip without spending a hit.
                pre = tamper_pow(first, "cost", max_counter=0, max_prefix=int(sv.get("pow_tamper_max_prefix", 6)))
                if "payload" not in pre and "keyPrefix" in pre["reason"]:
                    rows.append({"check": f"parameter tantangan proof-of-work tidak dapat dimanipulasi ({field})",
                                 "kind": "captcha-pow-tamper", "url": ctx["where"], "tamper": field,
                                 "status": None, "ok": True, "skipped": True, "note": f"skip: {pre['reason']}."})
                    continue
            if n or solved:
                sleep(delay)
            rows.append(_pow_tamper(cfg, ctx, field, limits))
    return rows


def cfg_solve(cfg):
    return cfg.get("solve") if isinstance(cfg.get("solve"), dict) else {}


def _pow_send(ctx, payload):
    return ctx["sess"].request(ctx["method"], ctx["url"], json=fill(ctx["template"], {"payload": payload}),
                               timeout=20)


def _pow_replay(ctx, payload, accepted_at, wait):
    """Resend a payload that was just accepted; tell 'already used' apart from 'expired'."""
    base = {"check": "payload proof-of-work tidak dapat dipakai ulang", "kind": "captcha-replay",
            "url": ctx["where"]}
    ctx["sleep"](wait)
    try:
        r = _pow_send(ctx, payload)
    except requests.RequestException as exc:
        return {**base, "status": None, "ok": True, "skipped": True, "note": f"skip: request gagal: {exc}"}
    after = f"{max(0.0, ctx['clock']() - accepted_at):.0f}"
    if r.status_code == 429:
        return {**base, "status": 429, "ok": True, "skipped": True,
                "note": "skip: HTTP 429 (batas laju) sebelum payload dikirim ulang."}
    if _accepted(r, ctx["success"], ctx["fail"]):
        return {**base, "status": r.status_code, "ok": False,
                "note": f"Payload yang sudah lolos verifikasi DITERIMA lagi saat dikirim ulang {after} detik "
                        "kemudian: satu solusi dapat ditukar berulang kali dengan token captcha baru, sehingga "
                        "biaya proof-of-work hanya dibayar sekali."}
    text = _body_text(r)
    if re.search(ctx["used"], text, re.I):
        return {**base, "status": r.status_code, "ok": True,
                "note": f"Payload yang sama ditolak sebagai sudah dipakai saat dikirim ulang {after} detik "
                        f"kemudian (HTTP {r.status_code})."}
    if re.search(ctx["expired"], text, re.I):
        return {**base, "status": r.status_code, "ok": True, "skipped": True,
                "note": f"skip: payload yang dikirim ulang {after} detik kemudian ditolak karena tantangan "
                        f"kedaluwarsa (HTTP {r.status_code}), bukan karena perlindungan replay; hasil tidak "
                        "dapat disimpulkan."}
    return {**base, "status": r.status_code, "ok": True,
            "note": f"Payload yang sama ditolak saat dikirim ulang {after} detik kemudian (HTTP "
                    f"{r.status_code}); alasan penolakan tidak terbaca dari response."}


TAMPER_TEXT = {
    "cost": ("cost diturunkan ke 1; keyPrefix dan keySignature asli",
             "biaya proof-of-work dapat dihapus"),
    "key_prefix": ("keyPrefix diganti; cost dan keySignature asli",
                   "klien dapat memilih sendiri solusi yang berlaku"),
}


def _pow_tamper(cfg, ctx, field, limits):
    what, effect = TAMPER_TEXT[field]
    base = {"check": f"parameter tantangan proof-of-work tidak dapat dimanipulasi ({field})",
            "kind": "captcha-pow-tamper", "url": ctx["where"], "tamper": field}
    try:
        data, _ = fetch(cfg, ctx["sess"], ctx["sleep"])
    except RuntimeError as exc:
        return {**base, "status": None, "ok": True, "skipped": True, "note": f"skip: {exc}"}
    forged = tamper_pow(data, field, max_prefix=int(cfg_solve(cfg).get("pow_tamper_max_prefix", 6)), **limits)
    if "payload" not in forged:
        return {**base, "status": None, "ok": True, "skipped": True, "note": f"skip: {forged['reason']}."}
    try:
        r = _pow_send(ctx, forged["payload"])
    except requests.RequestException as exc:
        return {**base, "status": None, "ok": True, "skipped": True, "note": f"skip: request gagal: {exc}"}
    if r.status_code == 429:
        return {**base, "status": 429, "ok": True, "skipped": True,
                "note": "skip: HTTP 429 (batas laju) sebelum tantangan palsu dikirim."}
    if _accepted(r, ctx["success"], ctx["fail"]):
        return {**base, "status": r.status_code, "ok": False,
                "note": f"Tantangan yang diubah klien ({what}) DITERIMA dengan tanda tangan aslinya: parameter "
                        f"ini tidak terikat tanda tangan server, sehingga {effect}."}
    return {**base, "status": r.status_code, "ok": True,
            "note": f"Tantangan yang diubah klien ({what}) ditolak (HTTP {r.status_code}): parameter ini "
                    "terikat tanda tangan server."}


def solve_any(data, sv, det, rng=None):
    """Placeholder mapping for the verify body, or (None, reason) when it cannot be solved."""
    key = dig(data, det["key"]) if det.get("key") else None
    if det["type"] == "slider":
        x, top = solve_slider(data, sv, det)
        return {"key": key, "x": x, "y": top, "trajectory": human_trajectory(x, rng)}, ""
    if det["type"] == "math":
        return {"key": key, "answer": evaluate_math(dig(data, det["question"]))}, ""
    if det["type"] == "text-image":
        img, _ = _layer_image(dig(data, det["image"]))
        text = ocr_text(img) if img is not None else None
        if text is None:
            return None, "OCR tidak tersedia (pip install pytesseract dan pasang Tesseract)"
        math = evaluate_math(text)
        return {"key": key, "answer": math if math is not None else text}, ""
    if det["type"] == "third-party":
        return None, ("layanan pihak ketiga (" + ", ".join(det.get("service") or []) + "); uji solver "
                      "terhadap layanan ini di luar cakupan dan melanggar ketentuan layanannya")
    return None, "jenis captcha tidak dikenali; isi background_path/piece_path atau question_path"


def default_body(det):
    key_field = (det.get("key") or "captcha_key").rsplit(".", 1)[-1]
    if det["type"] == "slider":
        return {key_field: "{key}", "x_position": "{x}", "trajectory": "{trajectory}"}
    return {key_field: "{key}", "answer": "{answer}"}


def run_solve(cfg, base_url, sess, sleep=lambda s: None, rng=None):
    sv = cfg.get("solve") if isinstance(cfg.get("solve"), dict) else {}
    base = {"check": "ketangguhan captcha terhadap solver otomatis", "kind": "captcha-solvable"}
    ep = sv.get("verify") or {"method": "POST", "path": "/api/captcha/verify"}
    success_regex = sv.get("success_regex") or r'"verified"\s*:\s*true|"success"\s*:\s*true|captcha_token'
    fail_regex = sv.get("fail_regex") or r'"verified"\s*:\s*false|"success"\s*:\s*false'
    url = base_url + ep["path"]
    where = f"{ep.get('method', 'POST')} {url}"
    budget = int(sv.get("max_challenges", 5))
    delay = float(sv.get("delay_seconds", 7))
    forced = sv.get("type", "auto")
    solved = tried = 0
    stopped, label = "", ""
    for _ in range(budget):
        try:
            data, _ = fetch(cfg, sess, sleep)
        except RuntimeError as exc:
            stopped = str(exc)
            break
        det = detect_type(data, sv)
        if forced != "auto":
            det["type"] = forced
        if det["type"] == "pow":
            return run_solve_pow(cfg, base_url, sess, data, sleep)
        label = TYPE_LABEL.get(det["type"], det["type"])
        if det["type"] in ("slider", "text-image"):
            try:
                import numpy  # noqa: F401
                import PIL  # noqa: F401
            except ImportError:
                return [{**base, "status": None, "ok": True, "skipped": True, "url": where,
                         "note": f"skip: jenis {label} butuh Pillow dan numpy (pip install pillow numpy)."}]
        try:
            mapping, reason = solve_any(data, sv, det, rng)
        except Exception as exc:  # noqa: BLE001 - an unknown layout ends the test, not the run
            stopped = f"tantangan tidak dapat dianalisis: {exc}"
            break
        if mapping is None:
            return [{**base, "status": None, "ok": True, "skipped": True, "url": where,
                     "note": f"skip: jenis captcha terdeteksi {label}; {reason}."}]
        body = fill(sv.get("body") or default_body(det), mapping)
        sleep(float(sv.get("think_seconds", 1.5)))
        try:
            r = sess.request(ep.get("method", "POST"), url, json=body, timeout=20)
        except requests.RequestException as exc:
            stopped = f"request gagal: {exc}"
            break
        if r.status_code == 429:
            stopped = "HTTP 429 (batas laju), uji dihentikan"
            break
        tried += 1
        text = _body_text(r)
        if 200 <= r.status_code < 300 and re.search(success_regex, text) and not re.search(fail_regex, text):
            solved += 1
        sleep(delay)
    note_tail = f" Uji berhenti lebih awal: {stopped}." if stopped else ""
    kind_txt = f"Jenis captcha terdeteksi: {label}. " if label else ""
    if not tried:
        return [{**base, "status": None, "ok": True, "skipped": True, "url": where,
                 "note": f"skip: {kind_txt}tidak ada jawaban yang terkirim.{note_tail}"}]
    rate = solved / tried
    if solved:
        how = {"slider": "lubang ditemukan dengan pencocokan bentuk potongan dan lintasan geser "
                         "dibangkitkan program",
               "math": "soal dihitung langsung dari teks response",
               "text-image": "teks dibaca dengan OCR"}.get(det["type"], "jawaban dihitung program")
        return [{**base, "status": 200, "ok": False, "url": where,
                 "note": f"{kind_txt}Solver otomatis lolos {solved} dari {tried} tantangan ({rate:.0%}) "
                         f"tanpa interaksi manusia: {how}.{note_tail}"}]
    return [{**base, "status": None, "ok": True, "url": where,
             "note": f"{kind_txt}Solver otomatis gagal pada {tried} tantangan (0%).{note_tail}"}]


def run_detect_pages(cfg, base_url, sess):
    """Look for third-party captcha widgets on the pages listed in `pages` (one GET each)."""
    rows = []
    for path in cfg.get("pages") or []:
        url = base_url + path
        try:
            r = sess.get(url, timeout=20)
            found = detect_third_party(_body_text(r))
            status = r.status_code
        except requests.RequestException as exc:
            rows.append({"check": f"jenis captcha di halaman {path}", "status": None, "ok": True,
                         "skipped": True, "kind": "captcha-solvable", "url": f"GET {url}",
                         "note": f"skip: request gagal: {exc}"})
            continue
        note = (f"Layanan captcha pihak ketiga terdeteksi: {', '.join(found)}; uji solver tidak "
                "dijalankan terhadap layanan pihak ketiga." if found else
                "Tidak ada widget captcha pihak ketiga; captcha buatan sendiri diuji lewat endpoint.")
        rows.append({"check": f"jenis captcha di halaman {path}", "status": status, "ok": True,
                     "kind": "captcha-solvable", "url": f"GET {url}", "note": note, "services": found})
    return rows


# ---- attempt limit per challenge ----

def default_trajectory(x, points=8):
    """Well-formed drag samples ending at `x`; only the shape matters, the answer is wrong anyway."""
    return [{"t": i * 120, "x": round(x * i / (points - 1), 1), "y": (i % 3) - 1} for i in range(points)]


def evaluate_attempt_limit(results, cfg):
    """results: [(status, body)] for max_attempts + extra wrong answers on ONE challenge (pure)."""
    max_attempts = int(cfg.get("max_attempts", 5))
    limit_statuses = set(cfg.get("limit_statuses") or [410, 429])
    limit_regex = cfg.get("limit_regex") or r"kedaluwarsa|expired|terlalu banyak|too many|muat ulang|reload"
    base = {"check": "batas percobaan per tantangan captcha", "kind": "captcha-no-attempt-limit"}
    accepted = [i + 1 for i, (st, body) in enumerate(results)
                if st is not None and 200 <= st < 300 and not re.search(r'"verified"\s*:\s*false', body or "")]
    if accepted:
        return {**base, "status": results[accepted[0] - 1][0], "ok": False,
                "note": f"Jawaban yang sengaja salah DITERIMA pada percobaan ke-{accepted[0]}: server "
                        "tidak memvalidasi posisi dengan benar."}
    def limited(st, body):
        return st in limit_statuses or bool(re.search(limit_regex, body or "", re.I))

    # Look at every attempt, not only those past max_attempts: a server that is stricter than
    # the configured limit (e.g. one answer per challenge) must be reported as such.
    hit = next((i for i, (st, body) in enumerate(results, 1) if limited(st, body)), None)
    if hit is not None:
        st = results[hit - 1][0]
        reopened = next((i for i, (s, b) in enumerate(results[hit:], hit + 1)
                         if s is not None and not limited(s, b)), None)
        if reopened is not None:
            return {**base, "status": results[reopened - 1][0], "ok": False,
                    "note": f"Tantangan sempat ditolak pada percobaan ke-{hit} (HTTP {st}), tetapi "
                            f"percobaan ke-{reopened} kembali diproses (HTTP {results[reopened - 1][0]}): "
                            "pembatalan tidak permanen."}
        wrong = hit - 1
        when = (f"setelah {wrong} jawaban salah" if wrong else "sejak percobaan pertama")
        return {**base, "status": st, "ok": True,
                "note": f"Tantangan dibatalkan {when} (percobaan ke-{hit}: HTTP {st}); "
                        f"batas yang diuji: {max_attempts} jawaban salah."}
    codes = ", ".join(str(st) for st, _ in results)
    return {**base, "status": results[-1][0] if results else None, "ok": False,
            "note": f"{len(results)} jawaban salah pada satu tantangan tidak membatalkannya (HTTP {codes}): "
                    "posisi slider dapat ditebak berulang (brute force)."}


def run_attempt_limit(cfg, base_url, sess, sleep=lambda s: None):
    al = cfg.get("attempt_limit") or {}
    data, _ = fetch(cfg, sess, sleep)
    if pow_version(data):
        return [{"check": "batas percobaan per tantangan captcha", "status": None, "ok": True,
                 "skipped": True, "kind": "captcha-no-attempt-limit", "url": "",
                 "note": "skip: tidak relevan untuk proof-of-work; menebak jawaban sama dengan "
                         "mengerjakan proof-of-work itu sendiri. Yang diuji di blok solve adalah "
                         "replay payload dan manipulasi parameter tantangan."}]
    key = dig(data, al.get("key_path", "captcha_key"))
    if not key:
        return [{"check": "batas percobaan per tantangan captcha", "status": None, "ok": True,
                 "skipped": True, "kind": "captcha-no-attempt-limit",
                 "note": f"skip: kunci tantangan tidak ditemukan di '{al.get('key_path', 'captcha_key')}'.",
                 "url": ""}]
    wrong_x = float(al.get("wrong_x", -10000))
    ep = al.get("verify") or {"method": "POST", "path": "/api/captcha/verify"}
    template = al.get("body") or {"captcha_key": "{key}", "x_position": "{x}", "trajectory": "{trajectory}"}
    body = fill(template, {"key": key, "x": wrong_x, "trajectory": default_trajectory(wrong_x)})
    url = base_url + ep["path"]
    headers = prepare_session(sess, al, base_url)
    results = []
    for _ in range(int(al.get("max_attempts", 5)) + int(al.get("extra_attempts", 2))):
        try:
            r = sess.request(ep.get("method", "POST"), url, json=body, headers=headers, timeout=20)
            results.append((r.status_code, _body_text(r)))
        except requests.RequestException:
            results.append((None, ""))
        sleep(float(al.get("delay_seconds", 0)))
    row = evaluate_attempt_limit(results, al)
    row["url"] = f"{ep.get('method', 'POST')} {url}"
    return [row]


def retry_after(resp, default=60.0, cap=90.0):
    try:
        return min(cap, float(resp.headers.get("Retry-After", default)))
    except (TypeError, ValueError):
        return default


def fetch(cfg, sess=None, sleep=None):
    """One challenge. On HTTP 429 it waits for Retry-After once (when `sleep` is given)."""
    ep = cfg.get("endpoint") or {"method": "GET", "path": "/api/captcha"}
    s = sess or requests.Session()
    if os.environ.get("SAK_INSECURE_TLS") == "1":
        s.verify = False
    url = cfg["base_url"].rstrip("/") + ep["path"]
    r = s.request(ep.get("method", "GET"), url, timeout=20)
    if r.status_code == 429 and sleep is not None:
        sleep(retry_after(r) + 1)
        r = s.request(ep.get("method", "GET"), url, timeout=20)
    if r.status_code >= 400:
        raise RuntimeError(f"endpoint captcha HTTP {r.status_code}")
    where = f"{ep.get('method', 'GET')} {url}"
    ctype = (getattr(r, "headers", None) or {}).get("Content-Type", "")
    if ctype.startswith("image/"):
        # Classic session captcha: the endpoint returns the image itself.
        return {"image": base64.b64encode(r.content).decode()}, where
    try:
        body = r.json()
    except ValueError:
        return _body_text(r), where     # HTML page: only third-party detection applies
    cur = dig(body, cfg.get("data_path", "data"))
    return cur if cur is not None else body, where


def run(cfg, sess=None, sleep=lambda s: None):
    # `endpoint: null` skips the challenge analysis, e.g. when only `pages` are scanned.
    samples = int(cfg.get("samples", 2)) if cfg.get("endpoint", True) else 0
    base_url = cfg["base_url"].rstrip("/")
    rows, xs, url = [], [], ""
    if cfg.get("pages"):
        rows.extend(run_detect_pages(cfg, base_url, sess or new_session()))
    for i in range(samples):
        data, url = fetch(cfg, sess, sleep)
        r = analyze_challenge(data)
        for row in r:
            row["url"] = url
        if i == 0:
            rows.extend(r)
        for row in r:
            if row.get("x") is not None:
                xs.append(row["x"])
        sleep(float(cfg.get("delay_seconds", 0)))
    rnd = evaluate_randomness(xs)
    if rnd:
        rnd["url"] = url
        rows.append(rnd)
    sections = (("solve", "ketangguhan captcha terhadap solver otomatis", "captcha-solvable",
                 lambda: run_solve(cfg, base_url, sess or new_session(), sleep)),
                ("attempt_limit", "batas percobaan per tantangan captcha", "captcha-no-attempt-limit",
                 lambda: run_attempt_limit(cfg, base_url, sess or new_session(), sleep)),
                ("enforcement", "captcha ditegakkan", "captcha-not-enforced",
                 lambda: run_enforcement(cfg, base_url, new_session, sleep)))
    gate = bounty_gate()
    for key, check, kind, section in sections:
        if not cfg.get(key):
            continue
        if gate:
            rows.append({"check": check, "status": None, "ok": True, "skipped": True, "kind": kind,
                         "url": "", "note": f"skip: {gate}"})
            continue
        try:
            rows.extend(section())
        except (RuntimeError, requests.RequestException) as exc:
            # One failing section (e.g. a rate limit) must not discard the other results.
            rows.append({"check": check, "status": None, "ok": True, "skipped": True, "kind": kind,
                         "url": "", "note": f"skip: {exc}"})
    return rows


def bounty_gate():
    """Reason to skip the active blocks in bug bounty mode unless `captcha-active` is allowed."""
    raw = os.environ.get("SAK_SCOPE_JSON")
    if not raw:
        return ""
    try:
        allowed = set(json.loads(raw).get("allow_active") or [])
    except (ValueError, AttributeError):
        allowed = set()
    if "captcha-active" in allowed:
        return ""
    return ("mode bounty: solve, attempt_limit, dan enforcement mengirim jawaban captcha; jalankan hanya "
            "jika aturan program mengizinkan, lalu tambahkan \"captcha-active\" ke bounty.allow_active.")


def new_session():
    s = requests.Session()
    if os.environ.get("SAK_INSECURE_TLS") == "1":
        s.verify = False
    return s


def main(argv=None):
    ap = argparse.ArgumentParser(description="Captcha checks: type detection, answer leaks, solver, enforcement, attempt limit.")
    ap.add_argument("--config", default=str(Path(__file__).with_name("captcha.yml")))
    ap.add_argument("--json", dest="json_out")
    args = ap.parse_args(argv)
    if not Path(args.config).exists():
        print(f"Config tidak ditemukan: {args.config}", file=sys.stderr)
        return 2
    cfg = expand(yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {})
    if not cfg.get("base_url"):
        print("base_url wajib diisi di config.", file=sys.stderr)
        return 2
    try:
        results = run(cfg, sleep=time.sleep)
    except Exception as exc:  # noqa: BLE001
        print(f"[SETUP] {exc}", file=sys.stderr)
        return 2
    failures = sum(1 for r in results if not r["ok"])
    for r in results:
        tag = "SKIP" if r.get("skipped") else ("PASS" if r["ok"] else "FAIL")
        print(f"[{C.tag(tag)}] {r['check']} — {r['note']}")
    print(f"\n{len(results)} cek, {failures} temuan.")
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(
            json.dumps({"module": "captcha", "failures": failures, "results": results},
                       indent=2, ensure_ascii=False), encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
