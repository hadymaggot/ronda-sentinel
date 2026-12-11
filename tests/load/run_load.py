#!/usr/bin/env python3
"""Capacity test: raise the load stage by stage until the system reaches its limit, then confirm and report it.

Method (performance testing practice, ISTQB and ISO/IEC/IEEE 29119):
  * OPEN MODEL (default): requests arrive at a fixed rate, whatever the server does. Latency is measured from the
    INTENDED start of each request, so a stalled server can not hide its delay (no coordinated omission).
    A CLOSED MODEL (`model: closed`, parallel users with an optional think time) is available for user level tests.
  * WARM-UP: a short run at the starting load, discarded, so caches and connection pools are not measured cold.
  * RAMP: each stage holds one load for `step_seconds`; the first `settle_seconds` of a stage are not measured.
  * STOP: the ramp ends at the first limit it meets:
        errors    : the share of 5xx answers, timeouts and refused connections is above `max_error_rate`
        latency   : p95 latency is above `max_p95_ms`
        behind    : the system completes less than `behind_ratio` of the offered rate (open model)
        plateau   : two stages in a row gained less than `plateau_gain` throughput (saturation)
        limited   : HTTP 429 is above `max_limited_rate` (a rate limiter answers, not the capacity)
        cap       : the upper limit (`max_rps` or `max_concurrency`) was reached without hitting any limit
  * CONFIRMATION: the maximum is run again `confirm_runs` times; the median, range and spread tell if it is stable.
  * SOAK (optional): a long run at a share of the capacity; drift of latency or errors is a finding.
  * SPIKE (optional): a jump above the capacity and back; the time to return to the baseline is measured.
  * RECOVERY: after the load the service must answer normally again within `recovery_seconds`.
  * SERVER METRICS (optional): Prometheus text endpoints (node_exporter) are polled during the whole test so the
    saturation point can be tied to CPU, memory or other resources.
  * ACCEPTANCE (optional): `acceptance` sets a target rate, a p95 limit and an error limit; the report judges them.
  * ENGAGEMENT: with agreed acceptance criteria the test is a VERIFICATION (pass or fail, headroom over the target);
    without them it is a BASELINE and the report proposes criteria from the measurement for the owner to agree.
    `plan.max_load` is the highest load the owner allows; no phase (ramp, confirmation, soak, spike) goes above it.
  * TOPOLOGY: `plan.topology` records where the load generator ran (same-host, same-network, remote-vpn,
    remote-internet); a generator on the target host itself is detected and reported as a bias.
  * ABORT: Ctrl+C stops the test at once; the stages measured so far are still written to the report.
  * RATE LIMITER CONDITION (`rate_limit.scenario`, `--scenario` or SAK_LOAD_SCENARIO):
        without-allowlist (default): the generator goes through the rate limiter like any client. The report judges
                         whether the limiter holds (HTTP 429, first limited request) and whether the service stays
                         healthy while it does. With `rate_limit.expected: true` a limiter that never holds is a finding.
        with-allowlist : the generator address is exempt on the target for the agreed window, so the capacity behind
                         the limiter is measured.
        both           : with-allowlist first, then the allowlist is switched off and without-allowlist runs, which
                         also proves the limiter is back. The switch runs `rate_limit.allowlist_on` and
                         `rate_limit.allowlist_off`, or asks the operator when they are empty. The allowlist is always
                         switched off at the end, also on abort.
    Runs of single conditions are merged into the existing JSON output, so the report can compare both.

This is a denial of service by design. Run it only against an environment you own, with written approval and in a
maintenance window, never in a bug bounty scope (the module is disabled there) and never unannounced on production.

Config in load.yml. Usage:
    python run_load.py --config load.yml [--json out.json]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import platform
import re
import ssl
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _color as C  # noqa: E402  (shared ANSI console colors)
import _throttle  # noqa: E402  (bounty mode paces traffic; a stress test can not run under it)

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import stack as STACK  # noqa: E402  (technology inventory shared with the report)

ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")

DEFAULTS = {
    "model": "open", "start_rps": 5.0, "growth": 1.5, "max_rps": 500.0,
    "start_concurrency": 1, "max_concurrency": 128, "think_time_ms": 0, "max_workers": 256,
    "step_seconds": 30, "settle_seconds": 5, "warmup_seconds": 10,
    "max_error_rate": 0.01, "max_p95_ms": 3000, "max_limited_rate": 0.5, "plateau_gain": 0.05, "behind_ratio": 0.9,
    "request_timeout": 15, "cooldown_seconds": 10, "recovery_seconds": 60, "apdex_t_ms": 500,
    "confirm_runs": 3, "confirm_seconds": 30, "stable_cv": 0.10, "refine_steps": 2, "engine": "threads",
    "confirm_retries": 2,
}
ENGINES = ("threads", "async")   # open model only; the closed model always runs one thread per user
SOAK_DEFAULTS = {"enabled": True, "seconds": 600, "rate_share": 0.7, "window_seconds": 30, "max_drift": 0.5}
SPIKE_DEFAULTS = {"enabled": True, "multiplier": 1.5, "seconds": 30, "baseline_share": 0.5, "baseline_seconds": 20,
                  "recovery_window_seconds": 60}
# Acceptance derived from the expected concurrent active users when no explicit target_rps is given:
# target_rps = concurrent_users / request_interval_seconds * headroom, judged with these p95 and error limits.
ACCEPTANCE_DEFAULTS = {"request_interval_seconds": 10.0, "headroom": 1.5, "p95_ms": 1000, "error_rate": 0.01}
SAFE_LOAD_SHARE = 0.7  # common rule of thumb: plan to run at about 70% of the measured maximum
TOPOLOGIES = ("same-host", "same-network", "remote-vpn", "remote-internet")
LOCAL_HOSTS = {"localhost", "::1", "0.0.0.0"}
CONDITIONS = ("with-allowlist", "without-allowlist")   # run order of the `both` scenario
SCENARIOS = ("without-allowlist", "with-allowlist", "both")
RATE_LIMIT_DEFAULTS = {"scenario": "without-allowlist", "expected": False, "expected_requests": None,
                       "window_seconds": 1, "allowlist_on": "", "allowlist_off": "", "switch_wait_seconds": 15,
                       "note": "", "probe": {}}
# Rate limiter phase after the capacity phases (without allowlist only): load above the known limit, so one run gives
# both the capacity of the service and a verdict on the limiter. `endpoints` picks endpoint names or paths of the
# mix (all of them when empty); the load stays within plan.max_load like every other phase.
PROBE_DEFAULTS = {"enabled": False, "multiplier": 1.5, "seconds": 30, "endpoints": []}


def expand(v):
    if isinstance(v, str):
        return ENV_RE.sub(lambda m: os.environ.get(m.group(1), ""), v)
    if isinstance(v, dict):
        return {k: expand(x) for k, x in v.items()}
    if isinstance(v, list):
        return [expand(x) for x in v]
    return v


def setting(cfg, key):
    value = cfg.get(key)
    return DEFAULTS[key] if value is None else value


def block(cfg, key, defaults):
    return dict(defaults, **(cfg.get(key) or {}))


def is_open_model(cfg):
    return setting(cfg, "model") == "open"


def agreed_max_load(cfg):
    """The highest load the system owner allows (`plan.max_load`), or None."""
    value = (cfg.get("plan") or {}).get("max_load")
    if value is None:
        return None
    return float(value) if is_open_model(cfg) else int(value)


def effective_cap(cfg):
    """Upper load of every phase: the configured limit, lowered to the agreed maximum when there is one."""
    configured = float(setting(cfg, "max_rps")) if is_open_model(cfg) else int(setting(cfg, "max_concurrency"))
    agreed = agreed_max_load(cfg)
    return configured if agreed is None else min(configured, agreed)


def agreed_cap_binding(cfg):
    agreed = agreed_max_load(cfg)
    configured = float(setting(cfg, "max_rps")) if is_open_model(cfg) else int(setting(cfg, "max_concurrency"))
    return agreed is not None and agreed <= configured


def topology(cfg):
    """Where the load generator ran: `plan.topology`, `same-host` for a loopback target, else `unrecorded`."""
    declared = (cfg.get("plan") or {}).get("topology")
    if declared:
        return str(declared)
    host = (urlparse(cfg.get("base_url") or "").hostname or "").lower()
    return "same-host" if host in LOCAL_HOSTS or host.startswith("127.") else "unrecorded"


def resolve_acceptance(acc):
    """The acceptance block with target_rps derived from `concurrent_users` when only the users were given."""
    acc = dict(acc or {})
    if acc.get("concurrent_users") is None:
        return acc
    for key, value in ACCEPTANCE_DEFAULTS.items():
        acc.setdefault(key, value)
    users, interval, headroom = (float(acc[k]) for k in ("concurrent_users", "request_interval_seconds", "headroom"))
    if users <= 0 or interval <= 0 or headroom <= 0:
        raise ValueError("acceptance.concurrent_users, request_interval_seconds dan headroom harus lebih dari 0.")
    if acc.get("target_rps") is None:
        acc["target_rps"] = round(users / interval * headroom, 2)
        acc["derived"] = True
    return acc


def engagement(cfg):
    """`verification` when an acceptance target was agreed, otherwise `baseline`."""
    acc = cfg.get("acceptance") or {}
    return "verification" if acc.get("target_rps", cfg.get("min_rps")) is not None else "baseline"


def rate_limit_settings(cfg):
    return block(cfg, "rate_limit", RATE_LIMIT_DEFAULTS)


def probe_settings(cfg):
    return dict(PROBE_DEFAULTS, **(rate_limit_settings(cfg).get("probe") or {}))


def scenario(cfg, override=None):
    """Rate limiter condition to run: the CLI value, then SAK_LOAD_SCENARIO, then `rate_limit.scenario`."""
    value = override or os.environ.get("SAK_LOAD_SCENARIO") or rate_limit_settings(cfg)["scenario"]
    if value not in SCENARIOS:
        raise ValueError(f"scenario tidak dikenal: {value} (pilih {', '.join(SCENARIOS)})")
    return value


def conditions_of(name):
    return list(CONDITIONS) if name == "both" else [name]


# ── statistics (pure) ───────────────────────────────────────────────────────
# A sample is (status or None, latency ms from the intended start, endpoint name, intended offset s,
#              done offset s, service ms). None as status = timeout or refused connection.
def percentile(values, p):
    """Nearest rank percentile of a list of numbers; 0 for an empty list."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * p // 100))  # ceil without math
    return float(ordered[int(rank) - 1])


def status_classes(samples):
    out = {"2xx": 0, "3xx": 0, "4xx": 0, "429": 0, "5xx": 0, "timeout": 0}
    for sample in samples:
        status = sample[0]
        if status is None:
            out["timeout"] += 1
        elif status == 429:
            out["429"] += 1
        elif status >= 500:
            out["5xx"] += 1
        elif status >= 400:
            out["4xx"] += 1
        elif status >= 300:
            out["3xx"] += 1
        else:
            out["2xx"] += 1
    return out


def apdex(latencies, t_ms):
    """Apdex score: satisfied (<= T) count fully, tolerating (<= 4T) count half, the rest not at all."""
    if not latencies:
        return 0.0
    satisfied = sum(1 for ms in latencies if ms <= t_ms)
    tolerating = sum(1 for ms in latencies if t_ms < ms <= 4 * t_ms)
    return round((satisfied + tolerating / 2) / len(latencies), 3)


def sent_time(sample):
    """Seconds into the stage when a request left the generator, or None when it never did."""
    if len(sample) > 6:
        return sample[6]
    return sample[4] - sample[5] / 1000.0


def summarize(samples, total_seconds, level, t_ms=500, offered=None, settle=0.0):
    """Statistics of one stage over its measured window [settle, total_seconds].

    Latency and error figures use the requests that were meant to start inside the window; throughput counts
    the requests that COMPLETED inside it, so a system that falls behind shows a lower rate than the offered one.
    The sent rate counts the requests that actually LEFT the generator inside the window: it is the rate that
    reached the target, which a rate limiter judges. A sample may carry its send time as a 7th field (async engine:
    the moment the request was written, None when it never got a connection); otherwise done minus service time.
    """
    window = max(0.001, total_seconds - settle)
    kept = [s for s in samples if s[3] >= settle]
    done_in_window = sum(1 for s in samples if settle <= s[4] <= total_seconds)
    sent_in_window = sum(1 for s in samples if (t := sent_time(s)) is not None and settle <= t <= total_seconds)
    total = len(kept)
    answered = [s for s in kept if s[0] is not None]
    lat = [s[1] for s in answered]
    service = [s[5] for s in answered]
    lag = [max(0.0, s[1] - s[5]) for s in answered]
    failed = sum(1 for s in kept if s[0] is None or s[0] >= 500)
    limited = sum(1 for s in kept if s[0] == 429)
    rps = round(done_in_window / window, 2)
    mean = round(sum(lat) / len(lat), 1) if lat else 0.0
    groups = {}
    for s in kept:
        groups.setdefault(s[2], []).append(s)
    endpoints = []
    for name, group in groups.items():
        glat = [x[1] for x in group if x[0] is not None]
        bad = sum(1 for x in group if x[0] is None or x[0] >= 500)
        endpoints.append({"name": name, "requests": len(group), "rps": round(len(group) / window, 2),
                          "p50": round(percentile(glat, 50), 1), "p95": round(percentile(glat, 95), 1),
                          "error_rate": round(bad / len(group), 4)})
    return {"level": level, "offered_rps": offered, "seconds": round(window, 1), "requests": total, "rps": rps,
            "sent_rps": round(sent_in_window / window, 2),
            "error_rate": round(failed / total, 4) if total else 0.0,
            "limited_rate": round(limited / total, 4) if total else 0.0,
            "mean": mean, "p50": round(percentile(lat, 50), 1), "p90": round(percentile(lat, 90), 1),
            "p95": round(percentile(lat, 95), 1), "p99": round(percentile(lat, 99), 1),
            "max": round(max(lat), 1) if lat else 0.0, "apdex": apdex(lat, t_ms),
            "service_p95": round(percentile(service, 95), 1), "lag_p95": round(percentile(lag, 95), 1),
            "effective_concurrency": round(rps * mean / 1000.0, 2),  # Little's law: L = lambda x W
            "classes": status_classes(kept), "endpoints": sorted(endpoints, key=lambda e: e["name"])}


def knee(history, factor=2.0):
    """Load where p95 first exceeded `factor` times the p95 of the first stage, or None."""
    if not history or history[0]["p95"] <= 0:
        return None
    base = history[0]["p95"]
    return next((s["level"] for s in history[1:] if s["p95"] > base * factor), None)


def generator_lagged(stage, model, workers):
    """True when one stage shows the load generator, not the server, holding the load back.

    Open model: requests started late (scheduling lag above service time) while the worker pool was large enough for
    the server's pace. When offered rate x service time needs the whole pool, the lag is the server's queue reaching
    the generator (every worker waits on a slow answer), which is overload, not a weak generator.
    Closed model: Little's law, requests in flight stay far below the configured users.
    """
    if model == "open":
        lagged = stage["lag_p95"] > 100 and stage["lag_p95"] > stage["service_p95"]
        needed = stage["offered_rps"] * stage["service_p95"] / 1000.0
        return bool(lagged and needed < workers)
    return bool(stage["level"] >= 8 and stage["effective_concurrency"] < 0.6 * stage["level"]
                and stage["error_rate"] == 0)


def client_bound(history, model, cfg):
    """True when the load generator itself probably limited the measured maximum.

    Judged where the result is decided: the best passing stage and the first stage above it (the one that stopped
    the ramp or the refinement), or the lowest stage when none passed. Overload stages further up say nothing about
    the generator.
    """
    if not history:
        return False
    workers = int(setting(cfg, "max_workers"))
    best = best_stage(history, cfg)
    if best is None:
        judged = [min(history, key=lambda s: s["level"])]
    else:
        above = [s for s in history if s["level"] > best["level"]]
        judged = [best] + ([min(above, key=lambda s: s["level"])] if above else [])
    return any(generator_lagged(s, model, workers) for s in judged)


def next_level(current, growth, cap, integer):
    value = max(current + (1 if integer else 0.5), current * growth)
    return min(cap, int(value) if integer else round(value, 1))


def is_behind(stage, cfg):
    return bool(stage["offered_rps"] and stage["rps"] < stage["offered_rps"] * setting(cfg, "behind_ratio"))


def decide_stop(history, cfg):
    """Reason the ramp must end after the last stage, or None to continue."""
    last = history[-1]
    if last["limited_rate"] >= setting(cfg, "max_limited_rate"):
        return "limited"
    if last["error_rate"] > setting(cfg, "max_error_rate"):
        return "errors"
    if last["p95"] > setting(cfg, "max_p95_ms"):
        return "latency"
    if is_behind(last, cfg):
        return "behind"
    gain = setting(cfg, "plateau_gain")
    if len(history) >= 3:
        a, b, c = history[-3]["rps"], history[-2]["rps"], history[-1]["rps"]
        if b < a * (1 + gain) and c < b * (1 + gain):
            return "plateau"
    if last["level"] >= effective_cap(cfg):
        return "agreed_cap" if agreed_cap_binding(cfg) else "cap"
    return None


def stage_passes(stage, cfg):
    """True when a stage stayed under the error, 429 and latency limits and kept up with the offered load."""
    return bool(stage["error_rate"] <= setting(cfg, "max_error_rate")
                and stage["limited_rate"] < setting(cfg, "max_limited_rate")
                and stage["p95"] <= setting(cfg, "max_p95_ms") and not is_behind(stage, cfg))


def best_stage(history, cfg):
    """Stage with the highest throughput that stayed under the error and latency limits and kept up with the load."""
    ok = [s for s in history if stage_passes(s, cfg)]
    return max(ok, key=lambda s: s["rps"]) if ok else None


# The ramp grows the load by a factor, so the real limit lies somewhere between the last passing and the first
# failing stage. Refinement bisects that gap; it only makes sense when the ramp stopped on an overload signal.
REFINE_REASONS = ("errors", "latency", "behind")


def refine_level(low, high, integer):
    """Midpoint between a passing and a failing load, or None when no distinct level is left between them."""
    mid = (low + high) / 2.0
    mid = int(round(mid)) if integer else round(mid, 1)
    return mid if low < mid < high else None


def confirm_summary(runs):
    """Median, range and spread of the repeated runs at the maximum load."""
    rates = [r["rps"] for r in runs]
    if not rates:
        return None
    mean = statistics.fmean(rates)
    cv = round(statistics.pstdev(rates) / mean, 3) if mean else 0.0
    return {"runs": runs, "median_rps": round(statistics.median(rates), 2), "min_rps": min(rates), "max_rps": max(rates),
            "cv": cv, "median_p95": round(statistics.median([r["p95"] for r in runs]), 1),
            "median_error_rate": round(statistics.median([r["error_rate"] for r in runs]), 4),
            "max_error_rate": max(r["error_rate"] for r in runs)}


def confirm_passes(summary, cfg):
    """True when the repeated runs stay under the same error and latency limits as a ramp stage (medians)."""
    return bool(summary["median_error_rate"] <= setting(cfg, "max_error_rate")
                and summary["median_p95"] <= setting(cfg, "max_p95_ms"))


def confirmed_ok(confirmed):
    """The confirmation ran and held the limits; an older output without the verdict counts as held."""
    return bool(confirmed) and confirmed.get("ok", True) is not False


def capacity_stage(history, cfg, confirmed):
    """The stage the capacity stands on: the confirmed level when the confirmation stepped down, else the best."""
    best = best_stage(history, cfg)
    if confirmed_ok(confirmed) and confirmed.get("level") is not None and best and confirmed["level"] != best["level"]:
        return next((s for s in history if s["level"] == confirmed["level"]), best)
    return best


def soak_drift(windows):
    """Relative growth of p95 between the first and the last quarter of a soak run (0 when too short)."""
    if len(windows) < 4:
        return 0.0
    q = max(1, len(windows) // 4)
    first = statistics.fmean(w["p95"] for w in windows[:q])
    last = statistics.fmean(w["p95"] for w in windows[-q:])
    return round((last - first) / first, 3) if first > 0 else 0.0


def spike_recovery(windows, baseline_p95, factor=1.2):
    """Seconds until a window is back to the baseline (p95 within `factor` and no errors), or None."""
    for w in windows:
        if w["error_rate"] == 0 and w["p95"] <= baseline_p95 * factor:
            return w["end"]
    return None


def propose_acceptance(history, capacity):
    """Starting values for acceptance criteria when none were agreed (baseline test), or None.

    Target: the recommended operating ceiling. p95 limit: 1.5 times the p95 measured nearest that load, rounded up
    to 100 ms. Error limit: 1%. They are a proposal for the system owner, not a measured verdict.
    """
    if not capacity or not history:
        return None
    target = round(capacity * SAFE_LOAD_SHARE, 1)
    near = min(history, key=lambda s: abs(s["rps"] - target))
    return {"target_rps": target, "p95_ms": int(math.ceil(max(near["p95"], 1.0) * 1.5 / 100.0) * 100),
            "error_rate": 0.01}


def evaluate_acceptance(cfg, history, best, confirmed):
    """Rows of the acceptance table: criterion, limit, value, ok (True, False or None when not measurable)."""
    acc = cfg.get("acceptance") or {}
    rows = []
    if confirmed:
        capacity = confirmed["median_rps"] if confirmed_ok(confirmed) else None   # unconfirmed: not measurable
    else:
        capacity = best["rps"] if best else 0.0
    target = acc.get("target_rps", cfg.get("min_rps"))
    if target is None:
        return rows
    target = float(target)
    rows.append({"criterion": "capacity", "limit": target, "value": capacity,
                 "ok": capacity >= target if capacity is not None else None})
    at = next((s for s in history if s["rps"] >= target or (s["offered_rps"] or 0) >= target), None)
    if acc.get("p95_ms") is not None:
        rows.append({"criterion": "p95", "limit": float(acc["p95_ms"]), "value": at["p95"] if at else None,
                     "ok": (at["p95"] <= float(acc["p95_ms"])) if at else None})
    if acc.get("error_rate") is not None:
        rows.append({"criterion": "error", "limit": float(acc["error_rate"]), "value": at["error_rate"] if at else None,
                     "ok": (at["error_rate"] <= float(acc["error_rate"])) if at else None})
    return rows


# ── server metrics (Prometheus text format) ─────────────────────────────────
SAMPLE_RE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+([-+0-9.eE]+|NaN|[+-]?Inf)(\s+\d+)?\s*$')
LABEL_RE = re.compile(r'(\w+)="([^"]*)"')


def parse_prometheus(text):
    """[(name, labels dict, value)] of a Prometheus text exposition; comments and bad lines are skipped."""
    out = []
    for line in (text or "").splitlines():
        m = SAMPLE_RE.match(line.strip())
        if not m:
            continue
        try:
            value = float(m.group(3))
        except ValueError:
            continue
        out.append((m.group(1), dict(LABEL_RE.findall(m.group(2) or "")), value))
    return out


def metric_value(samples, name):
    values = [v for n, _, v in samples if n == name]
    return sum(values) if values else None


def cpu_totals(samples):
    """(idle seconds, total seconds) summed over all cpus of node_cpu_seconds_total."""
    idle = total = 0.0
    for n, labels, v in samples:
        if n == "node_cpu_seconds_total":
            total += v
            if labels.get("mode") == "idle":
                idle += v
    return idle, total


def derive(spec, samples, previous):
    """One value for a monitor metric. `cpu_utilization` needs the previous poll (delta of counters)."""
    kind = spec.get("kind")
    if kind == "cpu_utilization":
        if previous is None:
            return None
        idle, total = cpu_totals(samples)
        p_idle, p_total = cpu_totals(previous)
        d_total = total - p_total
        return round(100.0 * (1 - (idle - p_idle) / d_total), 1) if d_total > 0 else None
    if kind == "memory_used_ratio":
        avail = metric_value(samples, "node_memory_MemAvailable_bytes")
        total = metric_value(samples, "node_memory_MemTotal_bytes")
        return round(100.0 * (1 - avail / total), 1) if avail is not None and total else None
    value = metric_value(samples, spec.get("metric", ""))
    return None if value is None else round(value * float(spec.get("scale", 1)), 2)


# node_exporter is a precondition of a capacity test: without CPU and memory of the server the saturation point can
# not be tied to a resource, and the resource and bottleneck sections of the report stay empty.
NODE_EXPORTER_METRICS = [{"key": "cpu", "kind": "cpu_utilization", "unit": "%"},
                         {"key": "memory", "kind": "memory_used_ratio", "unit": "%"},
                         {"key": "load1", "metric": "node_load1"}]
NODE_CPU = ("node_cpu_seconds_total",)
NODE_MEMORY = ("node_memory_MemAvailable_bytes", "node_memory_MemTotal_bytes")


def monitor_sources(cfg):
    """`monitor.sources` with the node_exporter metric set filled in for a source that lists no metrics."""
    out = []
    for src in (cfg.get("monitor") or {}).get("sources") or []:
        if isinstance(src, dict):
            out.append({**src, "metrics": src.get("metrics") or [dict(m) for m in NODE_EXPORTER_METRICS]})
    return out


def required_names(spec):
    if spec.get("kind") == "cpu_utilization":
        return NODE_CPU
    if spec.get("kind") == "memory_used_ratio":
        return NODE_MEMORY
    return (spec.get("metric"),) if spec.get("metric") else ()


def check_monitor(cfg, session):
    """Problems that stop a capacity test before any load is sent (one GET per source). Required: at least one
    reachable node_exporter source whose CPU and memory metrics are present; every configured metric must exist."""
    sources = monitor_sources(cfg)
    if not sources:
        return ["monitor.sources kosong: pasang node_exporter di server target (port 9100) dan isi monitor.sources "
                "dengan URL /metrics-nya."]
    problems, node_ok = [], False
    for src in sources:
        name = src.get("name") or src.get("url") or "?"
        if not src.get("url"):
            problems.append(f"{name}: url wajib diisi.")
            continue
        try:
            resp = session.get(src["url"], headers=src.get("headers") or {}, timeout=10)
        except Exception as exc:  # noqa: BLE001
            problems.append(f"{name}: {src['url']} tidak dapat diakses ({type(exc).__name__}).")
            continue
        if resp.status_code >= 400:
            problems.append(f"{name}: {src['url']} menjawab HTTP {resp.status_code}.")
            continue
        names = {n for n, _l, _v in parse_prometheus(resp.text)}
        if not names:
            problems.append(f"{name}: response bukan format metrik Prometheus.")
            continue
        for spec in src["metrics"]:
            missing = [n for n in required_names(spec) if n not in names]
            if missing:
                problems.append(f"{name}/{spec.get('key', '?')}: metrik {', '.join(missing)} tidak ditemukan.")
        kinds = {spec.get("kind") for spec in src["metrics"]}
        if {"cpu_utilization", "memory_used_ratio"} <= kinds and set(NODE_CPU + NODE_MEMORY) <= names:
            node_ok = True
    if not node_ok:
        problems.append("butuh minimal satu sumber node_exporter dengan metrik CPU (node_cpu_seconds_total) dan "
                        "memori (node_memory_MemAvailable_bytes, node_memory_MemTotal_bytes).")
    return problems


class Monitor:
    """Polls server metric endpoints in a background thread for the whole test."""

    def __init__(self, cfg, session_factory):
        mon = cfg.get("monitor") or {}
        self.interval = float(mon.get("interval_seconds", 5))
        self.sources = monitor_sources(cfg)
        self.points = []  # (epoch, source name, metric key, value)
        self._stop = threading.Event()
        self._thread = None
        self._factory = session_factory

    def start(self):
        if self.sources:
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)

    def poll(self, sess, previous):
        now = time.time()
        for src in self.sources:
            try:
                text = sess.get(src["url"], headers=src.get("headers") or {}, timeout=5).text
            except Exception:  # noqa: BLE001
                continue
            samples = parse_prometheus(text)
            for spec in src.get("metrics") or []:
                value = derive(spec, samples, previous.get(src["name"]))
                if value is not None:
                    self.points.append((now, src["name"], spec["key"], value))
            previous[src["name"]] = samples

    def _run(self):
        sess, previous = self._factory(), {}
        while not self._stop.is_set():
            self.poll(sess, previous)
            self._stop.wait(self.interval)

    def window(self, start, end):
        """{key: {source, mean, max, unit}} of the points between two epoch times."""
        out = {}
        for ts, source, key, value in self.points:
            if start <= ts <= end:
                out.setdefault(key, {"source": source, "values": []})["values"].append(value)
        units = {m["key"]: m.get("unit", "") for s in self.sources for m in s.get("metrics") or []}
        return {k: {"source": v["source"], "mean": round(statistics.fmean(v["values"]), 1),
                    "max": round(max(v["values"]), 1), "unit": units.get(k, "")} for k, v in out.items()}


# ── load generation ─────────────────────────────────────────────────────────
def _session(auth, insecure):
    s = requests.Session()
    if insecure:
        s.verify = False
    if auth.get("header") and auth.get("value"):
        s.headers[auth["header"]] = auth["value"]
    return s


def weighted(endpoints):
    """Endpoint list repeated by weight, so a cycle through it follows the configured mix."""
    out = []
    for ep in endpoints:
        out.extend([ep] * max(1, int(ep.get("weight", 1))))
    return out


def send(sess, base, ep, timeout):
    """One request. Returns (status or None, service time in ms)."""
    start = time.perf_counter()
    try:
        kwargs = {"timeout": timeout, "allow_redirects": False}
        if ep.get("json") is not None:
            kwargs["json"] = ep["json"]
        r = sess.request(ep.get("method", "GET"), base + ep["path"], **kwargs)
        status = r.status_code
        r.close()
    except Exception:  # noqa: BLE001
        status = None
    return status, (time.perf_counter() - start) * 1000.0


def run_open_stage(make_session, base, endpoints, rate, seconds, timeout, max_workers, sender=send,
                   clock=time.monotonic, sleeper=time.sleep):
    """Offer `rate` requests per second for `seconds` on a fixed schedule. Returns (samples, elapsed).

    The latency of a request is measured from its scheduled start, so waiting for a free worker or a slow server
    shows up in the figures (no coordinated omission).
    """
    mix = weighted(endpoints)
    total = max(1, int(rate * seconds))
    samples, lock = [], threading.Lock()
    local = threading.local()
    t0 = clock()

    def task(k, intended):
        if not hasattr(local, "sess"):
            local.sess = make_session()
        ep = mix[k % len(mix)]
        begun = clock()
        status, service = sender(local.sess, base, ep, timeout)
        done = clock()
        with lock:
            samples.append((status, (done - intended) * 1000.0, ep.get("name") or ep["path"], intended - t0, done - t0,
                            service if service is not None else (done - begun) * 1000.0))

    pool = ThreadPoolExecutor(max_workers=max_workers)
    try:
        for k in range(total):
            intended = t0 + k / rate
            wait = intended - clock()
            if wait > 0:
                sleeper(wait)
            pool.submit(task, k, intended)
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)  # abort: drop the requests not started yet
        raise
    pool.shutdown(wait=True)
    return samples, clock() - t0


class AsyncHTTP:
    """Minimal HTTP/1.1 client on asyncio streams with a keep-alive pool, for request rates threads cannot reach.

    One event loop keeps thousands of requests in flight, where a thread per request runs out of CPU under the GIL.
    It sends the headers of the session the thread engine uses (auth, user agent), reads the body by Content-Length,
    chunked encoding or connection close and discards it. The timeout covers the whole request, connect included.
    Proxy environment variables are not honored.
    """

    def __init__(self, base, headers, verify=True, clock=time.monotonic):
        self.clock = clock
        u = urlparse(base)
        self.https = u.scheme == "https"
        self.host = u.hostname
        self.port = u.port or (443 if self.https else 80)
        self.prefix = u.path.rstrip("/")
        self.host_header = u.netloc.rsplit("@", 1)[-1]
        self.headers = dict(headers)
        self.ssl = None
        if self.https:
            self.ssl = ssl.create_default_context()
            if not verify:
                self.ssl.check_hostname = False
                self.ssl.verify_mode = ssl.CERT_NONE
        self.idle = []

    async def _connect(self):
        return await asyncio.open_connection(self.host, self.port, ssl=self.ssl,
                                             server_hostname=self.host if self.https else None)

    def _request_bytes(self, ep):
        method = ep.get("method", "GET").upper()
        headers = dict(self.headers)
        body = b""
        if ep.get("json") is not None:
            body = json.dumps(ep["json"]).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if body or method in ("POST", "PUT", "PATCH"):
            headers["Content-Length"] = str(len(body))
        lines = [f"{method} {self.prefix}{ep['path']} HTTP/1.1", f"Host: {self.host_header}"]
        lines += [f"{k}: {v}" for k, v in headers.items() if k.lower() != "host"]
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body, method

    async def _exchange(self, conn, ep, wrote=None):
        """Send one request on `conn`; returns (status, connection reusable). `wrote` gets the send time."""
        reader, writer = conn
        payload, method = self._request_bytes(ep)
        writer.write(payload)
        await writer.drain()
        if wrote is not None:
            wrote.append(self.clock())
        status_line = await reader.readline()
        if not status_line:
            raise ConnectionError("connection closed before the response")
        version, status = status_line.split(None, 2)[:2]
        status = int(status)
        headers = {}
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            key, _, value = line.decode("latin-1").partition(":")
            headers[key.strip().lower()] = value.strip()
        keep = version == b"HTTP/1.1" and headers.get("connection", "").lower() != "close"
        if method == "HEAD" or status in (204, 304) or status < 200:
            return status, keep
        if "chunked" in headers.get("transfer-encoding", "").lower():
            while True:
                size = int((await reader.readline()).split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while (await reader.readline()) not in (b"\r\n", b"\n", b""):
                        pass  # trailers
                    break
                await reader.readexactly(size + 2)
        elif "content-length" in headers:
            await reader.readexactly(int(headers["content-length"]))
        else:
            await reader.read()  # body ends when the server closes the connection
            keep = False
        return status, keep

    async def _attempt(self, ep, wrote):
        reused = bool(self.idle)
        conn = self.idle.pop() if reused else await self._connect()
        try:
            status, keep = await self._exchange(conn, ep, wrote)
        except (ConnectionError, asyncio.IncompleteReadError, ValueError, OSError):
            self._close(conn)
            if not reused:
                raise
            # The server may close an idle keep-alive connection at any time: retry once on a fresh one.
            wrote.clear()
            conn = await self._connect()
            try:
                status, keep = await self._exchange(conn, ep, wrote)
            except BaseException:
                self._close(conn)
                raise
        except BaseException:
            self._close(conn)
            raise
        if keep:
            self.idle.append(conn)
        else:
            self._close(conn)
        return status

    async def request(self, ep, timeout):
        """(status or None on a connection error or timeout, monotonic time the request was written or None).

        A request that never got a connection was never sent: the target did not see it, so it must not count
        towards the rate a rate limiter judges.
        """
        wrote = []
        try:
            status = await asyncio.wait_for(self._attempt(ep, wrote), timeout)
        except Exception:  # noqa: BLE001  (any failure is a failed request, like the thread engine)
            status = None
        return status, (wrote[-1] if wrote else None)

    @staticmethod
    def _close(conn):
        try:
            conn[1].close()
        except Exception:  # noqa: BLE001
            pass

    def close_all(self):
        while self.idle:
            self._close(self.idle.pop())


async def _open_stage_async(client, endpoints, rate, seconds, timeout, max_workers, clock):
    mix = weighted(endpoints)
    total = max(1, int(rate * seconds))
    samples, gate = [], asyncio.Semaphore(max_workers)
    t0 = clock()

    async def task(k, intended):
        async with gate:
            ep = mix[k % len(mix)]
            begun = clock()
            status, wrote = await client.request(ep, timeout)
            done = clock()
        # Service time runs from the moment the request was written (connect and TLS time are generator side
        # waiting, kept in the latency); the 7th field is the send time, None when it never left.
        sent = None if wrote is None else max(begun, min(done, wrote))
        service = (done - (sent if sent is not None else begun)) * 1000.0
        samples.append((status, (done - intended) * 1000.0, ep.get("name") or ep["path"], intended - t0, done - t0,
                        service, None if sent is None else sent - t0))

    tasks = []
    try:
        for k in range(total):
            intended = t0 + k / rate
            wait = intended - clock()
            await asyncio.sleep(wait if wait > 0 else 0)
            tasks.append(asyncio.create_task(task(k, intended)))
        await asyncio.gather(*tasks)
    finally:
        client.close_all()
    return samples, clock() - t0


def run_open_stage_async(make_session, base, endpoints, rate, seconds, timeout, max_workers, clock=time.monotonic):
    """Same contract as `run_open_stage` on one asyncio event loop: `max_workers` caps the requests in flight."""
    sess = make_session()
    client = AsyncHTTP(base, getattr(sess, "headers", {}) or {}, getattr(sess, "verify", True) is not False, clock)
    return asyncio.run(_open_stage_async(client, endpoints, float(rate), seconds, timeout, max_workers, clock))


def run_closed_stage(make_session, base, endpoints, users, seconds, timeout, think_ms, sender=send,
                     clock=time.monotonic):
    """`users` workers loop for `seconds`, each pausing `think_ms` between requests. Returns (samples, elapsed)."""
    mix = weighted(endpoints)
    t0 = clock()
    deadline = t0 + seconds
    samples, lock, counter = [], threading.Lock(), [0]

    def worker():
        sess = make_session()
        mine = []
        while clock() < deadline:
            with lock:
                ep = mix[counter[0] % len(mix)]
                counter[0] += 1
            started = clock()
            status, service = sender(sess, base, ep, timeout)
            done = clock()
            mine.append((status, (done - started) * 1000.0, ep.get("name") or ep["path"], started - t0, done - t0,
                         service))
            if think_ms:
                time.sleep(think_ms / 1000.0)
        with lock:
            samples.extend(mine)

    with ThreadPoolExecutor(max_workers=users) as pool:
        for _ in range(users):
            pool.submit(worker)
    return samples, clock() - t0


def probe_recovery(make_session, base, ep, cfg, sender=send, sleep=time.sleep, clock=time.monotonic):
    """True when the service answers normally again within `recovery_seconds` after the cooldown."""
    sleep(float(setting(cfg, "cooldown_seconds")))
    deadline = clock() + float(setting(cfg, "recovery_seconds"))
    sess = make_session()
    while True:
        status, _ = sender(sess, base, ep, float(setting(cfg, "request_timeout")))
        if status is not None and status < 500:
            return True
        if clock() >= deadline:
            return False
        sleep(2)


class Runner:
    """Runs the phases of one test against a target."""

    def __init__(self, cfg, base, make_session, sender=send, monitor=None):
        self.cfg, self.base, self.make_session, self.sender = cfg, base, make_session, sender
        self.endpoints = cfg.get("endpoints") or []
        self.model = setting(cfg, "model")
        self.monitor = monitor
        self.history = []
        self.sent = 0               # requests sent so far, warm-up included (they count against a rate limiter)
        self.first_limited = None   # {"request": n, "level": load} of the first HTTP 429
        self.stage_first_limited = None

    def track_limited(self, samples, level):
        ordered = sorted(samples, key=lambda s: s[3])
        hit = next((i for i, s in enumerate(ordered) if s[0] == 429), None)
        # First HTTP 429 of this stage (counted over the whole run), and of the whole run.
        self.stage_first_limited = None if hit is None else {"request": self.sent + hit + 1, "level": level}
        if self.first_limited is None:
            self.first_limited = self.stage_first_limited
        self.sent += len(samples)

    def stage(self, level, seconds, settle):
        """Run one stage at `level` (requests per second or users) and return its statistics."""
        timeout = float(setting(self.cfg, "request_timeout"))
        t_ms = float(setting(self.cfg, "apdex_t_ms"))
        started = time.time()
        if self.model == "open" and setting(self.cfg, "engine") == "async":
            samples, _ = run_open_stage_async(self.make_session, self.base, self.endpoints, float(level), seconds,
                                              timeout, int(setting(self.cfg, "max_workers")))
            stats = summarize(samples, seconds, level, t_ms, float(level), settle)
        elif self.model == "open":
            samples, _ = run_open_stage(self.make_session, self.base, self.endpoints, float(level), seconds, timeout,
                                        int(setting(self.cfg, "max_workers")), self.sender)
            stats = summarize(samples, seconds, level, t_ms, float(level), settle)
        else:
            samples, _ = run_closed_stage(self.make_session, self.base, self.endpoints, int(level), seconds, timeout,
                                          float(setting(self.cfg, "think_time_ms")), self.sender)
            stats = summarize(samples, seconds, level, t_ms, None, settle)
        self.track_limited(samples, level)
        stats["t_start"], stats["t_end"] = started, time.time()
        if self.monitor:
            stats["resources"] = self.monitor.window(started + settle, stats["t_end"])
        return stats

    def start_level(self):
        return float(setting(self.cfg, "start_rps")) if self.model == "open" else int(setting(self.cfg, "start_concurrency"))

    def cap(self):
        return effective_cap(self.cfg)

    def ramp(self, progress=None):
        seconds, settle = float(setting(self.cfg, "step_seconds")), float(setting(self.cfg, "settle_seconds"))
        warmup = float(setting(self.cfg, "warmup_seconds"))
        if warmup > 0:
            self.stage(self.start_level(), warmup, 0.0)  # discarded on purpose
        history, level = self.history, min(self.start_level(), self.cap())
        while True:
            history.append(self.stage(level, seconds, settle))
            if progress:
                progress(history[-1])
            reason = decide_stop(history, self.cfg)
            if reason:
                return history, reason
            level = next_level(level, float(setting(self.cfg, "growth")), self.cap(), self.model != "open")

    def refine(self, reason, progress=None):
        """Bisect between the best passing stage and the failing one; the history ends up ordered by load."""
        steps = int(setting(self.cfg, "refine_steps"))
        best = best_stage(self.history, self.cfg)
        if reason not in REFINE_REASONS or steps <= 0 or not best:
            return
        self.bisect(best["level"], self.history[-1]["level"], progress)

    def bisect(self, low, high, progress=None, recover=None):
        """`refine_steps` single stages between a passing load `low` and a failing load `high`, kept in the
        history as refinement stages; `recover` runs before each one. The history ends up ordered by load."""
        seconds, settle = float(setting(self.cfg, "step_seconds")), float(setting(self.cfg, "settle_seconds"))
        for _ in range(int(setting(self.cfg, "refine_steps"))):
            level = refine_level(low, high, self.model != "open")
            if level is None:
                break
            if recover:
                recover()
            stage = self.stage(level, seconds, settle)
            stage["refine"] = True
            self.history.append(stage)
            if progress:
                progress(stage)
            if stage_passes(stage, self.cfg):
                low = level
            else:
                high = level
        self.history.sort(key=lambda s: s["level"])

    def confirm(self, best, recover=None, progress=None):
        """Repeat the best load. When the repeats break the error or latency limit, bisect the gap between that load
        and the next lower passing stage (`refine_steps` single stages), then confirm the highest passing stage below
        the failed load; at most `confirm_retries` further attempts. `recover` waits until the service answers
        normally before each attempt and stage, so the overload of the ramp does not spill into the confirmation."""
        runs = int(setting(self.cfg, "confirm_runs"))
        if not best or runs <= 0:
            return None
        seconds, settle = float(setting(self.cfg, "confirm_seconds")), float(setting(self.cfg, "settle_seconds"))
        retries = max(0, int(setting(self.cfg, "confirm_retries")))
        attempts, summary, stage = [], None, best
        while True:
            if recover:
                recover()
            summary = confirm_summary([self.stage(stage["level"], seconds, settle) for _ in range(runs)])
            summary["level"], summary["ok"] = stage["level"], confirm_passes(summary, self.cfg)
            attempts.append({k: summary[k] for k in ("level", "ok", "median_rps", "median_p95", "median_error_rate",
                                                     "cv")})
            if summary["ok"] or len(attempts) > retries:
                break
            failed = stage["level"]
            below = [s for s in self.history if s["level"] < failed and stage_passes(s, self.cfg)]
            if not below:
                break
            self.bisect(max(s["level"] for s in below), failed, progress, recover)
            below = [s for s in self.history if s["level"] < failed and stage_passes(s, self.cfg)]
            stage = max(below, key=lambda s: s["level"])
        summary["attempts"] = attempts
        return summary

    def windows(self, level, seconds, window_seconds):
        """Consecutive windows at one load; each window is a measured stage without settle time."""
        out, t = [], 0.0
        for _ in range(max(1, int(seconds // window_seconds))):
            w = self.stage(level, window_seconds, 0.0)
            t += window_seconds
            out.append({"end": round(t, 1), "rps": w["rps"], "p95": w["p95"], "error_rate": w["error_rate"],
                        "resources": w.get("resources") or {}})
        return out

    def soak(self, level_capacity):
        soak = block(self.cfg, "soak", SOAK_DEFAULTS)
        if not soak["enabled"] or not level_capacity:
            return None
        if self.model == "open":
            level = min(self.cap(), round(level_capacity * float(soak["rate_share"]), 1))
        else:
            level = min(self.cap(), max(1, int(level_capacity * float(soak["rate_share"]))))
        windows = self.windows(level, float(soak["seconds"]), float(soak["window_seconds"]))
        return {"level": level, "seconds": float(soak["seconds"]), "windows": windows, "drift": soak_drift(windows),
                "max_drift": float(soak["max_drift"]), "error_rate": max(w["error_rate"] for w in windows)}

    def spike(self, level_capacity):
        spike = block(self.cfg, "spike", SPIKE_DEFAULTS)
        if not spike["enabled"] or not level_capacity or self.model != "open":
            return None
        base_level = round(level_capacity * float(spike["baseline_share"]), 1)
        peak = min(self.cap(), round(level_capacity * float(spike["multiplier"]), 1))
        before = self.windows(base_level, float(spike["baseline_seconds"]), 5.0)
        baseline_p95 = statistics.fmean(w["p95"] for w in before)
        during = self.stage(peak, float(spike["seconds"]), 0.0)
        after = self.windows(base_level, float(spike["recovery_window_seconds"]), 5.0)
        return {"baseline_level": base_level, "peak_level": peak, "baseline_p95": round(baseline_p95, 1),
                "peak": {k: during[k] for k in ("rps", "p95", "p99", "error_rate", "limited_rate")},
                "before": before, "after": after, "recovery_seconds": spike_recovery(after, baseline_p95),
                "recovery_window": float(spike["recovery_window_seconds"])}

    def limiter_probe(self):
        """Rate limiter phase: one stage above the known limit, or a record of why it did not run, or None when off."""
        probe = probe_settings(self.cfg)
        limit = limit_rate(rate_limit_settings(self.cfg))
        if not probe["enabled"]:
            return None
        if self.model != "open":
            return {"skipped": "model"}
        if limit is None:
            return {"skipped": "limit"}
        # Bounded by the agreed maximum (plan.max_load), not by the ramp's max_rps: going above the service's
        # capacity is the point of this phase. Without an agreed maximum, max_rps is the bound.
        agreed = agreed_max_load(self.cfg)
        bound = agreed if agreed is not None else float(setting(self.cfg, "max_rps"))
        level = min(bound, round(limit * float(probe["multiplier"]), 1))
        if level <= limit:
            return {"skipped": "cap", "level": level, "limit_rps": limit}
        wanted = {str(x) for x in probe.get("endpoints") or []}
        chosen = [e for e in self.endpoints if not wanted or {e.get("name"), e.get("path")} & wanted]
        if not chosen:
            return {"skipped": "endpoints"}
        seconds, settle = float(probe["seconds"]), float(setting(self.cfg, "settle_seconds"))
        saved, self.endpoints = self.endpoints, chosen
        try:
            stage = self.stage(level, seconds, settle)
        finally:
            self.endpoints = saved
        stage["first_limited"] = self.stage_first_limited
        stage["endpoint_names"] = [e.get("name") or e["path"] for e in chosen]
        stage["multiplier"], stage["limit_rps"] = float(probe["multiplier"]), limit
        return stage


# ── rows and summary ────────────────────────────────────────────────────────
REASON_TEXT = {
    "errors": "tingkat error melewati batas",
    "latency": "latency p95 melewati batas",
    "behind": "sistem tidak lagi menyelesaikan laju yang ditawarkan",
    "plateau": "throughput tidak naik lagi (jenuh)",
    "limited": "rate limiter membalas 429, kapasitas di baliknya tidak terukur",
    "cap": "batas atas beban tercapai sebelum sistem jenuh",
    "agreed_cap": "batas beban yang disepakati tercapai sebelum sistem jenuh",
    "aborted": "pengujian dihentikan manual oleh penguji",
}
CRITERION_TEXT = {"capacity": "kapasitas", "p95": "latency p95", "error": "tingkat error"}


def level_unit(model):
    return "request/detik" if model == "open" else "pengguna paralel"


def stage_row(index, stage, url, model):
    note = (f"{stage['rps']} RPS selesai, p50 {stage['p50']:g} ms, p95 {stage['p95']:g} ms, p99 {stage['p99']:g} ms, "
            f"error {stage['error_rate'] * 100:.1f}%, dibatasi 429 {stage['limited_rate'] * 100:.1f}%.")
    label = f"beban: tahap {index}, {stage['level']:g} {level_unit(model)}"
    if stage.get("refine"):
        label += " (penyempurnaan)"
    return {"check": label, "status": None, "ok": True,
            "note": note, "url": url, "kind": "load"}


def build_rows(history, reason, cfg, recovered, url, confirmed=None, soak=None, spike=None, acceptance=()):
    model = setting(cfg, "model")
    rows = [stage_row(i, s, url, model) for i, s in enumerate(history, 1)]
    best = capacity_stage(history, cfg, confirmed)
    if best and confirmed and not confirmed_ok(confirmed):
        note = (f"Tahap ramp terbaik {best['rps']} RPS pada beban {best['level']:g} {level_unit(model)} tidak "
                f"terkonfirmasi oleh pengulangan. Pengujian berhenti karena {REASON_TEXT.get(reason, reason)}.")
    elif best:
        note = (f"Kapasitas maksimum terukur {best['rps']} RPS pada beban {best['level']:g} {level_unit(model)}, "
                f"p95 {best['p95']:g} ms. Pengujian berhenti karena {REASON_TEXT.get(reason, reason)}.")
    else:
        note = f"Tidak ada tahap yang lolos batas error dan latency. Pengujian berhenti karena {REASON_TEXT.get(reason, reason)}."
    rows.append({"check": "beban: kapasitas maksimum", "status": None, "ok": True, "note": note, "url": url, "kind": "load"})
    if confirmed:
        stable = confirmed["cv"] <= float(setting(cfg, "stable_cv"))
        failed = "".join(f"Konfirmasi pada beban {a['level']:g} gagal (median error {a['median_error_rate'] * 100:.1f}%, "
                         f"p95 {a['median_p95']:g} ms). " for a in confirmed.get("attempts", []) if not a["ok"])
        level = f" pada beban {confirmed['level']:g}" if confirmed.get("level") is not None else ""
        verdict = ("" if confirmed_ok(confirmed) else
                   "Kapasitas maksimum tidak terkonfirmasi: setiap percobaan melewati batas error atau latency. ")
        rows.append({"check": "beban: konfirmasi kapasitas", "status": None, "ok": True, "url": url, "kind": "load",
                     "note": (f"{failed}{verdict}Median {confirmed['median_rps']} RPS{level} dari "
                              f"{len(confirmed['runs'])} pengulangan "
                              f"(rentang {confirmed['min_rps']} sampai {confirmed['max_rps']}, koefisien variasi "
                              f"{confirmed['cv'] * 100:.1f}%): "
                              f"{'stabil' if stable else 'tidak stabil, ulangi pengujian di lingkungan yang lebih tenang'}.")})
    for crit in acceptance:
        if crit["ok"] is None:
            continue
        rows.append({"check": f"beban: kriteria penerimaan, {CRITERION_TEXT[crit['criterion']]}", "status": None,
                     "ok": crit["ok"], "url": url, "kind": "load-below-target",
                     "note": f"Nilai terukur {crit['value']:g} terhadap batas {crit['limit']:g}: "
                             f"{'memenuhi' if crit['ok'] else 'tidak memenuhi'}."})
    if soak:
        ok = soak["drift"] <= soak["max_drift"] and soak["error_rate"] <= float(setting(cfg, "max_error_rate"))
        rows.append({"check": "beban: ketahanan beban berkelanjutan (soak)", "status": None, "ok": ok, "url": url,
                     "kind": "load-degradation",
                     "note": (f"Pada beban {soak['level']:g} {level_unit(model)} selama {soak['seconds']:g} detik, "
                              f"latency p95 berubah {soak['drift'] * 100:+.0f}% dan error maksimum "
                              f"{soak['error_rate'] * 100:.1f}%: {'stabil' if ok else 'terjadi degradasi'}.")})
    if spike:
        rec = spike["recovery_seconds"]
        rows.append({"check": "beban: pemulihan setelah lonjakan", "status": None, "ok": rec is not None, "url": url,
                     "kind": "load-unrecovered",
                     "note": (f"Setelah lonjakan ke {spike['peak_level']:g} request/detik, latency kembali ke dasar "
                              f"dalam {rec:g} detik." if rec is not None else
                              f"Setelah lonjakan ke {spike['peak_level']:g} request/detik, latency belum kembali ke "
                              f"dasar dalam {spike['recovery_window']:g} detik.")})
    if recovered is None:  # the recovery probe was interrupted
        return rows
    rows.append({"check": "beban: pemulihan setelah beban maksimum", "status": None, "ok": recovered,
                 "url": url, "kind": "load-unrecovered",
                 "note": ("Layanan kembali menjawab normal setelah beban dihentikan." if recovered else
                          f"Layanan belum menjawab normal {setting(cfg, 'recovery_seconds')} detik setelah beban "
                          "dihentikan; tidak pulih sendiri dari beban maksimum.")})
    return rows


def capacity_summary(cfg, history, reason, started, finished, confirmed=None, soak=None, spike=None, acceptance=(),
                     recovered=True):
    """Everything the report needs beyond the stage table: plan, parameters, environment and derived numbers."""
    best = capacity_stage(history, cfg, confirmed)
    if confirmed:
        capacity = confirmed["median_rps"] if confirmed_ok(confirmed) else None
    else:
        capacity = best["rps"] if best else None
    model = setting(cfg, "model")
    mode = engagement(cfg)
    acc = cfg.get("acceptance") or {}
    target = acc.get("target_rps", cfg.get("min_rps"))
    return {
        "engagement": mode, "topology": topology(cfg), "agreed_max_load": agreed_max_load(cfg),
        "headroom": round(capacity / float(target), 2) if (mode == "verification" and capacity and float(target)) else None,
        "proposed_acceptance": propose_acceptance(history, capacity) if mode == "baseline" else None,
        "stop_reason": reason, "model": model, "best": best, "confirmed": confirmed, "soak": soak, "spike": spike,
        "acceptance": list(acceptance), "capacity_rps": capacity, "recovered": recovered,
        "knee_level": knee(history), "client_bound": client_bound(history, model, cfg),
        "recommended_rps": round(capacity * SAFE_LOAD_SHARE, 1) if capacity else None, "safe_load_share": SAFE_LOAD_SHARE,
        "parameters": {**{key: setting(cfg, key) for key in DEFAULTS},
                       "soak": block(cfg, "soak", SOAK_DEFAULTS), "spike": block(cfg, "spike", SPIKE_DEFAULTS),
                       "acceptance": cfg.get("acceptance") or {},
                       "rate_limit": {k: rate_limit_settings(cfg)[k] for k in ("expected", "expected_requests",
                                                                               "window_seconds")}
                       | {"probe": probe_settings(cfg)},
                       "endpoints": [{"name": e.get("name") or e["path"], "method": e.get("method", "GET"),
                                      "path": e["path"], "weight": int(e.get("weight", 1))}
                                     for e in cfg.get("endpoints") or []]},
        "plan": cfg.get("plan") or {},
        "monitor_sources": [{"name": s.get("name"), "metrics": [m.get("key") for m in s.get("metrics") or []]}
                            for s in monitor_sources(cfg)],
        "environment": {"client_cpu_count": os.cpu_count(), "client_platform": platform.platform(),
                        "python": platform.python_version(), "target": cfg.get("base_url"),
                        "started": started.isoformat(timespec="seconds"),
                        "finished": finished.isoformat(timespec="seconds"),
                        "duration_seconds": round((finished - started).total_seconds())},
    }


def limit_rate(rl):
    """The configured limit in requests per second (`expected_requests` per `window_seconds`), or None."""
    if not rl.get("expected_requests"):
        return None
    return float(rl["expected_requests"]) / max(0.001, float(rl.get("window_seconds") or 1))


def exercised(engaged, first_limited, generator_bound, peak_sent, limit):
    """Whether the run actually put the limiter to the test.

    True when any HTTP 429 came back or the rate that reached the target went above the known limit; False when the
    generator fell behind or never sent faster than the limit; None when the limit is unknown.
    """
    if engaged or first_limited:
        return True
    if generator_bound:
        return False
    if limit is None:
        return None
    return peak_sent > limit


PROBE_KEYS = ("level", "offered_rps", "seconds", "requests", "rps", "sent_rps", "error_rate", "limited_rate", "p50",
              "p95", "p99", "classes", "first_limited", "endpoint_names", "multiplier", "limit_rps", "resources")


def probe_engaged(stage, limit):
    """The limiter held in its phase: HTTP 429 for at least half of the share that went over the limit."""
    sent = stage.get("sent_rps") or 0.0
    excess = max(0.0, 1.0 - limit / sent) if sent > 0 else 0.0
    return bool(stage["limited_rate"] > 0 and stage["limited_rate"] >= 0.5 * excess)


def limiter_status(cfg, runner, history, reason, probe=None, capacity=None):
    """How the rate limiter behaved during one run.

    With a rate limiter phase the verdict comes from that phase (load above the limit). Otherwise from the ramp: the
    limiter holds when the ramp stopped on HTTP 429.
    """
    rl = rate_limit_settings(cfg)
    if probe and not probe.get("skipped"):
        limit = probe["limit_rps"]
        bound = generator_lagged(probe, "open", int(setting(cfg, "max_workers")))
        engaged = probe_engaged(probe, limit)
        first = probe.get("first_limited")
        return {"phase": "probe", "engaged": engaged,
                "healthy": probe["error_rate"] <= float(setting(cfg, "max_error_rate")),
                "first_limited": first, "requests_sent": runner.sent, "max_error_rate": probe["error_rate"],
                "expected": bool(rl["expected"]), "expected_requests": rl["expected_requests"],
                "window_seconds": float(rl["window_seconds"]), "limit_rps": limit,
                "peak_sent_rps": probe.get("sent_rps", 0.0), "generator_bound": bound,
                "exercised": exercised(engaged, first, bound, probe.get("sent_rps", 0.0), limit),
                "capacity_rps": capacity, "probe": {k: probe.get(k) for k in PROBE_KEYS}, "note": rl["note"]}
    max_error = max((s["error_rate"] for s in history), default=0.0)
    peak_sent = max((s.get("sent_rps", 0.0) for s in history), default=0.0)
    limit = limit_rate(rl)
    bound = client_bound(history, setting(cfg, "model"), cfg)
    engaged = reason == "limited"
    return {"engaged": engaged, "healthy": max_error <= float(setting(cfg, "max_error_rate")),
            "first_limited": runner.first_limited, "requests_sent": runner.sent, "max_error_rate": max_error,
            "expected": bool(rl["expected"]), "expected_requests": rl["expected_requests"],
            "window_seconds": float(rl["window_seconds"]), "limit_rps": limit, "peak_sent_rps": peak_sent,
            "generator_bound": bound, "exercised": exercised(engaged, runner.first_limited, bound, peak_sent, limit),
            "capacity_rps": capacity, "probe_skipped": (probe or {}).get("skipped"), "note": rl["note"]}


PROBE_SKIPPED_TEXT = {
    "model": "fase ini hanya untuk model beban terbuka",
    "limit": "batas rate limiter tidak diketahui (rate_limit.expected_requests kosong)",
    "cap": "batas beban yang disepakati tidak melebihi batas rate limiter",
    "endpoints": "rate_limit.probe.endpoints tidak cocok dengan endpoint mana pun",
}


def probe_row(status, cfg, url):
    """Verdict row of the rate limiter phase, with the measured values."""
    p = status["probe"]
    err, lim = f"{p['error_rate'] * 100:.1f}", f"{p['limited_rate'] * 100:.1f}"
    expected = (f" Batas yang diharapkan {status['expected_requests']} request per "
                f"{status.get('window_seconds', 1):g} detik." if status.get("expected_requests") else "")
    head = (f"Fase uji rate limiter: beban {p['level']:g} request/detik ({p['multiplier']:g} kali batas "
            f"{p['limit_rps']:g} request/detik) selama {p['seconds']:g} detik, laju kirim {p['sent_rps']:g} "
            f"request/detik")
    cap = status.get("capacity_rps")
    above = (f" Batas rate limiter ({p['limit_rps']:g} request/detik) berada di atas kapasitas terukur ({cap:g} RPS), "
             f"sehingga request yang diloloskan rate limiter tetap melebihi kapasitas layanan."
             if cap and p["limit_rps"] > cap else "")
    if status["engaged"]:
        if status["healthy"]:
            ok, note = True, f"{head}: HTTP 429 untuk {lim}% request, error 5xx dan timeout {err}%. Rate limiter menahan."
        else:
            ok = not status["expected"]
            note = f"{head}: HTTP 429 untuk {lim}% request, tetapi error 5xx dan timeout {err}%.{above}"
    elif status.get("first_limited") and not status["healthy"]:
        ok = not status["expected"]
        note = (f"{head}: HTTP 429 hanya {lim}% request, sedangkan error 5xx dan timeout {err}%; layanan gagal "
                f"sebelum pembatasan menjadi dominan.{above}")
    elif status.get("exercised") is False:
        ok = True
        note = (f"{head}: rate limiter tidak teruji, karena laju yang sampai ke target tidak melewati batasnya "
                f"(error 5xx dan timeout {err}%).")
    else:
        ok = not status["expected"]
        note = f"{head}: tidak ada HTTP 429 yang dominan ({lim}%), error 5xx dan timeout {err}%."
        note += (" Rate limiter yang diharapkan tidak menahan banjir request dari satu klien." if status["expected"]
                 else " Target tidak dinyatakan memakai rate limiter.")
    return {"check": "beban: rate limiter (allowlist tidak aktif)", "status": None, "ok": ok, "note": note + expected,
            "url": url, "kind": "load-no-ratelimit"}


def limiter_row(status, history, reason, cfg, url):
    """The verdict row of a run without allowlist: does the limiter hold, and does the service stay healthy."""
    if status.get("phase") == "probe":
        return probe_row(status, cfg, url)
    row = ramp_limiter_row(status, history, reason, cfg, url)
    skipped = status.get("probe_skipped")
    if skipped:
        row["note"] += f" Fase uji rate limiter tidak dijalankan: {PROBE_SKIPPED_TEXT.get(skipped, skipped)}."
    return row


def ramp_limiter_row(status, history, reason, cfg, url):
    """Verdict of the limiter judged from the ramp, when no rate limiter phase ran."""
    unit = level_unit(setting(cfg, "model"))
    first = status["first_limited"]
    top = history[-1]["level"] if history else 0
    err = f"{status['max_error_rate'] * 100:.1f}"
    expected = (f" Batas yang diharapkan {status['expected_requests']} request per "
                f"{status.get('window_seconds', 1):g} detik." if status.get("expected_requests") else "")
    if status["engaged"] and first:
        held = (f"Rate limiter menahan klien tunggal dengan HTTP 429 mulai request ke-{first['request']} pada beban "
                f"{first['level']:g} {unit}")
        if status["healthy"]:
            ok, note = True, f"{held}; error 5xx dan timeout maksimum {err}%.{expected}"
        else:
            limit = f"{float(setting(cfg, 'max_error_rate')) * 100:g}"
            ok, note = False, f"{held}, tetapi error 5xx dan timeout mencapai {err}% (batas {limit}%).{expected}"
    elif first and not status["healthy"]:
        # Some 429, but the service broke down before limiting became dominant: the limit is above its capacity.
        ok = not status["expected"]
        note = (f"Rate limiter mulai membalas HTTP 429 pada request ke-{first['request']} pada beban "
                f"{first['level']:g} {unit}, tetapi layanan sudah gagal lebih dulu (error 5xx dan timeout {err}%) "
                f"sebelum pembatasan menjadi dominan. Pengujian berhenti karena {REASON_TEXT.get(reason, reason)}. "
                f"Batas rate limiter berada di atas kapasitas layanan sehingga tidak melindunginya.{expected}")
    elif status.get("exercised") is False:
        # Not a verdict on the limiter: the load that reached the target never went above its limit.
        ok = True
        sent = f"{status.get('peak_sent_rps', 0):g}"
        why = ("generator beban tertinggal dari laju yang ditawarkan" if status.get("generator_bound") else
               f"laju kirim tertinggi tidak melewati batas {status['limit_rps']:g} request/detik")
        note = (f"Rate limiter tidak teruji: {why}, sehingga laju yang sampai ke target ({sent} request/detik) tidak "
                f"cukup untuk memicunya. Hasil ini bukan bukti ada atau tidaknya rate limiter.{expected}")
    else:
        ok = not status["expected"]
        note = (f"Tidak ada HTTP 429 yang dominan sampai beban {top:g} {unit} ({status['requests_sent']} request). "
                f"Pengujian berhenti karena {REASON_TEXT.get(reason, reason)}.")
        note += (" Rate limiter yang diharapkan tidak menahan banjir request dari satu klien." if status["expected"]
                 else " Target tidak dinyatakan memakai rate limiter; uji ini tidak membuktikan ada atau tidaknya "
                      "rate limiter.")
    return {"check": "beban: rate limiter (allowlist tidak aktif)", "status": None, "ok": ok, "note": note,
            "url": url, "kind": "load-no-ratelimit"}


def detect_stack(make_session, base, cfg):
    """Technology the target announces (Server, X-Powered-By, Via, TLS version) from one request; {} when it fails."""
    try:
        sess = make_session()
        first = (cfg.get("endpoints") or [{}])[0].get("path", "/")
        resp = sess.get(base.rstrip("/") + first, timeout=10, allow_redirects=True)
        return STACK.detect(base, resp.headers, getattr(sess, "verify", True) is False)
    except Exception:  # noqa: BLE001  (best effort: the test result does not depend on it)
        return {}


def run_all(cfg, base, make_session, sender=send, probe=probe_recovery, progress=None,
            condition="without-allowlist"):
    """One run under one rate limiter condition. Returns (rows, history, reason, capacity summary)."""
    # Metrics are read with a plain session: the target's Authorization header must not reach the exporter.
    monitor = Monitor(cfg, lambda: _session({}, getattr(make_session(), "verify", True) is False))
    monitor.start()
    started = datetime.now(timezone.utc)
    runner = Runner(cfg, base, make_session, sender, monitor)
    try:
        confirmed = soak = spike = phase = None
        try:
            history, reason = runner.ramp(progress)
            runner.refine(reason, progress)
            best = best_stage(history, cfg)
            # Behind a rate limiter, repeating the load would only measure the limiter again.
            measured = None if reason == "limited" else best
            endpoint = (cfg.get("endpoints") or [None])[0]
            recover = (lambda: probe(make_session, base, endpoint, cfg, sender)) if endpoint else None
            confirmed = runner.confirm(measured, recover, progress)
            if measured is None:
                level_capacity = None
            elif runner.model == "open":
                # An unconfirmed capacity still leaves the rate served in the last attempt as the soak/spike base.
                level_capacity = confirmed["median_rps"] if confirmed else measured["rps"]
            else:
                level_capacity = confirmed["level"] if confirmed_ok(confirmed) else measured["level"]
            soak = runner.soak(level_capacity)
            spike = runner.spike(level_capacity)
            if condition == "without-allowlist":
                phase = runner.limiter_probe()
        except KeyboardInterrupt:
            history, reason = runner.history, "aborted"
            best = best_stage(history, cfg)
        try:
            recovered = probe(make_session, base, (cfg.get("endpoints") or [])[0], cfg, sender)
        except KeyboardInterrupt:
            recovered = None
    finally:
        monitor.stop()
    finished = datetime.now(timezone.utc)
    best = capacity_stage(history, cfg, confirmed)
    acceptance = evaluate_acceptance(cfg, history, best, confirmed)
    url = f"{base} ({len(cfg.get('endpoints') or [])} endpoint)"
    rows = build_rows(history, reason, cfg, recovered, url, confirmed, soak, spike, acceptance)
    summary = capacity_summary(cfg, history, reason, started, finished, confirmed, soak, spike, acceptance, recovered)
    summary["environment"]["stack"] = detect_stack(make_session, base, cfg)
    status = limiter_status(cfg, runner, history, reason, phase, summary["capacity_rps"])
    summary["condition"], summary["rate_limit"] = condition, status
    if condition == "without-allowlist":
        rows.append(limiter_row(status, history, reason, cfg, url))
    for row in rows:
        row["condition"] = condition
    return rows, history, reason, summary


def switch_allowlist(cfg, on, run=subprocess.run, ask=input, sleep=time.sleep):
    """Turn the generator allowlist on the target on or off: the configured command, else the operator."""
    rl = rate_limit_settings(cfg)
    key = "allowlist_on" if on else "allowlist_off"
    action = "mengaktifkan" if on else "menonaktifkan"
    if rl[key]:
        print(f"Allowlist: {action} lewat rate_limit.{key}", flush=True)
        result = run(rl[key], shell=True, timeout=600)
        if result.returncode != 0:
            raise RuntimeError(f"Perintah rate_limit.{key} gagal (kode keluar {result.returncode}).")
    else:
        ask(f"Silakan {action} allowlist generator beban pada target, lalu tekan Enter untuk melanjutkan... ")
    sleep(float(rl["switch_wait_seconds"]))


def can_switch(cfg, interactive):
    rl = rate_limit_settings(cfg)
    return interactive or bool(rl["allowlist_on"] and rl["allowlist_off"])


def compose_output(runs):
    """The JSON output: the primary run at the top level (with-allowlist when present), every run under `runs`.

    The results hold the rows of the primary run plus the rate limiter verdict of the run without allowlist, so a
    finding in either condition reaches the report.
    """
    primary = "with-allowlist" if "with-allowlist" in runs else "without-allowlist"
    main_run = runs[primary]
    results = list(main_run["results"])
    other = runs.get("without-allowlist") if primary == "with-allowlist" else None
    if other:
        results += [r for r in other["results"] if r.get("kind") == "load-no-ratelimit"]
    failures = sum(1 for r in results if not r["ok"])
    return {"module": "load", "failures": failures, "primary": primary, "stop_reason": main_run["stop_reason"],
            "stages": main_run["stages"], "results": results, "capacity": main_run["capacity"], "runs": runs}


def previous_runs(path, base):
    """Runs of an earlier output against the same target, so single-condition runs add up in one report."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    runs = data.get("runs") if data.get("module") == "load" else None
    if not isinstance(runs, dict):
        return {}
    return {k: v for k, v in runs.items()
            if k in CONDITIONS and (v.get("capacity") or {}).get("environment", {}).get("target", "").rstrip("/") == base}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Uji kapasitas: naikkan beban sampai batas maksimum sistem.")
    ap.add_argument("--config", default=str(Path(__file__).with_name("load.yml")))
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--scenario", choices=SCENARIOS,
                    help="kondisi rate limiter: without-allowlist (bawaan), with-allowlist, atau both")
    args = ap.parse_args(argv)
    if not Path(args.config).exists():
        print(f"Config tidak ditemukan: {args.config}", file=sys.stderr)
        return 2
    if _throttle.active():
        print("Modul load dinonaktifkan di mode bounty: uji kapasitas adalah serangan DoS terkontrol.", file=sys.stderr)
        return 2
    cfg = expand(yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {})
    try:
        cfg["acceptance"] = resolve_acceptance(cfg.get("acceptance"))
    except (TypeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if not cfg.get("base_url") or not cfg.get("endpoints"):
        print("base_url dan endpoints wajib diisi di config.", file=sys.stderr)
        return 2
    try:
        chosen = scenario(cfg, args.scenario)
        if setting(cfg, "engine") not in ENGINES:
            raise ValueError(f"engine tidak dikenal: {setting(cfg, 'engine')} (pilih {', '.join(ENGINES)})")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if topology(cfg) != "same-host" and not (cfg.get("plan") or {}).get("approval"):
        print("Ditolak: target bukan loopback dan plan.approval kosong. Uji kapasitas adalah DoS terkontrol; isi "
              "plan.approval dengan referensi persetujuan tertulis pemilik sistem (nomor surat, tiket, atau email).",
              file=sys.stderr)
        return 2
    if chosen == "both" and not can_switch(cfg, sys.stdin.isatty()):
        print("Skenario both butuh rate_limit.allowlist_on dan rate_limit.allowlist_off, atau terminal interaktif "
              "agar operator dapat mengubah allowlist di antara kedua run.", file=sys.stderr)
        return 2
    base = cfg["base_url"].rstrip("/")
    if topology(cfg) == "same-host":
        print("PERINGATAN: generator beban berjalan di host target; generator berebut CPU dan memori dengan sistem "
              "yang diuji sehingga hasilnya bias. Gunakan mesin generator terpisah untuk uji formal.", file=sys.stderr)
    if engagement(cfg) == "baseline":
        print("CATATAN: kriteria penerimaan belum disepakati (acceptance.concurrent_users atau acceptance.target_rps); "
              "ini uji garis dasar dan laporan akan mengusulkan kriteria.", file=sys.stderr)
    auth, insecure = cfg.get("auth") or {}, os.environ.get("SAK_INSECURE_TLS") == "1"
    problems = check_monitor(cfg, _session({}, insecure))
    if problems:
        print("Ditolak: node_exporter adalah syarat uji kapasitas, agar titik jenuh dapat dikaitkan dengan CPU dan "
              "memori server serta seluruh bagian laporan terisi.\n  - " + "\n  - ".join(problems), file=sys.stderr)
        return 2
    runs, allowlist_on = {}, False
    try:
        for condition in conditions_of(chosen):
            if chosen == "both":
                turning_on = condition == "with-allowlist"
                # Mark it on before the command runs: a command that fails halfway can leave the
                # allowlist on, and the finally block must still turn it off.
                allowlist_on = allowlist_on or turning_on
                switch_allowlist(cfg, turning_on)
                allowlist_on = turning_on
            label = "allowlist aktif" if condition == "with-allowlist" else "allowlist tidak aktif"
            print(f"Kondisi: {label}", flush=True)
            rows, history, reason, summary = run_all(
                cfg, base, lambda: _session(auth, insecure), condition=condition,
                progress=lambda s: print(f"  tahap {s['level']:g}: {s['rps']} RPS, p95 {s['p95']:g} ms, "
                                         f"error {s['error_rate'] * 100:.1f}%, 429 {s['limited_rate'] * 100:.1f}%",
                                         flush=True))
            runs[condition] = {"condition": condition, "stop_reason": reason, "stages": history, "results": rows,
                               "capacity": summary}
            if reason == "aborted":
                break
    finally:
        if allowlist_on:
            switch_allowlist(cfg, False)
    if not runs:
        return 2
    merged = {**previous_runs(args.json_out, base), **runs} if args.json_out else runs
    out = compose_output(merged)
    for r in out["results"]:
        print(f"[{C.tag('PASS' if r['ok'] else 'FAIL')}] {r['check']} — {r['note']}")
    print(f"\n{len(out['results'])} cek, {out['failures']} temuan.")
    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    return 1 if out["failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
