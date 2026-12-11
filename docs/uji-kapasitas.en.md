# Capacity Test Guide (module `load`)

[Bahasa Indonesia](uji-kapasitas.md) · [Deutsch](uji-kapasitas.de.md)

The `load` module raises the load stage by stage until the system reaches its limit, confirms the maximum capacity with repeated runs, and writes a report laid out as a test completion report (ISO/IEC/IEEE 29119-3). This guide describes the procedure consultants commonly follow: rules of engagement, where the load generator runs, how to proceed with or without an agreed capacity, preparation, execution, aborting, and reading the report.

## When to use this module

- Find the maximum capacity of the system and the point where performance starts to degrade (baseline test).
- Verify that the system meets agreed non-functional requirements (NFR) or an SLA (verification test).
- Check resilience under sustained load (soak) and recovery after a spike.
- Compare the capacity before and after an architecture change, a major dependency upgrade or an infrastructure change.

A capacity test is a controlled Denial of Service (DoS). The module is therefore not run by `audit.py all` nor by the default runner pipeline, it is disabled in bounty mode, and it refuses any non-loopback target while `plan.approval` is empty.

## Rules of engagement

Before the test, agree in writing with the system owner:

| Item | Content | Configuration key |
|---|---|---|
| Approval | Letter, ticket or email reference of the system owner's approval | `plan.approval` |
| Time window | Date and time of the test, preferably outside peak hours | `plan.window` |
| Load ceiling | Highest load allowed; no phase goes above it | `plan.max_load` |
| Scope | Endpoints tested and excluded; read-only requests only | `endpoints`, `plan.scope`, `plan.out_of_scope` |
| Acceptance criteria | Throughput target, p95 limit and error limit, if any | `acceptance` |
| Stop criteria | Error and latency limits that stop the test automatically | `max_error_rate`, `max_p95_ms` |
| Contacts | People responsible for the application, the infrastructure and the NOC/SOC during the test | recorded in the sign-off |
| Roles | Tester, reviewer and approver | `plan.tester`, `plan.reviewer`, `plan.approver` |

## Topology: where to run the test from

Where the load generator sits decides whether the measured figure is the capacity of the system or a limit of the test path.

| Topology (`plan.topology`) | Assessment | When to use |
|---|---|---|
| `same-network` | **Recommended** for a formal test | A separate machine (VM) in the same network or data center as the system, with enough resources (for example 4 vCPUs or more), hitting the same entry point as the users (domain and reverse proxy) |
| `remote-internet` | Complementary | Measures the user experience from outside, including CDN and WAF; run it with a lower load ceiling and coordinate with the CDN or WAF provider |
| `remote-vpn` | Limited | When the system is reachable only through a VPN or tunnel; the VPN often saturates before the system |
| `same-host` | **Not recommended** | Only to try the module or diagnose a component; the generator competes with the application for CPU and memory and skips the user network path, so the report marks the result as biased |

The common pattern: one formal run from `same-network` for the application capacity, then if needed one run from `remote-internet` at a lower load for the end-to-end path. A tester laptop on Wi-Fi, VPN or WARP only suits small trials, because the laptop uplink saturates first. The report checks for this (Little's law and scheduling lag) and warns when the load generator was probably the bottleneck. The check looks at the stages that decide the result, the best passing stage and the first stage above it. Generator workers used up because the server answers slowly (offered rate × service time above the worker count) do not count as a weak generator: that is the server's queue reaching the generator.

## With or without an agreed capacity

**Agreement in place (verification test).** Fill `acceptance` with the concurrent active users at peak (`concurrent_users`); the throughput target is computed as users ÷ `request_interval_seconds` (default 10 s) × `headroom` (default 1.5), judged with a default p95 limit of 1000 ms and a default error limit of 1%. Each value can be overridden, or set `target_rps` directly. Also fill, when the system owner limits the load, `plan.max_load`. The report judges each criterion (met or not), computes the headroom (capacity divided by target), and turns any criterion that is not met into a finding. When `plan.max_load` is reached before the system saturates, the test stops with the reason "agreed load ceiling reached" and the report states the capacity as "at least this figure", not as the limit of the system. To learn the real limit, agree a higher ceiling or test on a production-like staging environment.

**No agreement (baseline test).** Leave `acceptance` out. The written approval and a safety limit (`max_rps`, or `plan.max_load` when given) remain mandatory, because a test without a limit is an attack. The result is informational, and the report proposes acceptance criteria from the measurement: a target of about 70% of the capacity, a p95 limit of 1.5 times the value measured at that load, and an error limit of 1%. Discuss the proposal with the system owner and use it as `acceptance` in the next verification test.

## Rate limiter and allowlist conditions

A rate limiter holds back a flood of requests from one source. Because the load generator is one source, the rate limiter condition decides what is measured. The module supports three scenarios (`rate_limit.scenario`):

| Scenario | Condition | What it proves |
|---|---|---|
| `without-allowlist` (default) | The generator goes through the rate limiter like any client | The rate limiter holds with HTTP 429 (the first limited request is recorded) and the service stays healthy without a rise in 5xx or timeouts |
| `with-allowlist` | The generator address is exempt from the rate limiter during the test window | The real capacity of the application behind the rate limiter |
| `both` | `with-allowlist` first, then the allowlist is switched off and `without-allowlist` runs | Both, plus proof that the rate limiter is active again after the test |

The scenario can be changed per run with the `SAK_LOAD_SCENARIO` environment variable. A run of one condition is merged with a run of the other condition against the same target, so the report still compares both when they run separately. Set `expected: true` when the target must have a rate limiter: a limiter that never holds becomes a finding. Without it, the result is informational. When the limiter already answered some HTTP 429 but the service failed first (5xx or timeouts over the limit before 429 dominated), the report says so separately: the rate limit lies above the capacity of the service, so it does not protect it.

The rate limiter only gets a verdict when it was actually exercised. The module records the sent rate per stage, the requests that actually left the generator, not the offered rate. Set `expected_requests` and `window_seconds` (default 1) to the limit configured on the target. When the highest sent rate stays under that limit, or the generator falls behind the offered rate, the report says the rate limiter was "not exercised" and raises no finding. Without `expected_requests` and without `expected: true`, the absence of HTTP 429 is reported as "not triggered", not as proof that there is no rate limiter.

To prove a rate limiter, the sent rate has to exceed its limit even when the backend behind it is already slow. The default generator engine (`engine: threads`) uses one thread per request in flight and runs out of CPU when hundreds of requests wait. Use `engine: async` (open model), one asyncio event loop with a keep-alive connection pool, with `max_workers` set to the rate times the worst service time, for example 150 requests/second × 5 seconds = 750. The async engine does not read proxy environment variables.

The capacity of the service and the rate limiter can be tested in one run with the rate limiter phase (`rate_limit.probe.enabled: true`). The phase runs after ramp, confirmation, soak, and spike in the condition without allowlist: one stage at `multiplier` times the limit (`expected_requests` / `window_seconds`, 1.5 times by default) for `seconds` seconds, within `plan.max_load`, on the endpoints chosen in `endpoints` (empty means the whole mix). The rate limiter verdict then comes from this phase, and the report shows its measured values: load, sent rate, HTTP 429, errors, latency, and the rate limit compared with the measured capacity. When the rate limit lies above the capacity and the service still fails, the report states that the rate limiter does not protect the service.

In the `both` scenario, `allowlist_on` and `allowlist_off` run on the generator machine to change the allowlist on the target, for example a script that fills the allowlist variable of the application and restarts the service. When both are empty, the module asks the operator to change it by hand. The allowlist is always switched off at the end, also when the test is aborted with Ctrl+C.

```
rate_limit:
  scenario: both
  expected: true
  expected_requests: 300
  allowlist_on: "./allowlist.sh on"
  allowlist_off: "./allowlist.sh off"
```

The allowlist holds only the generator address, applies only during the agreed window, and is recorded in `rate_limit.note` so it appears in the report. Rate limiters for login and anti-spam should not be exempted.

## Preparation

1. Obtain the written approval and record its reference in `plan.approval`.
2. Choose the environment. Prefer a production-like staging environment. Test production only with explicit approval, outside peak hours and with an agreed load ceiling.
3. Inform the NOC/SOC, the hosting provider and the WAF or CDN operator so the test traffic is not treated as an attack. To measure the application behind a rate limiter, ask for an exemption of the generator IP address in the test environment. Without it, what is measured is the rate limiter.
4. **Required:** install [node_exporter](https://github.com/prometheus/node_exporter) on the target server (port 9100 by default) and put its `/metrics` URL in `monitor.sources`. Without node_exporter `load` refuses to run, because the saturation point can not be tied to CPU and memory and the resource and bottleneck sections of the report stay empty. Before the first load is sent, the module checks every source: it must be reachable from the generator machine, answer in the Prometheus text format, and contain `node_cpu_seconds_total`, `node_memory_MemAvailable_bytes`, and `node_memory_MemTotal_bytes`. A source without a `metrics` list uses the default set (CPU, memory, `node_load1`); extra metrics, e.g. from postgres_exporter, must really exist on their endpoint. Metrics are read without the target's authentication header; restrict port 9100 to the generator machine during the test window.
5. Choose read-only endpoints, with weights that reflect the real access pattern.
6. Prepare a load generator with enough resources and keep its CPU use below about 70% during the test.
7. Start from a low load (`start_rps`) as a smoke test before the full ramp.

```
python audit.py --project my-app init load
```

The command above copies the example configuration to `tests/load/load.yml` in the project folder. Complete the `plan`, `endpoints`, and `monitor` blocks, and `acceptance` once it is agreed.

## Running the test

```
python audit.py --project my-app load
python audit.py --project my-app report
```

While running, each stage prints the load, RPS, p95 and error rate. The phases are: warm-up, the ramp until the first limit is met, refinement (when the ramp stopped on errors, latency or the system falling behind, the gap between the last passing and the failing stage is halved `refine_steps` times, 2 by default, to locate the capacity limit more precisely), capacity confirmation, soak and spike (on by default; turn off with `enabled: false`), then the recovery check. Example output with fictional data: [contoh-laporan-kapasitas.md](contoh-laporan-kapasitas.md) and [HTML](contoh-laporan-kapasitas-html.html). The result is written to separate reports, `reports/<prefix>-capacity-report-v<N>.html` and `.md`, with SVG charts named `<prefix>-capacity-report-v<N>-*.svg`. The pentest reports (`<prefix>-pentest-report-v<N>.*` and `<prefix>-pentest-slides-v<N>.html`) do not contain the capacity test, so the two reports can be handed over separately.

The pentest and the capacity test can be run in one command, e.g. `python audit.py --project my-app all,load`. The modules run in the listed order, and `all` never runs `load` by itself. Put `load` last so the test load does not disturb the pentest results.

## Aborting the test

- The ramp stops automatically at the first limit it meets: errors, p95 latency, the system falling behind the offered rate, flat throughput, HTTP 429, or the load ceiling.
- Press Ctrl+C once to stop at once. Requests not started yet are cancelled, the completed stages are still written to the report with the reason "aborted manually", and service recovery is checked. Press Ctrl+C again to skip the recovery check.
- Stop the test at once when the operations contact asks for it or monitoring shows an impact outside the scope.

## Reading the report

The capacity test chapter contains: the executive summary, objective and approach (including the engagement type, the agreed load ceiling and the topology), environment and parameters, acceptance criteria (or the proposal), ramp results with charts, capacity confirmation, soak and spike, rate limiter and allowlist conditions, server resource use, per endpoint figures, analysis, recommendations, risks and limitations, references to standards, a glossary and the sign-off sheet. The glossary explains every technical term used, such as throughput, percentile, Apdex, open model, coordinated omission, headroom, soak and spike.

Latency, errors and Apdex at the maximum capacity come from the same source as the capacity figure: the median of the confirmation runs, or the best ramp stage when no confirmation ran. The report names the source next to the values. The row on why the ramp stopped gives the value that crossed the limit, the load it happened at and the limit. The rate limiter verdict "triggered, but the service failed" means the rate limiter answered HTTP 429, yet the requests it let through still exceeded the service capacity.

The confirmation runs must hold the same error and latency limits as a ramp stage (`max_error_rate`, `max_p95_ms`, judged on the medians). Otherwise the gap between that load and the passing stage below it is bisected with `refine_steps` single stages, and the highest passing stage below the failed load is confirmed again, at most `confirm_retries` times (2 by default). This keeps the capacity from dropping far when the ramp stages are wide apart. Before each attempt and stage the module waits until the service answers normally again (`cooldown_seconds`, `recovery_seconds`), so the overload of the ramp does not spill into the confirmation. When no attempt holds the limits, the report states the maximum capacity as "not confirmed" and computes no operating ceiling; the capacity criterion is reported as not measurable.

## Limitations

- The capacity applies only to the environment, endpoint mix and topology that were tested.
- One Python-based generator suits hundreds of requests per second. For much higher loads, use several generator machines or a dedicated tool and compare the results.
- Without server metrics the cause of saturation is inferred from external behaviour only.
