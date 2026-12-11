[<img src="https://flagcdn.com/id.svg" width="18" alt="ID"> Indonesia](panduan-penggunaan.md) · **<img src="https://flagcdn.com/gb.svg" width="18" alt="EN"> English** · [<img src="https://flagcdn.com/de.svg" width="18" alt="DE"> Deutsch](panduan-penggunaan.de.md)

# Usage Guide

Step-by-step guide to running Ronda Sentinel, from installation to reading the report.
All commands use one entry point, `python audit.py <module>`, identical on Windows and Linux.

> Only for systems you own or have written permission to test.
> Testing without permission is against the law.

## 1. Prerequisites

| Requirement | Used for | Check |
|---|---|---|
| Python 3.10+ | All modules | `python --version` |
| Docker | `deps`, `zap`, `tls` (other modules do not need it) | `docker --version` |
| make (optional) | Short commands on Linux/macOS | `make --version` |
| Playwright (optional) | Browser cache verification in `clientleak` | `python -m playwright --version` |

Install Playwright with `pip install playwright`, then `python -m playwright install chromium`.

## 2. Install

```
git clone https://github.com/hadymaggot/ronda-sentinel.git
cd ronda-sentinel
pip install -r requirements.txt
```

## 3. Quick start: first scan in 5 minutes

These steps use the `headers` module: passive, pure Python, no Docker needed.

1. Create a project.

   ```
   python audit.py --project my-app init
   ```

   Expected: folder `projects/my-app/` with `config/targets.yml` and `reports/`.

2. Set `base_url` in `projects/my-app/config/targets.yml`.

   ```yaml
   base_url: "http://localhost:8080"
   ```

   Expected: the target points to your application (use dev/staging, not production).

3. Run the `headers` module.

   ```
   python audit.py --project my-app headers
   ```

   Expected: each header is marked `ok`, `MISS` (missing), or `LEAK` (discloses information); results are saved to `reports/headers.json`.

4. Build the report.

   ```
   python audit.py --project my-app report
   ```

   Expected: `projects/my-app/reports/my-app-pentest-report-v1.html`. Open it in a browser.

## 4. Configuration

The real `*.yml` files are already in `.gitignore`, so credentials are not committed.

### targets.yml

Main fields (full list in [config/targets.example.yml](../config/targets.example.yml)):

| Field | Description |
|---|---|
| `base_url` | Target base URL, e.g. `http://localhost:8080` |
| `openapi` | URL or path of the OpenAPI specification (for `zap api`) |
| `tls_host` | Host without scheme for the `tls` module |
| `header_probe_path` | Path for the `headers` module (default `/`) |
| `code_path` | Repository folder for the `deps` module |
| `docker_network` | Docker network for ZAP and testssl; required for `localhost` targets |
| `snapshot` | Data dump and restore around `zap api` and `zap full` |
| `report` | Author, company, report language (see section 8) |

### Per-module configuration

Each test module has its own config file, `tests/<folder>/<name>.yml`.
Copy it from the example with `init`, which never overwrites existing files:

```
python audit.py --project my-app init authz,upload,cors
```

- Without `--project`, copy manually: `tests/<folder>/<name>.example.yml` to `tests/<folder>/<name>.yml`.
- `all` skips modules without a config. Running such a module directly fails with a "not found" error.

### Credentials: environment variables only

Config files reference credentials as `${VARIABLE_NAME}`. The variable names are listed in each `.example.yml`.
A variable that is not set is silently replaced by an empty string.

```
export AUTHZ_ADMIN_USER="admin@example.com"
export AUTHZ_ADMIN_PASS="..."
```

```
$env:AUTHZ_ADMIN_USER = "admin@example.com"
$env:AUTHZ_ADMIN_PASS = "..."
```

The first block is for Linux/macOS, the second for Windows PowerShell.
For ZAP behind a login, set `ZAP_AUTH_HEADER` to `Authorization: Bearer <token>`.

To avoid retyping, `init` copies `config/env.example` to `.env` in the project folder; fill in the values without quotes. Before copying, `init` lists `.env` in the project folder's `.gitignore` and, when the folder is inside a git repository, checks it with `git check-ignore`. If `.env` turns out not to be ignored (e.g. a negation rule or an already committed file), `init` prints a warning; fix it before entering credentials. The same `.gitignore` check runs every time `audit.py --project` is used and `.env` exists, so older projects are covered too; an existing `.gitignore` only gets one `.env` line, and a missing one is created.
`audit.py` does not read `.env` by itself, so load the file into the terminal session before the audit:

```
set -a; . projects/<name>/.env; set +a
```

```
Get-Content projects\<name>\.env | ForEach-Object { if ($_ -match '^\s*([^#=\s]+)\s*=\s*(.*)$') { Set-Item "env:$($Matches[1])" $Matches[2] } }
```

### Authentication

| Mode | Config |
|---|---|
| Bearer/JWT or custom header | `auth.header` and `auth.value`, e.g. `value: "${TOKEN}"` with `TOKEN="Bearer xxx"` |
| Laravel Sanctum (session cookie + CSRF) | `auth.sanctum` (`enabled`, `csrf_path`, `origin`) and `auth.login` |

- In Sanctum mode, the runner fetches the CSRF cookie, logs in, and sends `X-XSRF-TOKEN` and `Origin` automatically.
- `origin` must match `SANCTUM_STATEFUL_DOMAINS` on the server.
- The `authz` module uses `auth.mode` (`bearer` or `session_cookie`) with a list of roles; see the examples in `tests/authz-matrix/`.

## 5. Running scans

```
python audit.py authz
python audit.py all
```

| Module | What it checks | Needs |
|---|---|---|
| `headers` | Missing or information-disclosing security headers | Live target |
| `tls` | Outdated TLS protocols and ciphers | Docker, live target |
| `deps` | Dependency CVEs (Trivy), SAST (semgrep), committed secrets (gitleaks) | Docker |
| `zap baseline` | OWASP ZAP passive scan | Docker, live target |
| `zap api` | ZAP active scan from OpenAPI; destructive | Docker, live target, `openapi` |
| `zap full` | ZAP active scan; destructive, only on your own environment | Docker, live target |
| `authz` | Per-role access control: privilege escalation, IDOR, forged headers, gateway bypass | Live target, config |
| `mass-assignment` | Mass assignment (BOPLA); destructive but reversible | Live target, config |
| `upload` | Rejection of malicious file uploads | Live target, config |
| `auth-policy` | Password strength and captcha regeneration | Live target, config |
| `clientleak` | Sensitive response caching, secrets in JS/HTML, source maps, exposed files | Live target, config |
| `cors` | CORS misconfiguration | Live target, config |
| `open-redirect` | Open redirect | Live target, config |
| `webstack` | Web server version from banner mapped to CVEs; non-destructive | Live target, config |
| `injection` | SQL injection (error, boolean, optional time-based); read-only probing | Live target, config |
| `cookie-flags` | Cookie attributes (HttpOnly, Secure, SameSite); passive | Live target, config |
| `response-leak` | Sensitive data, secrets, and stack traces in API responses; passive | Live target, config |
| `openapi-coverage` | Operations declared as protected but open without login | Live target, config |
| `ratelimit` | Rate limit, account lockout, account enumeration; uses a disposable test account | Live target, config |
| `session-mgmt` | Session revocation on logout and password change; disposable test account | Live target, config |
| `captcha` | Captcha type detection, answers leaked in the response; optional automated solver test (`solve`; for proof-of-work also replay and challenge parameter tampering), attempt limit (`attempt_limit`), and server-side enforcement (`enforcement`) | Live target, config |
| `jwt` | JWT weaknesses: alg none, missing exp, weak secret, forged tokens | Live target, config |
| `ssrf` | SSRF via a local canary listener | Live target, config |
| `role-escalation` | Granting roles above the actor's authority by creating and updating accounts; test accounts are deleted | Live target, config |
| `bola` | Access to objects of another tenant by an account of a different tenant | Live target, config |
| `llm-injection` | Prompt injection on LLM-based endpoints or directly on the model (canary token, system prompt markers, payloads that evade input filters) | Live target, config |
| `load` | Capacity test up to the maximum; not run by `all`, refuses a non-loopback target without `plan.approval` (see the [capacity test guide](uji-kapasitas.en.md)) | Live target, config, written approval |
| `recon` | Subdomain OSINT; active phases (port scan, nuclei) only when enabled | Recon tools installed, optional config |
| `report` | Builds the report from the results in `reports/` | Scan results |
| `rollback` | Restores destructive actions from the journal | Rollback journal |
| `baseline` | Freezes the current findings as the remediation form baseline | Scan results |
| `clean` | Deletes files in `reports/` | - |

- `all` runs `headers`, `deps`, `zap baseline`, every module whose config exists, and `recon` if `recon.yml` exists. It then builds the report and runs rollback.
- Each test module run on its own also builds the report automatically.
- Sub-commands: `zap baseline|api|full`, `deps gitleaks|semgrep|trivy` (one tool per run, saves memory).
- `recon` accepts free arguments: `python audit.py recon example.com -d osint -m fast --active`.
- Alternatives: `.\audit.ps1 <module>` on Windows (all modules), `make <target>` on Linux/macOS (only some modules; see `make help`).

## 6. Reading the report

After `report` or `all`, the results are in `reports/`:

| File | Content |
|---|---|
| `<prefix>-pentest-report-v<N>.html` | Full report: risk summary, alert list, instances as evidence, confidence, impact, severity justification, recommendation, references |
| `<prefix>-pentest-report-v<N>.md` | The same content in Markdown |
| `<prefix>-pentest-slides-v<N>.html` | Standalone slide deck for stakeholder briefings; navigate with the left/right arrows |
| `<prefix>-capacity-report-v<N>.html`, `.md` | Capacity test report (module `load`), separate from the pentest report; only present when the capacity test ran |
| `<prefix>-remediation-form-v<N>.html`, `.md` | Remediation form: the status of each finding after retests; only when there are findings (see below) |
| `evidence/` | Evidence screenshots (e.g. from `clientleak`); include it when sharing the report |

### Report file names

Every document follows `<prefix>-<document>-v<N>.<ext>`, for example `shop-api-pentest-report-v3.html`:

- `<prefix>`: `report.file_prefix` in `targets.yml`, else the target `name`, else the project folder name (lowercase, words joined with `-`).
- `<document>`: `pentest-report`, `pentest-slides`, `capacity-report`, or `remediation-form`. The HTML, Markdown, and slide formats of one document share the name and differ only in the extension.
- `<N>`: the document version. The remediation form carries the version of the pentest report it follows up. The capacity report charts carry the report name, e.g. `shop-api-capacity-report-v2-throughput.svg`.

`reports/` holds only the current version. Older versions and files with the names of earlier releases (`laporan.*`, `laporan-kapasitas.*`, `formulir-perbaikan.*`) are moved to `reports/archive/`, never deleted. The current file names are recorded in `reports/document-versions.json` (key `files`).

Severity: Critical, High, Medium, Low, Info. The "Kontrol yang Lolos (PASS)" section (passed controls) lists checks that behave correctly, as proof of coverage, not findings.

How to use the findings:

1. Start with Critical and High in the risk summary.
2. Verify each finding manually; automated results do not replace a pentest.
3. Apply the recommendation, then rerun the same module.
4. Lock the finding so it does not return (section 10).

Example output: [contoh-laporan.md](contoh-laporan.md) and [contoh-laporan.html](contoh-laporan.html).

### Remediation form

Each time the report is built and there are findings, the kit also writes `<prefix>-remediation-form-v<N>.html` and `.md`: an introduction, a remediation results table, details per finding (status, fix description, verification result, fix evidence, retest evidence), and a signature block. Without any finding no form is written.

- **Baseline.** The first findings are frozen automatically in `reports/baseline.json`. Once the original assessment is complete, run `python audit.py --project <name> baseline` so that every original finding becomes the reference. `clean` keeps this file.
- **Statuses are computed, not typed.** A baseline finding becomes *fixed* only when its module was run again after the baseline and no longer reports it. Findings that still appear or were not retested are *in progress*. The system owner can mark `status: accepted` (*risk accepted*); *fixed* cannot be set in config. Findings that appear after the baseline are listed as well.
- **Filled in from existing config.** System name and URL from `targets.yml`; IP address when written in `base_url` or `tls_host`; environment from `environment` in `targets.yml` or a dev/staging/prod label in the host name; system owner from `report.owner`; fixing team from `report.organization`; signer from `plan.approver` in the capacity test config; assessment dates from the times of the results frozen in the baseline.
- **Other fields** (document number, basis, fix descriptions, evidence images) come from `projects/<name>/config/remediation-form.yml` (copy `config/remediation-form.example.yml`). Anything not set is shown as an empty box to complete. Do not edit the form files directly: they are rewritten on every report build.

## 7. Rollback

Destructive modules (`mass-assignment`, `ratelimit`, `session-mgmt`, and `zap api` and `zap full` with `snapshot`) restore the target automatically as the final phase, after the report is built.

1. The runner records how to restore to `reports/rollback_journal.json` immediately after each write (crash-safe).
2. After the report is built, `audit.py` restores all changes.
3. The restore log is in `reports/rollback.json`.

If the automatic restore fails (e.g. the connection drops), repeat it:

```
python audit.py rollback
```

For `zap api` and `zap full`, a failed backup cancels the scan. Without a `snapshot` block, data changes cannot be restored.

## 8. Advanced options

The global options `--project`, `--color`, and `--lang` can be placed anywhere and apply to all modules.

### Multiple projects (in parallel)

Without `--project`, the kit uses `config/`, `tests/<module>/*.yml`, and `reports/` in the kit folder (one project).
Give each project its own folder so several projects can be audited at once from separate terminals:

```
python audit.py --project my-app init authz,upload
python audit.py --project my-app all
python audit.py --project client-b headers
```

- A bare name (e.g. `my-app`) means `projects/<name>/` inside the kit (already gitignored). An absolute or relative path means that folder.
- `init` copies `targets.example.yml` and the config of the named modules, and creates `reports/`.
- Equivalents: env `SAK_PROJECT_DIR`, `make <target> PROJECT=<name|folder>`, `.\audit.ps1 <module> -Project <name|folder>`.
- Credentials stay in environment variables, so each terminal can use different values.

When running concurrently:

- Trivy uses a shared DB cache (`~/.cache/sak-trivy`); parallel runs are queued by a file lock. Set `trivy_cache_dir` for a separate cache.
- ZAP full, Trivy, and semgrep are heavy on RAM; run them in turn if memory is limited.
- Never run two destructive modules against the same target at the same time.

### Running from any directory

`python audit.py` only works from the kit folder. From another folder, use the full path to `audit.py`.
The project folder can be anywhere because config is read from the project folder.

```
python C:\tools\ronda-sentinel\audit.py --project C:\Users\you\sak-projects\my-app all
& C:\tools\ronda-sentinel\audit.ps1 all -Project C:\Users\you\sak-projects\my-app
python3 /opt/ronda-sentinel/audit.py --project ~/sak-projects/my-app all
make -C /opt/ronda-sentinel all PROJECT=/home/you/sak-projects/my-app
```

Lines 1-2 are for Windows PowerShell, lines 3-4 for Linux/macOS. With `make -C`, use an absolute path because `make` changes into the kit folder.

The `sak` shortcut saves typing the long path. Install it once:

```
function sak { python C:\tools\ronda-sentinel\audit.py @args }
alias sak='python3 /opt/ronda-sentinel/audit.py'
sak --project C:\Users\you\sak-projects\my-app all
sak --project C:\Users\you\sak-projects\client-b headers
```

Add line 1 to your PowerShell profile (`notepad $PROFILE`), line 2 to `~/.bashrc` or `~/.zshrc`. Lines 3-4: usage from any folder.

A relative project path is resolved from the folder where you run the command. Keep project folders outside the kit folder so they are not lost when the kit folder is deleted.

### Bug bounty mode

For programs on HackerOne, Bugcrowd, Intigriti, and similar. Copy the scope and rate limit from the program page, then enable the `bounty:` block in the project's `targets.yml`.

```yaml
bounty:
  enabled: true
  in_scope: ["app.example.com", "*.example.com"]
  out_of_scope: ["admin.example.com"]
  max_rps: 5
  allow_active: []
```

- `in_scope` uses host names. `*.example.com` matches subdomains only, not the apex; list the apex separately. `out_of_scope` always wins.
- Every module refuses hosts outside the scope, including the `base_url` in a module config.
- Modules that send active traffic are refused: `injection`, `ratelimit`, `session-mgmt`, `mass-assignment`, `upload`, `ssrf`, `auth-policy`, `jwt`, `role-escalation`, `bola`, `llm-injection`, `zap api`/`zap full`, the port scan, nuclei, crawl, and fuzz phases of `recon`, and the `solve`, `attempt_limit`, and `enforcement` blocks of `captcha` (its passive part still runs). Add the name to `allow_active` (`recon-active`, `zap-api`, `zap-full`, `captcha-active` for the ones that are not a whole Python module) only if the program rules allow it. The `load` module is always refused in bounty mode, even when its name is in `allow_active`.
- `recon` drops out-of-scope subdomains before probing and passes `max_rps` to httpx (`-rl`).
- All Python modules are limited automatically, with no per-module configuration: every request (including each redirect and retry) is checked against the scope and paced so the total rate never exceeds `max_rps`, evenly spaced with no bursts. A redirect to a host outside the scope is blocked before it is sent. If the scope cannot be loaded, the module does not run at all.
- Exceptions: Docker tools (`zap` baseline and `tls`) only get the scope check, because `max_rps` cannot be enforced on a process outside Python. The browser cache check in `clientleak` is disabled in bounty mode because Chromium cannot be restricted without turning off the cache; evidence screenshots in `authz` still run through the guard.

Suggested flow:

```
python audit.py --project acme-h1 init recon,clientleak,cors,open-redirect,cookie-flags,response-leak,webstack
python audit.py --project acme-h1 scope https://app.example.com
python audit.py --project acme-h1 recon
python audit.py --project acme-h1 clientleak
```

`scope` without an argument prints the active scope; with a host or URL it answers *in scope* or *out of scope* (exit code 1). Scanner output is only a first map: verify manually and write a PoC before reporting, because automated findings are often marked duplicate.

### Report author and company

The "Operator" line in the HTML, Markdown, and slide reports comes from the `report:` block in `targets.yml`.
The Ronda Sentinel credit always stays on the "Alat" (tool) line.

```yaml
report:
  operator: "Jane Doe"
  organization: "Example Corp"      # "" hides the company
  contact: "audit@example.com"      # "" hides the contact
  # version: "2.0"                 # optional, see the document version below
```

- Fields left out fall back to the kit defaults: author "Sapto Hadi", company "PT. Wahana Reka Tekindo", contact "wahanarekatekindo@gmail.com" (the contact only applies to the default company). Fill in the block above so reports carry your identity.
- The options `--operator`, `--org`, and `--contact` override `targets.yml` and the env for one run, for example `python audit.py --operator "Jane Doe" --org "Example Corp" --contact audit@example.com report`. An empty value (`--org ""`) hides the field.
- Env `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, and `SAK_REPORT_CONTACT` override `targets.yml`. The older names `prepared_by` and `SAK_REPORT_AUTHOR` still work.
- The **document version** is numbered automatically from 1 and goes up by one each time a run changes the report content, for example after a fix and a rerun. Rerunning with the same result does not raise the number. The pentest report and the capacity report are numbered separately. The number is kept in `reports/document-versions.json`, which `clean` preserves; delete the file to start from 1 again. Set `version` in `targets.yml` to fix the number manually.

### Technology and environment in the report

The pentest report and the capacity report contain a *Technology and Environment* section, following consultancy reporting practice (PTES, NIST SP 800-115, OWASP WSTG, and the test environment of ISO/IEC/IEEE 29119-3). It has three groups, kept apart so it is clear what is proven and what is only stated:

- **Detected**: read directly from the target, namely the `Server`, `X-Powered-By`, and `Via` banners, the negotiated TLS version, and HTTP/2 (ALPN). The sources are the `headers`, `webstack`, and `load` modules. Every row names the *target* (`host:port`) of the service it belongs to.
- **Declared**: stated by the system owner, namely the `stack:` block of `targets.yml` and `plan.system` of the capacity test. The testing does not verify this part.
- **Test tools**: the versions of the tools that produced the data (OWASP ZAP, Trivy, semgrep, Gitleaks, testssl.sh), the kit version, and the Python version.

```yaml
stack:
  Database: "PostgreSQL 16"
  Cache: "Redis 7"
  Application: "Laravel 11"
```

**Microservice architectures.** Detection works per tested URL, so not every service is detected automatically. `headers` reads only `base_url`, and `load` reads only the first endpoint. With a gateway (for example Traefik), only the gateway is visible unless every directly exposed service is listed in `extra_targets` of `webstack.yml`. Internal components such as the database, cache, queue, and framework version are not visible from outside; state them in the `stack:` block.

**Masking versions.** The stack versions are valuable to an attacker. Use `--redact` (or `SAK_REDACT=1`, or `report.redact: true` in `targets.yml`) when the report goes to people outside the testing team:

```bash
python audit.py --project my-app --redact report
```

The version numbers of the *Detected* stack and of the *Test tools* are replaced by `[x.x.x]`, including the banner quotes in the findings of the `webstack` and `headers` modules. Component names, the TLS version, and HTTP/2 support stay, because the conclusions of the findings depend on them. The Trivy dependency tables, third-party tool text, and CVE numbers are not masked. Without the option the report shows the versions in full.

### Console colors

Colors appear only in an interactive terminal (`auto`) and never reach JSON files or reports.

| Method | Effect |
|---|---|
| `--color always` (or just `--color`) | Force on, also into a pipe |
| `--no-color` or `--color never` | Turn off |
| env `NO_COLOR=1` | Turn off |
| env `SAK_COLOR=always\|never\|auto` | Same as `--color`; overrides `NO_COLOR` and `FORCE_COLOR` |
| env `FORCE_COLOR=1` or `CLICOLOR_FORCE=1` | Force on |

Git Bash is often not detected as a terminal; use `--color always`.

### Language and technical terms

Technical terms stay in English and are set in italics in reports; the list is in `glosarium.yml` (id, en, de).

- Choose the language with `--lang id|en|de`, env `SAK_LANG`, or `report.language` in `targets.yml` (default `en`).
- The complete text catalog currently exists only for `id`; other languages use the `id` text with the chosen language's glossary.
- Details and how to add terms: [Glossary and language](glosarium.en.md).

## 9. CI integration

- `deps` is safe to run on every PR because it needs no live target. Its result is informational (exit code 0).
- Dynamic tests need a live target; run them on a schedule against dev/staging, not production.
- Credentials go through GitHub Secrets. Test modules return exit code 1 when there are failures.

Example pipeline: [security-audit.yml](../.github/workflows/security-audit.yml).

## 10. Turning findings into tests

To lock in a finding from a pentest report, see [temuan-to-test-mapping.en.md](temuan-to-test-mapping.en.md): it maps finding classes to modules and shows how to add the test case.

## 11. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `can't open file '...\audit.py'` | Run from outside the kit folder. Use the full path, `audit.ps1`, or the `sak` shortcut (section 8). |
| `config/targets.yml belum ada` or `<folder>\config\targets.yml belum ada (project: ...)` | Config not created or wrong project path. Run `python audit.py --project <name> init`. |
| `<config> belum ada - salin dari contoh .example-nya` | Module config missing. Run `init <module>` or copy the `.example.yml` file. |
| `Docker tidak ditemukan di PATH` or scanner fails | Install Docker and make sure it is running and can pull images. |
| ZAP or testssl `Connection refused` on a `localhost` target | Inside the container, `localhost` points to the container itself. Set `docker_network` in `targets.yml`. |
| Sanctum login fails with 500 "Session store not set" | `auth.sanctum.origin` does not match the server's `SANCTUM_STATEFUL_DOMAINS`. |
| Login fails although credentials are correct | Environment variable not set (empty value). Set it in the same terminal. |
| Many login requests rejected with 429 | Target rate limit. Add a delay between requests. |
| Certificate error on a dev target with a self-signed certificate | Save the server certificate as a PEM file and set `REQUESTS_CA_BUNDLE=<file>.pem`; verification stays on and it applies to every Python runner. `SAK_INSECURE_TLS=1` only turns verification off in `headers` and some runners. Neither applies to ZAP and `tls`. |
| `clientleak` skips the browser check | Playwright is not installed (optional). |
| `semgrep` exceeds its time limit | Narrow `semgrep_paths` or raise `semgrep_timeout_minutes`. |
| `trivy` exceeds its time limit | Add large irrelevant folders to `trivy_skip_dirs` or raise `trivy_timeout_minutes`. |
| Odd text such as `^[[32m`, or no color at all | Terminal does not support ANSI: use `--no-color`. No color because output is redirected or the terminal is not detected: use `--color always` and make sure `NO_COLOR` is not set. |
