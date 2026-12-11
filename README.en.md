[<img src="https://flagcdn.com/id.svg" width="18" alt="ID"> Indonesia](README.md) · **<img src="https://flagcdn.com/gb.svg" width="18" alt="EN"> English** · [<img src="https://flagcdn.com/de.svg" width="18" alt="DE"> Deutsch](README.de.md)

# Ronda Sentinel by WRT

![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)
[![CI](https://img.shields.io/github/actions/workflow/status/hadymaggot/ronda-sentinel/ci.yml?branch=main&style=flat&label=CI)](https://github.com/hadymaggot/ronda-sentinel/actions/workflows/ci.yml)
[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor_on-GitHub-ea4aaa?style=flat&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/hadymaggot)
[![Support on Saweria](https://img.shields.io/badge/Support_on-Saweria-faae2b?style=flat&logo=buymeacoffee&logoColor=white)](https://saweria.co/hadymaggot)

**Pemeriksaan Keamanan Berkala** — periodic security checks (formerly Security Audit Kit).

A file-configured security testing toolkit for web apps: it turns pentest findings into automated tests, then rolls the results up into a report you can stand behind.

- Tests more than 20 modules: headers, TLS, access control, upload, injection, JWT, CORS, dependencies, and more.
- Non-destructive by default. Modules that write data (`mass-assignment`, `ratelimit`, `session-mgmt`) and active ZAP scans with a `snapshot` block are restored automatically through rollback.
- Consultant-grade report in HTML, Markdown, and slides: evidence, severity rationale, recommendations with example fixes, and OWASP/BSSN references.

> Only for systems you own or have written permission to test. Point active scans at dev/staging, not production.

## Quick start

```bash
git clone https://github.com/hadymaggot/ronda-sentinel.git
cd ronda-sentinel
pip install -r requirements.txt
python audit.py --project my-app init
# edit projects/my-app/config/targets.yml: base_url: "https://dev.example.com"
python audit.py --project my-app headers
python audit.py --project my-app report
```

Expected: each header is printed as `ok`, `MISS`, or `LEAK` (exit code 1 if anything is found), then `projects/my-app/reports/my-app-pentest-report-v1.html` is created. Open it in a browser.

## Modules

Run with `python audit.py --project my-app <module>`. `all` runs every module that has a config, then the report and rollback.

| Module | Checks | Nature | In `all` | Credentials required? | Notes |
|---|---|---|:---:|:---:|---|
| `headers` | Missing security headers; `Server`/`X-Powered-By` disclosure | Passive | ✅ | ❌ | — |
| `tls` | Outdated TLS protocols/ciphers and TLS vulnerabilities (testssl.sh) | Passive | ❌ | ❌ | Docker (testssl.sh) |
| `webstack` | Version from `Server`/`X-Powered-By` banners mapped to CVEs | Passive | ✅ | ❌ | — |
| `zap` | OWASP ZAP: `baseline` (passive), `api` from OpenAPI, `full` (active) | Passive (`baseline`); active (`api`, `full`) | ✅ | ❌ | Only `baseline` is part of `all`; Docker; `full` uses the `snapshot` block when set |
| `deps` | Dependency CVEs (Trivy), SAST (semgrep), committed secrets (gitleaks) | Passive (static analysis, does not touch the target) | ✅ | ❌ | Docker |
| `recon` | Passive OSINT (subfinder, dnsx, httpx); port scan and nuclei only if enabled in config | Passive; active with `--active` | ✅ | ❌ | `--active` adds naabu and nuclei |
| `clientleak` | Sensitive response caching, secrets/source maps in JS and HTML, exposed files (`.env`, `.git/`) | Passive | ✅ | ❌ | Playwright optional |
| `cookie-flags` | `HttpOnly`, `Secure`, `SameSite`, and cookie lifetime | Passive | ✅ | ❌ | — |
| `cors` | Reflected origin, wildcard with credentials, Origin `null` | Active, read-only | ✅ | ❌ | — |
| `open-redirect` | Redirect parameters (`next`, `url`, `redirect`) pointing to external hosts | Active, read-only | ✅ | ❌ | Redirects are not followed |
| `response-leak` | Sensitive keys, secrets, stack traces, and internal IPs in API responses | Passive | ✅ | ❌ | Sensitive values are never printed to the report |
| `openapi-coverage` | GET operations protected per OpenAPI but open without login | Passive | ✅ | ❌ | Anonymous GET only; write operations are analyzed statically |
| `captcha` | Automatic captcha type detection (slider, arithmetic question, text image, proof-of-work such as ALTCHA, third-party service) and answers leaked in the challenge response; optional: automated solver test (for proof-of-work: cost per challenge, replay, and parameter tampering), attempt limit, and server-side enforcement | Passive; active when the `solve`, `attempt_limit`, or `enforcement` block is set | ✅ | ❌ | Pillow + numpy for image captchas, pytesseract optional for OCR; third-party services are never attacked; bounty mode needs `captcha-active` |
| `auth-policy` | Password strength, captcha must change every time | Active, read-only | ✅ | ❌ | No brute force; saves no data |
| `authz` | Per-role access control: privilege escalation, IDOR, forged `X-Auth-*` headers | Active | ✅ | ✅ | Write methods only if listed in the matrix |
| `upload` | Rejection of dangerous uploads: PDF with JS, polyglot, double extension | Active, can write | ✅ | ❌ | Accepted test files are deleted through `cleanup` |
| `injection` | SQL injection: error-based, boolean-based, and time-based (optional) | Active, read-only | ✅ | ❌ | `time_based` is off by default |
| `jwt` | `none` algorithm, weak secrets, forged tokens or tokens without `exp` | Active, read-only | ✅ | ✅ | Only for APIs that use JWT |
| `ssrf` | Endpoints that accept URLs, tested with a local canary listener | Active, read-only | ✅ | ❌ | Local canary listener; no internal host scan and no cloud metadata calls |
| `role-escalation` | A limited admin account must not grant roles above its own authority (create and update accounts); test accounts are deleted | Active, can write | ✅ | ❌ | Accounts that were created are deleted afterwards |
| `bola` | Access to objects of another tenant (read, list, download, upload) by an account of a different tenant | Active, can write | ✅ | ❌ | Accepted write requests are cleaned up through `cleanup` |
| `llm-injection` | Prompt injection on LLM-based endpoints or directly on the model (canary token, system prompt markers, payloads that evade input filters) | Active, read-only | ✅ | ❌ | — |
| `load` | Capacity test up to the maximum: open workload model, confirmation, soak, spike, server metrics, acceptance criteria; run explicitly and only with written approval ([guide](docs/uji-kapasitas.en.md)) | Active, load (controlled DoS) | ❌ | ❌ | Runs only when called explicitly; needs written approval; refused in bounty mode |
| `mass-assignment` | Forbidden fields (`role`, `is_admin`) on your own objects; restored automatically | Active, writes data (automatic rollback) | ✅ | ✅ | Rollback journal; restored as the last phase |
| `ratelimit` | Rate limit, account lockout, and account enumeration on a disposable test account | Active, writes data (automatic rollback) | ✅ | ✅ | Disposable test account; real accounts are never locked |
| `session-mgmt` | Sessions revoked after logout and password change | Active, writes data (automatic rollback) | ✅ | ✅ | Disposable test account |

- ✅ under **In `all`**: run by `all`. Apart from `headers`, `deps`, and `zap baseline`, a module runs only when `tests/<module>/<module>.yml` exists in the project (create it with `init <module>`). ❌: must be run explicitly.
- ✅ under **Credentials required?**: the module does not run without a test account. ❌: not required; for modules that can log in, credentials are optional and widen the coverage.
- **Passive**: only reads ordinary responses (GET, banners, headers, static analysis). **Active, read-only**: sends test input that resembles an attack without changing target data. **Active, can write** and **writes data**: can create or change data on the target; modules marked *automatic rollback* are restored as the last phase, the others clean up through `cleanup` or delete their test accounts.

Other commands: `init`, `report`, `baseline`, `rollback`, `clean`. Full list: `python audit.py --help`. Scanner results still need verification; business-logic flaws are only detected if a test is written for that case.

## Commands and arguments

General form: `python audit.py [global options] <command> [arguments]`. Global options can be placed anywhere. On Windows use `.\audit.ps1 <command> -Project <name>`, on Linux/macOS `make <target> PROJECT=<name>`; both forward to `audit.py`.

**Global options**

| Option | Purpose |
|---|---|
| `--project <name\|folder>` | Use the config and `reports/` of a project. A bare name means `projects/<name>`. Without it the kit folder itself is used. Env: `SAK_PROJECT_DIR`. |
| `--lang id\|en\|de` | Report and glossary language; default `id`. Env: `SAK_LANG`. |
| `--color auto\|always\|never`, `--no-color` | Console colors; default `auto` (interactive terminals only). Env: `SAK_COLOR`, `NO_COLOR`. |
| `--operator <name>`, `--org <name>`, `--contact <email>` | Fill the Operator row of the report; overrides `targets.yml`. An empty value (`--org ""`) hides the field. Env: `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, `SAK_REPORT_CONTACT`. |
| `--redact` | Masks the version numbers of the detected stack and of the tools in the report; component names stay. Env: `SAK_REDACT=1`. |
| `-h`, `--help` | List the commands. |

**Commands**

| Command | Purpose |
|---|---|
| `init [module,module]` | Creates the project folder, `config/targets.yml`, and the example config of the named modules, e.g. `init authz,upload`. Existing files are not overwritten. Requires `--project`. |
| `all` | Runs every module whose config exists, then builds the report and runs the rollback. Never runs `load`. |
| `<command>,<command>` | Several commands in order on one line, e.g. `all,load`. Put `load` last so the test load does not disturb the pentest results. |
| `zap [baseline\|api\|full]` | OWASP ZAP; default `baseline` (passive). `api` uses `openapi` in `targets.yml`. `full` is an active scan, for your own dev/staging only. |
| `deps [gitleaks\|semgrep\|trivy]` | A single tool; without an argument all three run. |
| `headers`, `tls`, `webstack`, `clientleak`, `cookie-flags`, `cors`, `open-redirect`, `response-leak`, `openapi-coverage`, `captcha`, `auth-policy`, `authz`, `upload`, `injection`, `jwt`, `ssrf`, `role-escalation`, `bola`, `llm-injection`, `mass-assignment`, `ratelimit`, `session-mgmt` | One test module (table above). The report is built afterwards; modules that write data are restored automatically. |
| `load` | Capacity test up to the system limit; runs only when called explicitly and with written approval. Rate limiter condition: env `SAK_LOAD_SCENARIO=without-allowlist\|with-allowlist\|both`. |
| `recon [target] [-d osint\|infra\|full] [-m fast\|stealth\|full\|owasp] [--active] [--config <file>] [--json <file>] [--scope-file <file>]` | Passive recon. `--active` enables the intrusive phases (naabu and nuclei) for that run. |
| `scope [host\|URL]` | Without an argument: shows the active scope. With a host or URL: answers *in scope* or *out of scope* (exit code 1). |
| `report` | Builds the report from all results in `reports/`. |
| `rollback` | Restores the target from the rollback journal. |
| `baseline` | Freezes the findings of the current report as the remediation form baseline (the original assessment), then rebuilds the report. |
| `clean` | Deletes the files in `reports/`; `document-versions.json` and `baseline.json` are kept. |

`install` exists only in the wrappers: `.\audit.ps1 install` or `make install` runs `pip install -r requirements.txt`. Other `make` targets: `audit`, `zap-api`, `zap-full`, `init PROJECT=<name> MODULES=<a,b>`.

**Report output.** `report` writes two separate documents to `reports/`: the pentest (`<prefix>-pentest-report-v<N>.html`/`.md` and `<prefix>-pentest-slides-v<N>.html`) and the capacity test (`<prefix>-capacity-report-v<N>.html`/`.md`, only when `load` ran). `<prefix>` comes from `report.file_prefix` or `name` in `targets.yml`, `<N>` is the document version, and older versions are moved to `reports/archive/`. The document version is numbered automatically from 1 and goes up by one each time a run changes the report content; the number is kept in `reports/document-versions.json`. When there are findings, `report` also writes a remediation form (`<prefix>-remediation-form-v<N>.html`/`.md`): the status of each finding (fixed, in progress, risk accepted) and its verification result are computed from retests, while the identity, fix descriptions, and evidence come from config (`config/remediation-form.example.yml`) or are left empty to be completed.

**Environment variables**

| Variable | Purpose |
|---|---|
| `SAK_PROJECT_DIR` | Same as `--project`. |
| `SAK_LANG`, `SAK_COLOR`, `NO_COLOR`, `SAK_REDACT` | Same as `--lang`, `--color`, and `--redact`. |
| `SAK_LOAD_SCENARIO` | Rate limiter condition for `load`. |
| `SAK_INSECURE_TLS=1` | Skips TLS certificate verification (targets with a self-signed certificate). |
| `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, `SAK_REPORT_CONTACT` | The Operator row of the report; overrides the `report:` block in `targets.yml`. Default operator: Sapto Hadi. |

**Autonomous runner** (`python runner.py <command>`, [documentation](docs/runner.en.md))

| Command | Purpose |
|---|---|
| `init [--config <file>]` | Creates the config skeleton of a new project. |
| `check [--config <file>]` | Validates the config. |
| `run --target <name>` | Runs the whole flow: scan, dynamic tests, report. Options: `--config`, `--repo-root`, `--work-dir`, `--env-file`, `--out`, `--only a,b`, `--skip a,b`, `--roles-limit N`, `--no-up`, `--down-after`, `--rebuild`, `--openapi <location>`, `--lang id\|en\|de`, `--force-active`. |
| `up [--target <name>] [--rebuild]`, `down [--target <name>]` | Starts or stops the target stack. |

## Requirements

- [ ] Python 3.10+ and `pip install -r requirements.txt`
- [ ] Docker for `zap`, `tls`, and `deps`
- [ ] Optional: Playwright for browser cache verification in `clientleak`
- [ ] Credentials via environment variables, not in files

## Documentation

| Document | Contents |
|---|---|
| [Usage guide](docs/panduan-penggunaan.en.md) | Installation, config, authentication, scans, report, rollback, troubleshooting |
| [Autonomous runner](docs/runner.en.md) | Runs the whole audit from scan to report with no manual steps and no AI; reusable for new projects through one config |
| [Glossary](docs/glosarium.en.md) | Technical terms per language and the `--lang` option |
| [Methodology](docs/metodologi.en.md) | Test stages and standards reference (OWASP, ASVS) |
| [Finding-to-test mapping](docs/temuan-to-test-mapping.en.md) | Turning pentest findings into test cases |
| [Example report](docs/contoh-laporan.md) | Sample output with fictional data ([HTML](docs/contoh-laporan.html), [slides](docs/contoh-laporan-slides.html)) |
| [Capacity test example report](docs/contoh-laporan-kapasitas.md) | Sample capacity test output with fictional data ([HTML](docs/contoh-laporan-kapasitas-html.html)) |
| [Contributing](CONTRIBUTING.en.md) | Contribution flow and how to add a check |
| [Site](https://hadymaggot.github.io/ronda-sentinel/) | Project page and passive open scanner ([Worker setup](worker/README.md)) |

Advanced options (in the guide): [multiple projects](docs/panduan-penggunaan.en.md#multiple-projects-in-parallel), [running from any directory](docs/panduan-penggunaan.en.md#running-from-any-directory), [console colors](docs/panduan-penggunaan.en.md#console-colors), [language and terms](docs/panduan-penggunaan.en.md#language-and-technical-terms).

## Project layout

```text
audit.py, audit.ps1, Makefile   # cross-OS entry point and short wrappers
runner.py                       # autonomous runner: scan to report from one config
report.py                       # combined report assembler
remediation.py                  # remediation knowledge base and severity rationale
glossary.py, glosarium.yml      # glossary loader and data
config/                         # targets.example.yml (the real targets.yml is gitignored)
tests/<modul>/                  # runner and example config per module
tests/unit/                     # unit tests
scanners/                       # wrapper scripts for ZAP, testssl, headers, deps
projects/                       # projects created by init (gitignored)
docs/                           # guides and the built site
site/                           # templates, id/en/de dictionaries, site glossary
worker/                         # Cloudflare Worker for the open scanner
.github/workflows/              # CI pipelines
```

## Contributing

See [CONTRIBUTING.en.md](CONTRIBUTING.en.md) for the flow, how to add a check, and commit conventions.

## License

Apache-2.0, see [LICENSE](LICENSE).
