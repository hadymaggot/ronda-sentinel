[<img src="https://flagcdn.com/id.svg" width="18" alt="ID"> Indonesia](README.md) · [<img src="https://flagcdn.com/gb.svg" width="18" alt="EN"> English](README.en.md) · **<img src="https://flagcdn.com/de.svg" width="18" alt="DE"> Deutsch**

# Ronda Sentinel by WRT

![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)
[![CI](https://img.shields.io/github/actions/workflow/status/hadymaggot/ronda-sentinel/ci.yml?branch=main&style=flat&label=CI)](https://github.com/hadymaggot/ronda-sentinel/actions/workflows/ci.yml)
[![Sponsern auf GitHub](https://img.shields.io/badge/Sponsern_auf-GitHub-ea4aaa?style=flat&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/hadymaggot)
[![Unterstützen auf Saweria](https://img.shields.io/badge/Unterst%C3%BCtzen_auf-Saweria-faae2b?style=flat&logo=buymeacoffee&logoColor=white)](https://saweria.co/hadymaggot)

**Pemeriksaan Keamanan Berkala** — regelmäßige Sicherheitsprüfungen (früher Security Audit Kit).

Ein per Datei konfiguriertes Security-Testing-Toolkit für Webanwendungen: Es überführt Pentest-Befunde in automatisierte Tests und fasst die Ergebnisse zu einem nachvollziehbaren Bericht zusammen.

- Prüft mehr als 20 Module: Header, TLS, Zugriffskontrolle, Upload, Injection, JWT, CORS, Abhängigkeiten und mehr.
- Standardmäßig nicht-destruktiv. Module, die Daten schreiben (`mass-assignment`, `ratelimit`, `session-mgmt`), und aktive ZAP-Scans mit `snapshot`-Block werden per Rollback automatisch wiederhergestellt.
- Bericht auf Beraterniveau als HTML, Markdown und Slides: Nachweise, Begründung der Severity, Empfehlungen mit Lösungsbeispielen und Verweise auf OWASP/BSSN.

> Nur für eigene Systeme oder Systeme, für deren Prüfung Sie eine schriftliche Erlaubnis besitzen. Aktive Scans auf dev/staging richten, nicht auf Production.

## Quick start

```bash
git clone https://github.com/hadymaggot/ronda-sentinel.git
cd ronda-sentinel
pip install -r requirements.txt
python audit.py --project my-app init
# projects/my-app/config/targets.yml bearbeiten: base_url: "https://dev.example.com"
python audit.py --project my-app headers
python audit.py --project my-app report
```

Erwartet: Jeder Header wird als `ok`, `MISS` oder `LEAK` ausgegeben (Exit-Code 1 bei Befunden), danach entsteht `projects/my-app/reports/my-app-pentest-report-v1.html`. Die Datei im Browser öffnen.

## Modules

Aufruf mit `python audit.py --project my-app <modul>`. `all` führt jedes Modul mit vorhandener Config aus, danach Bericht und Rollback.

| Modul | Prüfungen | Art | In `all` | Zugangsdaten nötig? | Hinweise |
|---|---|---|:---:|:---:|---|
| `headers` | Fehlende Security-Header; Offenlegung über `Server`/`X-Powered-By` | Passiv | ✅ | ❌ | — |
| `tls` | Veraltete TLS-Protokolle/-Cipher und TLS-Schwachstellen (testssl.sh) | Passiv | ❌ | ❌ | Docker (testssl.sh) |
| `webstack` | Version aus `Server`/`X-Powered-By`-Bannern auf CVEs abgebildet | Passiv | ✅ | ❌ | — |
| `zap` | OWASP ZAP: `baseline` (passiv), `api` aus OpenAPI, `full` (aktiv) | Passiv (`baseline`); aktiv (`api`, `full`) | ✅ | ❌ | Nur `baseline` gehört zu `all`; Docker; `full` nutzt den Block `snapshot`, wenn gesetzt |
| `deps` | CVEs in Abhängigkeiten (Trivy), SAST (semgrep), committete Secrets (gitleaks) | Passiv (statische Analyse, berührt das Ziel nicht) | ✅ | ❌ | Docker |
| `recon` | Passives OSINT (subfinder, dnsx, httpx); Portscan und nuclei nur bei Aktivierung in der Config | Passiv; aktiv mit `--active` | ✅ | ❌ | `--active` ergänzt naabu und nuclei |
| `clientleak` | Caching sensibler Responses, Secrets/Source Maps in JS und HTML, offengelegte Dateien (`.env`, `.git/`) | Passiv | ✅ | ❌ | Playwright optional |
| `cookie-flags` | `HttpOnly`, `Secure`, `SameSite` und Laufzeit von Cookies | Passiv | ✅ | ❌ | — |
| `cors` | Reflektierter Origin, Wildcard mit Credentials, Origin `null` | Aktiv, nur lesend | ✅ | ❌ | — |
| `open-redirect` | Weiterleitungsparameter (`next`, `url`, `redirect`) auf externe Hosts | Aktiv, nur lesend | ✅ | ❌ | Redirects werden nicht verfolgt |
| `response-leak` | Sensible Schlüssel, Secrets, Stack Traces und interne IPs in API-Responses | Passiv | ✅ | ❌ | Sensible Werte werden nie in den Bericht gedruckt |
| `openapi-coverage` | GET-Operationen, die laut OpenAPI geschützt, aber ohne Login offen sind | Passiv | ✅ | ❌ | Nur anonyme GET; Schreiboperationen werden statisch analysiert |
| `captcha` | Automatische Erkennung des Captcha-Typs (Slider, Rechenaufgabe, Textbild, Proof-of-Work wie ALTCHA, Drittanbieterdienst) und Captcha-Antworten, die in der Challenge-Response preisgegeben werden; optional: Test mit automatischem Solver (bei Proof-of-Work: Kosten je Aufgabe, Replay und Manipulation der Parameter), Versuchsgrenze und serverseitige Durchsetzung | Passiv; aktiv, wenn der Block `solve`, `attempt_limit` oder `enforcement` gesetzt ist | ✅ | ❌ | Pillow + numpy für Bild-Captchas, pytesseract optional für OCR; Drittanbieterdienste werden nie angegriffen; im Bounty-Modus ist `captcha-active` nötig |
| `auth-policy` | Passwortstärke, Captcha muss sich jedes Mal ändern | Aktiv, nur lesend | ✅ | ❌ | Kein Brute Force; speichert keine Daten |
| `authz` | Zugriffskontrolle je Rolle: Privilege Escalation, IDOR, gefälschte `X-Auth-*`-Header | Aktiv | ✅ | ✅ | Schreibmethoden nur, wenn in der Matrix aufgeführt |
| `upload` | Abweisung gefährlicher Uploads: PDF mit JS, Polyglot, doppelte Dateiendung | Aktiv, kann schreiben | ✅ | ❌ | Akzeptierte Testdateien werden über `cleanup` gelöscht |
| `injection` | SQL Injection: error-based, boolean-based und time-based (optional) | Aktiv, nur lesend | ✅ | ❌ | `time_based` ist standardmäßig aus |
| `jwt` | Algorithmus `none`, schwache Secrets, gefälschte Tokens oder Tokens ohne `exp` | Aktiv, nur lesend | ✅ | ✅ | Nur für APIs mit JWT |
| `ssrf` | Endpoints, die URLs annehmen, geprüft mit lokalem Canary-Listener | Aktiv, nur lesend | ✅ | ❌ | Lokaler Canary-Listener; kein Scan interner Hosts und keine Cloud-Metadaten-Aufrufe |
| `role-escalation` | Ein eingeschränktes Admin-Konto darf keine Rollen oberhalb seiner Befugnis vergeben (Konten anlegen und ändern); Testkonten werden gelöscht | Aktiv, kann schreiben | ✅ | ❌ | Erfolgreich angelegte Konten werden danach gelöscht |
| `bola` | Zugriff auf Objekte eines anderen Mandanten (lesen, auflisten, herunterladen, hochladen) durch ein Konto eines anderen Mandanten | Aktiv, kann schreiben | ✅ | ❌ | Akzeptierte Schreibanfragen werden über `cleanup` bereinigt |
| `llm-injection` | Prompt Injection an LLM-basierten Endpoints oder direkt am Modell (Canary-Token, System-Prompt-Marker, Payloads, die Eingabefilter umgehen) | Aktiv, nur lesend | ✅ | ❌ | — |
| `load` | Kapazitätstest bis zur Höchstlast: offenes Lastmodell, Bestätigung, Soak, Spike, Servermetriken, Abnahmekriterien; nur explizit und mit schriftlicher Freigabe ([Leitfaden](docs/uji-kapasitas.de.md)) | Aktiv, Last (kontrollierter DoS) | ❌ | ❌ | Läuft nur auf expliziten Aufruf; erfordert schriftliche Freigabe; im Bounty-Modus abgelehnt |
| `mass-assignment` | Verbotene Felder (`role`, `is_admin`) an eigenen Objekten; automatisch wiederhergestellt | Aktiv, schreibt Daten (automatischer Rollback) | ✅ | ✅ | Rollback-Journal; als letzte Phase wiederhergestellt |
| `ratelimit` | Rate Limit, Account-Lockout und Account-Enumeration an einem Einweg-Testkonto | Aktiv, schreibt Daten (automatischer Rollback) | ✅ | ✅ | Einweg-Testkonto; echte Konten werden nie gesperrt |
| `session-mgmt` | Sessions werden nach Logout und Passwortwechsel widerrufen | Aktiv, schreibt Daten (automatischer Rollback) | ✅ | ✅ | Einweg-Testkonto |

- ✅ unter **In `all`**: wird von `all` ausgeführt. Außer `headers`, `deps` und `zap baseline` läuft ein Modul nur, wenn `tests/<Modul>/<Modul>.yml` im Projekt existiert (anlegen mit `init <Modul>`). ❌: muss explizit gestartet werden.
- ✅ unter **Zugangsdaten nötig?**: das Modul läuft ohne Testkonto nicht. ❌: nicht erforderlich; bei Modulen, die sich anmelden können, sind Zugangsdaten optional und erweitern die Abdeckung.
- **Passiv**: liest nur gewöhnliche Antworten (GET, Banner, Header, statische Analyse). **Aktiv, nur lesend**: sendet Testeingaben, die einem Angriff ähneln, ohne Zieldaten zu ändern. **Aktiv, kann schreiben** und **schreibt Daten**: kann Daten am Ziel anlegen oder ändern; Module mit *automatischem Rollback* werden als letzte Phase wiederhergestellt, die übrigen räumen über `cleanup` auf oder löschen ihre Testkonten.

Weitere Befehle: `init`, `report`, `baseline`, `rollback`, `clean`. Vollständige Liste: `python audit.py --help`. Scanner-Ergebnisse müssen weiterhin verifiziert werden; Business-Logic-Lücken werden nur erkannt, wenn ein Test für diesen Fall geschrieben wurde.

## Commands and arguments

Allgemeine Form: `python audit.py [globale Optionen] <Befehl> [Argumente]`. Globale Optionen dürfen an beliebiger Stelle stehen. Unter Windows gibt es `.\audit.ps1 <Befehl> -Project <Name>`, unter Linux/macOS `make <Target> PROJECT=<Name>`; beide leiten an `audit.py` weiter.

**Globale Optionen**

| Option | Zweck |
|---|---|
| `--project <Name\|Ordner>` | Nutzt Config und `reports/` eines Projekts. Ein bloßer Name bedeutet `projects/<Name>`. Ohne die Option wird der Kit-Ordner selbst verwendet. Env: `SAK_PROJECT_DIR`. |
| `--lang id\|en\|de` | Sprache von Bericht und Glossar; Standard `id`. Env: `SAK_LANG`. |
| `--color auto\|always\|never`, `--no-color` | Konsolenfarben; Standard `auto` (nur im interaktiven Terminal). Env: `SAK_COLOR`, `NO_COLOR`. |
| `--operator <Name>`, `--org <Name>`, `--contact <E-Mail>` | Füllt die Zeile Operator im Bericht; überschreibt `targets.yml`. Ein leerer Wert (`--org ""`) blendet das Feld aus. Env: `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, `SAK_REPORT_CONTACT`. |
| `--redact` | Maskiert die Versionsnummern des erkannten Stacks und der Werkzeuge im Bericht; die Komponentennamen bleiben. Env: `SAK_REDACT=1`. |
| `-h`, `--help` | Listet die Befehle auf. |

**Befehle**

| Befehl | Zweck |
|---|---|
| `init [Modul,Modul]` | Legt den Projektordner, `config/targets.yml` und die Beispiel-Config der genannten Module an, z. B. `init authz,upload`. Vorhandene Dateien werden nicht überschrieben. Erfordert `--project`. |
| `all` | Führt jedes Modul mit vorhandener Config aus, danach Bericht und Rollback. Startet `load` nie. |
| `<Befehl>,<Befehl>` | Mehrere Befehle nacheinander in einer Zeile, z. B. `all,load`. `load` gehört ans Ende, damit die Testlast die Pentest-Ergebnisse nicht beeinflusst. |
| `zap [baseline\|api\|full]` | OWASP ZAP; Standard `baseline` (passiv). `api` nutzt `openapi` in `targets.yml`. `full` ist ein aktiver Scan, nur für eigenes Dev/Staging. |
| `deps [gitleaks\|semgrep\|trivy]` | Nur ein Tool; ohne Argument laufen alle drei. |
| `headers`, `tls`, `webstack`, `clientleak`, `cookie-flags`, `cors`, `open-redirect`, `response-leak`, `openapi-coverage`, `captcha`, `auth-policy`, `authz`, `upload`, `injection`, `jwt`, `ssrf`, `role-escalation`, `bola`, `llm-injection`, `mass-assignment`, `ratelimit`, `session-mgmt` | Ein Testmodul (Tabelle oben). Danach wird der Bericht erstellt; Module, die Daten schreiben, werden automatisch wiederhergestellt. |
| `load` | Kapazitätstest bis zur Systemgrenze; läuft nur auf expliziten Aufruf und mit schriftlicher Freigabe. Rate-Limiter-Bedingung: Env `SAK_LOAD_SCENARIO=without-allowlist\|with-allowlist\|both`. |
| `recon [Ziel] [-d osint\|infra\|full] [-m fast\|stealth\|full\|owasp] [--active] [--config <Datei>] [--json <Datei>] [--scope-file <Datei>]` | Passives Recon. `--active` schaltet die intrusiven Phasen (naabu und nuclei) für diesen Lauf frei. |
| `scope [Host\|URL]` | Ohne Argument: zeigt den aktiven Scope. Mit Host oder URL: antwortet *in scope* oder *out of scope* (Exit-Code 1). |
| `report` | Erstellt den Bericht aus allen Ergebnissen in `reports/`. |
| `rollback` | Stellt das Ziel aus dem Rollback-Journal wieder her. |
| `baseline` | Friert die Befunde des aktuellen Berichts als Baseline des Behebungsformulars ein (ursprüngliches Assessment) und erstellt den Bericht neu. |
| `clean` | Löscht die Dateien in `reports/`; `document-versions.json` und `baseline.json` bleiben erhalten. |

`install` gibt es nur in den Wrappern: `.\audit.ps1 install` oder `make install` führt `pip install -r requirements.txt` aus. Weitere `make`-Targets: `audit`, `zap-api`, `zap-full`, `init PROJECT=<Name> MODULES=<a,b>`.

**Berichtsausgabe.** `report` schreibt zwei getrennte Dokumente nach `reports/`: den Pentest (`<prefix>-pentest-report-v<N>.html`/`.md` und `<prefix>-pentest-slides-v<N>.html`) und den Kapazitätstest (`<prefix>-capacity-report-v<N>.html`/`.md`, nur wenn `load` lief). `<prefix>` stammt aus `report.file_prefix` oder `name` in `targets.yml`, `<N>` ist die Dokumentversion, und ältere Versionen werden nach `reports/archive/` verschoben. Die Dokumentversion wird automatisch ab 1 nummeriert und steigt um eins, sobald ein Lauf den Berichtsinhalt ändert; die Nummer liegt in `reports/document-versions.json`. Gibt es Befunde, schreibt `report` zusätzlich ein Behebungsformular (`<prefix>-remediation-form-v<N>.html`/`.md`): Status jedes Befunds (behoben, in Bearbeitung, Risiko akzeptiert) und Ergebnis der Verifizierung werden aus Nachtests berechnet; Identität, Beschreibung der Behebung und Nachweise stammen aus der Konfiguration (`config/remediation-form.example.yml`) oder bleiben zum Ausfüllen leer.

**Umgebungsvariablen**

| Variable | Zweck |
|---|---|
| `SAK_PROJECT_DIR` | Wie `--project`. |
| `SAK_LANG`, `SAK_COLOR`, `NO_COLOR`, `SAK_REDACT` | Wie `--lang`, `--color` und `--redact`. |
| `SAK_LOAD_SCENARIO` | Rate-Limiter-Bedingung für `load`. |
| `SAK_INSECURE_TLS=1` | Überspringt die Prüfung des TLS-Zertifikats (Ziele mit selbstsigniertem Zertifikat). |
| `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, `SAK_REPORT_CONTACT` | Zeile Operator im Bericht; überschreibt den Block `report:` in `targets.yml`. Standard-Operator: Sapto Hadi. |

**Autonomer Runner** (`python runner.py <Befehl>`, [Dokumentation](docs/runner.de.md))

| Befehl | Zweck |
|---|---|
| `init [--config <Datei>]` | Legt das Config-Gerüst eines neuen Projekts an. |
| `check [--config <Datei>]` | Validiert die Config. |
| `run --target <Name>` | Führt den gesamten Ablauf aus: Scan, dynamische Tests, Bericht. Optionen: `--config`, `--repo-root`, `--work-dir`, `--env-file`, `--out`, `--only a,b`, `--skip a,b`, `--roles-limit N`, `--no-up`, `--down-after`, `--rebuild`, `--openapi <Ort>`, `--lang id\|en\|de`, `--force-active`. |
| `up [--target <Name>] [--rebuild]`, `down [--target <Name>]` | Startet oder stoppt den Ziel-Stack. |

## Requirements

- [ ] Python 3.10+ und `pip install -r requirements.txt`
- [ ] Docker für `zap`, `tls` und `deps`
- [ ] Optional: Playwright für die Browser-Cache-Prüfung in `clientleak`
- [ ] Zugangsdaten über Umgebungsvariablen, nicht in Dateien

## Documentation

| Dokument | Inhalt |
|---|---|
| [Benutzerhandbuch](docs/panduan-penggunaan.de.md) | Installation, Config, Authentifizierung, Scans, Bericht, Rollback, Troubleshooting |
| [Autonomer Runner](docs/runner.de.md) | Führt den gesamten Audit vom Scan bis zum Bericht ohne manuelle Schritte und ohne KI aus; über eine Config für neue Projekte wiederverwendbar |
| [Glossar](docs/glosarium.de.md) | Technische Begriffe je Sprache und die Option `--lang` |
| [Methodik](docs/metodologi.de.md) | Prüfphasen und Normverweise (OWASP, ASVS) |
| [Zuordnung Befund zu Test](docs/temuan-to-test-mapping.de.md) | Pentest-Befunde in Testfälle überführen |
| [Beispielbericht](docs/contoh-laporan.md) | Beispielausgabe mit fiktiven Daten ([HTML](docs/contoh-laporan.html), [Slides](docs/contoh-laporan-slides.html)) |
| [Beispielbericht Kapazitätstest](docs/contoh-laporan-kapasitas.md) | Beispielausgabe des Kapazitätstests mit fiktiven Daten ([HTML](docs/contoh-laporan-kapasitas-html.html)) |
| [Contributing](CONTRIBUTING.de.md) | Beitragsablauf und Hinzufügen eines Checks |
| [Website](https://hadymaggot.github.io/ronda-sentinel/de/) | Projektseite und passiver Open Scanner ([Worker-Setup](worker/README.md)) |

Erweiterte Optionen (im Handbuch): [mehrere Projekte](docs/panduan-penggunaan.de.md#mehrere-projekte-parallel), [aus beliebigem Verzeichnis ausführen](docs/panduan-penggunaan.de.md#aus-einem-beliebigen-verzeichnis-ausführen), [Konsolenfarben](docs/panduan-penggunaan.de.md#farben-in-der-konsole), [Sprache und Begriffe](docs/panduan-penggunaan.de.md#sprache-und-technische-begriffe).

## Project layout

```text
audit.py, audit.ps1, Makefile   # OS-übergreifender Entry Point und kurze Wrapper
runner.py                       # autonomer Runner: vom Scan zum Report aus einer Config
report.py                       # Zusammenführung des Berichts
remediation.py                  # Wissensbasis für Behebung und Severity-Begründung
glossary.py, glosarium.yml      # Glossar-Loader und -Daten
config/                         # targets.example.yml (echte targets.yml ist gitignored)
tests/<modul>/                  # Runner und Beispiel-Config je Modul
tests/unit/                     # Unit-Tests
scanners/                       # Wrapper-Skripte für ZAP, testssl, Header, deps
projects/                       # per init erzeugte Projekte (gitignored)
docs/                           # Handbücher und gebaute Website
site/                           # Templates, id/en/de-Wörterbücher, Website-Glossar
worker/                         # Cloudflare Worker für den Open Scanner
.github/workflows/              # CI-Pipelines
```

## Contributing

Ablauf, Hinzufügen eines Checks und Commit-Konventionen: [CONTRIBUTING.de.md](CONTRIBUTING.de.md).

## License

Apache-2.0, siehe [LICENSE](LICENSE).
