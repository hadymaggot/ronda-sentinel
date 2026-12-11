[<img src="https://flagcdn.com/id.svg" width="18" alt="ID"> Indonesia](panduan-penggunaan.md) · [<img src="https://flagcdn.com/gb.svg" width="18" alt="EN"> English](panduan-penggunaan.en.md) · **<img src="https://flagcdn.com/de.svg" width="18" alt="DE"> Deutsch**

# Benutzerhandbuch

Schritt-für-Schritt-Anleitung zum Ausführen von Ronda Sentinel, von der Installation bis zum Lesen des Berichts.
Alle Befehle nutzen einen Entry Point, `python audit.py <modul>`, identisch unter Windows und Linux.

> Nur für eigene Systeme oder Systeme, für deren Prüfung Sie eine schriftliche Erlaubnis besitzen.
> Prüfungen ohne Erlaubnis verstoßen gegen das Gesetz.

## 1. Voraussetzungen

| Voraussetzung | Verwendet für | Prüfen |
|---|---|---|
| Python 3.10+ | Alle Module | `python --version` |
| Docker | `deps`, `zap`, `tls` (andere Module benötigen es nicht) | `docker --version` |
| make (optional) | Kurzbefehle unter Linux/macOS | `make --version` |
| Playwright (optional) | Browser-Cache-Prüfung in `clientleak` | `python -m playwright --version` |

Playwright installieren Sie mit `pip install playwright`, danach `python -m playwright install chromium`.

## 2. Installation

```
git clone https://github.com/hadymaggot/ronda-sentinel.git
cd ronda-sentinel
pip install -r requirements.txt
```

## 3. Schnellstart: erster Scan in 5 Minuten

Diese Schritte nutzen das Modul `headers`: passiv, reines Python, ohne Docker.

1. Projekt anlegen.

   ```
   python audit.py --project my-app init
   ```

   Erwartet: Ordner `projects/my-app/` mit `config/targets.yml` und `reports/`.

2. `base_url` in `projects/my-app/config/targets.yml` setzen.

   ```yaml
   base_url: "http://localhost:8080"
   ```

   Erwartet: das Ziel zeigt auf Ihre Anwendung (Dev/Staging verwenden, nicht Produktion).

3. Das Modul `headers` ausführen.

   ```
   python audit.py --project my-app headers
   ```

   Erwartet: jeder Header ist mit `ok`, `MISS` (fehlt) oder `LEAK` (gibt Informationen preis) markiert; das Ergebnis liegt in `reports/headers.json`.

4. Den Bericht erstellen.

   ```
   python audit.py --project my-app report
   ```

   Erwartet: `projects/my-app/reports/my-app-pentest-report-v1.html`. Im Browser öffnen.

## 4. Konfiguration

Die echten `*.yml`-Dateien stehen bereits in `.gitignore`, damit Zugangsdaten nicht committet werden.

### targets.yml

Wichtigste Felder (vollständige Liste in [config/targets.example.yml](../config/targets.example.yml)):

| Feld | Beschreibung |
|---|---|
| `base_url` | Basis-URL des Ziels, z. B. `http://localhost:8080` |
| `openapi` | URL oder Pfad der OpenAPI-Spezifikation (für `zap api`) |
| `tls_host` | Host ohne Schema für das Modul `tls` |
| `header_probe_path` | Pfad für das Modul `headers` (Standard `/`) |
| `code_path` | Repository-Ordner für das Modul `deps` |
| `docker_network` | Docker-Netzwerk für ZAP und testssl; erforderlich bei `localhost`-Zielen |
| `snapshot` | Datensicherung und Wiederherstellung rund um `zap api` und `zap full` |
| `report` | Autor, Unternehmen, Berichtssprache (siehe Abschnitt 8) |

### Konfiguration je Modul

Jedes Testmodul hat eine eigene Konfigurationsdatei, `tests/<ordner>/<name>.yml`.
Kopieren Sie sie mit `init` aus dem Beispiel; vorhandene Dateien werden nicht überschrieben:

```
python audit.py --project my-app init authz,upload,cors
```

- Ohne `--project` manuell kopieren: `tests/<ordner>/<name>.example.yml` nach `tests/<ordner>/<name>.yml`.
- `all` überspringt Module ohne Konfiguration. Wird ein solches Modul direkt ausgeführt, endet es mit einem Fehler „belum ada" (nicht vorhanden).

### Zugangsdaten: nur über Umgebungsvariablen

Konfigurationen verweisen auf Zugangsdaten mit `${VARIABLENNAME}`. Die Variablennamen stehen in jeder `.example.yml`.
Eine nicht gesetzte Variable wird ohne Warnung durch einen leeren String ersetzt.

```
export AUTHZ_ADMIN_USER="admin@example.com"
export AUTHZ_ADMIN_PASS="..."
```

```
$env:AUTHZ_ADMIN_USER = "admin@example.com"
$env:AUTHZ_ADMIN_PASS = "..."
```

Der erste Block gilt für Linux/macOS, der zweite für Windows PowerShell.
Für ZAP hinter einem Login setzen Sie `ZAP_AUTH_HEADER` auf `Authorization: Bearer <token>`.

Um nichts erneut einzutippen, kopiert `init` `config/env.example` als `.env` in den Projektordner; tragen Sie die Werte ohne Anführungszeichen ein. Vor dem Kopieren trägt `init` `.env` in die `.gitignore` des Projektordners ein und prüft sie mit `git check-ignore`, wenn der Ordner in einem Git-Repository liegt. Wird `.env` dennoch nicht ignoriert (z. B. durch eine Negationsregel oder eine bereits committete Datei), gibt `init` eine Warnung aus; beheben Sie das, bevor Sie Zugangsdaten eintragen. Dieselbe `.gitignore`-Prüfung läuft bei jedem Aufruf von `audit.py --project`, sobald `.env` existiert, sodass auch ältere Projekte geschützt sind; eine vorhandene `.gitignore` erhält nur eine Zeile `.env`, eine fehlende wird angelegt.
`audit.py` liest `.env` nicht selbst; laden Sie die Datei vor dem Audit in die Terminalsitzung:

```
set -a; . projects/<name>/.env; set +a
```

```
Get-Content projects\<name>\.env | ForEach-Object { if ($_ -match '^\s*([^#=\s]+)\s*=\s*(.*)$') { Set-Item "env:$($Matches[1])" $Matches[2] } }
```

### Authentifizierung

| Modus | Konfiguration |
|---|---|
| Bearer/JWT oder eigener Header | `auth.header` und `auth.value`, z. B. `value: "${TOKEN}"` mit `TOKEN="Bearer xxx"` |
| Laravel Sanctum (Session-Cookie + CSRF) | `auth.sanctum` (`enabled`, `csrf_path`, `origin`) und `auth.login` |

- Im Sanctum-Modus holt der Runner das CSRF-Cookie, meldet sich an und sendet `X-XSRF-TOKEN` und `Origin` automatisch.
- `origin` muss mit `SANCTUM_STATEFUL_DOMAINS` auf dem Server übereinstimmen.
- Das Modul `authz` nutzt `auth.mode` (`bearer` oder `session_cookie`) mit einer Liste von Rollen; siehe die Beispiele in `tests/authz-matrix/`.

## 5. Scans ausführen

```
python audit.py authz
python audit.py all
```

| Modul | Was geprüft wird | Benötigt |
|---|---|---|
| `headers` | Fehlende oder Informationen preisgebende Security-Header | Laufendes Ziel |
| `tls` | Veraltete TLS-Protokolle und -Cipher | Docker, laufendes Ziel |
| `deps` | CVEs in Dependencies (Trivy), SAST (semgrep), committete Secrets (gitleaks) | Docker |
| `zap baseline` | OWASP ZAP Passive Scan | Docker, laufendes Ziel |
| `zap api` | ZAP Active Scan aus OpenAPI; destruktiv | Docker, laufendes Ziel, `openapi` |
| `zap full` | ZAP Active Scan; destruktiv, nur in der eigenen Umgebung | Docker, laufendes Ziel |
| `authz` | Zugriffskontrolle je Rolle: Privilege Escalation, IDOR, gefälschte Header, Gateway-Bypass | Laufendes Ziel, Konfiguration |
| `mass-assignment` | Mass Assignment (BOPLA); destruktiv, aber umkehrbar | Laufendes Ziel, Konfiguration |
| `upload` | Ablehnung gefährlicher Datei-Uploads | Laufendes Ziel, Konfiguration |
| `auth-policy` | Passwortstärke und Captcha-Neugenerierung | Laufendes Ziel, Konfiguration |
| `clientleak` | Caching sensibler Responses, Secrets in JS/HTML, Source Maps, offene Dateien | Laufendes Ziel, Konfiguration |
| `cors` | CORS-Fehlkonfiguration | Laufendes Ziel, Konfiguration |
| `open-redirect` | Open Redirect | Laufendes Ziel, Konfiguration |
| `webstack` | Webserver-Version aus dem Banner, zugeordnet zu CVEs; nicht destruktiv | Laufendes Ziel, Konfiguration |
| `injection` | SQL-Injection (Error, Boolean, optional Time-based); nur lesende Probes | Laufendes Ziel, Konfiguration |
| `cookie-flags` | Cookie-Attribute (HttpOnly, Secure, SameSite); passiv | Laufendes Ziel, Konfiguration |
| `response-leak` | Sensible Daten, Secrets und Stack Traces in API-Responses; passiv | Laufendes Ziel, Konfiguration |
| `openapi-coverage` | Operationen, die als geschützt deklariert, aber ohne Login offen sind | Laufendes Ziel, Konfiguration |
| `ratelimit` | Rate Limit, Account-Sperre, Account-Enumeration; nutzt ein Einweg-Testkonto | Laufendes Ziel, Konfiguration |
| `session-mgmt` | Widerruf von Sessions bei Logout und Passwortänderung; Einweg-Testkonto | Laufendes Ziel, Konfiguration |
| `captcha` | Erkennung des Captcha-Typs, in der Response preisgegebene Lösungen; optional Test mit automatischem Solver (`solve`; bei Proof-of-Work auch Replay und Manipulation der Aufgabenparameter), Versuchsgrenze (`attempt_limit`) und serverseitige Durchsetzung (`enforcement`) | Laufendes Ziel, Konfiguration |
| `jwt` | JWT-Schwächen: alg none, fehlendes exp, schwaches Secret, gefälschte Token | Laufendes Ziel, Konfiguration |
| `ssrf` | SSRF über einen lokalen Canary-Listener | Laufendes Ziel, Konfiguration |
| `role-escalation` | Vergabe von Rollen oberhalb der Befugnis des Akteurs durch Anlegen und Ändern von Konten; Testkonten werden gelöscht | Laufendes Ziel, Konfiguration |
| `bola` | Zugriff auf Objekte eines anderen Mandanten durch ein Konto eines anderen Mandanten | Laufendes Ziel, Konfiguration |
| `llm-injection` | Prompt Injection an LLM-basierten Endpoints oder direkt am Modell (Canary-Token, System-Prompt-Marker, Payloads, die Eingabefilter umgehen) | Laufendes Ziel, Konfiguration |
| `load` | Kapazitätstest bis zur Höchstlast; nicht in `all`, verweigert Ziele außer Loopback ohne `plan.approval` (siehe [Leitfaden Kapazitätstest](uji-kapasitas.de.md)) | Laufendes Ziel, Konfiguration, schriftliche Freigabe |
| `recon` | Subdomain-OSINT; aktive Phasen (Portscan, nuclei) nur wenn aktiviert | Recon-Tools installiert, optionale Konfiguration |
| `report` | Erstellt den Bericht aus den Ergebnissen in `reports/` | Scan-Ergebnisse |
| `rollback` | Stellt destruktive Aktionen aus dem Journal wieder her | Rollback-Journal |
| `baseline` | Friert die aktuellen Befunde als Baseline des Behebungsformulars ein | Scan-Ergebnisse |
| `clean` | Löscht Dateien in `reports/` | - |

- `all` führt `headers`, `deps`, `zap baseline`, jedes Modul mit vorhandener Konfiguration und `recon` aus, falls `recon.yml` existiert. Danach erstellt `all` den Bericht und führt den Rollback aus.
- Jedes einzeln ausgeführte Testmodul erstellt den Bericht ebenfalls automatisch.
- Unterbefehle: `zap baseline|api|full`, `deps gitleaks|semgrep|trivy` (ein Tool pro Lauf, spart Speicher).
- `recon` akzeptiert freie Argumente: `python audit.py recon example.com -d osint -m fast --active`.
- Alternativen: `.\audit.ps1 <modul>` unter Windows (alle Module), `make <target>` unter Linux/macOS (nur einige Module; siehe `make help`).

## 6. Den Bericht lesen

Nach `report` oder `all` liegen die Ergebnisse in `reports/`:

| Datei | Inhalt |
|---|---|
| `<prefix>-pentest-report-v<N>.html` | Vollständiger Bericht: Risikoübersicht, Alert-Liste, Instanzen als Nachweis, Konfidenz, Auswirkung, Begründung der Severity, Empfehlung, Referenzen |
| `<prefix>-pentest-report-v<N>.md` | Derselbe Inhalt als Markdown |
| `<prefix>-pentest-slides-v<N>.html` | Eigenständige Foliensätze für Stakeholder-Präsentationen; Navigation mit Pfeil links/rechts |
| `<prefix>-capacity-report-v<N>.html`, `.md` | Bericht zum Kapazitätstest (Modul `load`), getrennt vom Pentest-Bericht; nur vorhanden, wenn der Kapazitätstest lief |
| `<prefix>-remediation-form-v<N>.html`, `.md` | Behebungsformular: Status jedes Befunds nach Nachtests; nur bei Befunden (siehe unten) |
| `evidence/` | Screenshots als Nachweis (z. B. von `clientleak`); beim Weitergeben des Berichts mitliefern |

### Dateinamen der Berichte

Alle Dokumente folgen dem Muster `<prefix>-<dokument>-v<N>.<ext>`, z. B. `shop-api-pentest-report-v3.html`:

- `<prefix>`: `report.file_prefix` in `targets.yml`, sonst der `name` des Ziels, sonst der Name des Projektordners (Kleinbuchstaben, Wörter mit `-` verbunden).
- `<dokument>`: `pentest-report`, `pentest-slides`, `capacity-report` oder `remediation-form`. HTML, Markdown und Folien eines Dokuments tragen denselben Namen und unterscheiden sich nur in der Endung.
- `<N>`: die Dokumentversion. Das Behebungsformular trägt die Version des Pentest-Berichts, den es nachverfolgt. Die Diagramme des Kapazitätsberichts tragen dessen Namen, z. B. `shop-api-capacity-report-v2-throughput.svg`.

`reports/` enthält nur die aktuelle Version. Ältere Versionen und Dateien mit den Namen früherer Releases (`laporan.*`, `laporan-kapasitas.*`, `formulir-perbaikan.*`) werden nach `reports/archive/` verschoben, nie gelöscht. Die aktuellen Dateinamen stehen in `reports/document-versions.json` (Schlüssel `files`).

Severity: Critical, High, Medium, Low, Info. Der Abschnitt „Kontrol yang Lolos (PASS)" (bestandene Controls) listet Prüfungen, die korrekt arbeiten, als Nachweis der Abdeckung, nicht als Befunde.

So nutzen Sie die Befunde:

1. Beginnen Sie mit Critical und High in der Risikoübersicht.
2. Prüfen Sie jeden Befund manuell; automatische Ergebnisse ersetzen keinen Pentest.
3. Setzen Sie die Empfehlung um und führen Sie dasselbe Modul erneut aus.
4. Sichern Sie den Befund ab, damit er nicht wiederkehrt (Abschnitt 10).

Beispielausgabe: [contoh-laporan.md](contoh-laporan.md) und [contoh-laporan.html](contoh-laporan.html).

### Behebungsformular

Bei jeder Berichtserstellung mit Befunden schreibt das Kit zusätzlich `<prefix>-remediation-form-v<N>.html` und `.md`: Einleitung, Tabelle der Behebungsergebnisse, Details je Befund (Status, Beschreibung der Behebung, Ergebnis der Verifizierung, Nachweis der Behebung, Nachweis des Nachtests) und einen Unterschriftenblock. Ohne Befunde wird kein Formular geschrieben.

- **Baseline.** Die ersten Befunde werden automatisch in `reports/baseline.json` eingefroren. Ist das ursprüngliche Assessment abgeschlossen, führen Sie `python audit.py --project <name> baseline` aus, damit alle ursprünglichen Befunde die Referenz bilden. `clean` behält diese Datei.
- **Status werden berechnet, nicht eingetippt.** Ein Baseline-Befund gilt nur dann als *behoben*, wenn sein Modul nach der Baseline erneut lief und ihn nicht mehr meldet. Befunde, die weiterhin auftreten oder nicht erneut getestet wurden, sind *in Bearbeitung*. Der Systembetreiber kann `status: accepted` (*Risiko akzeptiert*) setzen; *behoben* lässt sich nicht per Konfiguration setzen. Befunde, die nach der Baseline auftreten, werden ebenfalls aufgeführt.
- **Aus vorhandener Konfiguration ausgefüllt.** Systemname und URL aus `targets.yml`; IP-Adresse, wenn sie in `base_url` oder `tls_host` steht; Umgebung aus `environment` in `targets.yml` oder einer dev/staging/prod-Kennung im Hostnamen; Systembetreiber aus `report.owner`; behebendes Team aus `report.organization`; Unterzeichner aus `plan.approver` der Kapazitätstest-Konfiguration; Assessment-Daten aus den Zeitpunkten der in der Baseline eingefrorenen Ergebnisse.
- **Weitere Felder** (Dokumentnummer, Grundlage, Beschreibung der Behebung, Nachweisbilder) stammen aus `projects/<name>/config/remediation-form.yml` (Kopie von `config/remediation-form.example.yml`). Nicht gesetzte Felder erscheinen als leere Felder zum Ausfüllen. Bearbeiten Sie die Formulardateien nicht direkt: Sie werden bei jeder Berichtserstellung neu geschrieben.

## 7. Rollback

Destruktive Module (`mass-assignment`, `ratelimit`, `session-mgmt` sowie `zap api` und `zap full` mit `snapshot`) stellen das Ziel automatisch als letzte Phase wieder her, nachdem der Bericht erstellt wurde.

1. Der Runner protokolliert die Wiederherstellung unmittelbar nach jedem Schreibzugriff in `reports/rollback_journal.json` (absturzsicher).
2. Nach der Berichtserstellung stellt `audit.py` alle Änderungen wieder her.
3. Das Wiederherstellungsprotokoll liegt in `reports/rollback.json`.

Schlägt die automatische Wiederherstellung fehl (z. B. Verbindungsabbruch), wiederholen Sie sie:

```
python audit.py rollback
```

Bei `zap api` und `zap full` bricht eine fehlgeschlagene Sicherung den Scan ab. Ohne `snapshot`-Block lassen sich Datenänderungen nicht wiederherstellen.

## 8. Erweiterte Optionen

Die globalen Optionen `--project`, `--color` und `--lang` können an beliebiger Stelle stehen und gelten für alle Module.

### Mehrere Projekte (parallel)

Ohne `--project` nutzt das Kit `config/`, `tests/<modul>/*.yml` und `reports/` im Kit-Ordner (ein Projekt).
Geben Sie jedem Projekt einen eigenen Ordner, damit mehrere Projekte gleichzeitig aus getrennten Terminals geprüft werden können:

```
python audit.py --project my-app init authz,upload
python audit.py --project my-app all
python audit.py --project client-b headers
```

- Ein reiner Name (z. B. `my-app`) bedeutet `projects/<name>/` im Kit (bereits in `.gitignore`). Ein absoluter oder relativer Pfad bedeutet genau diesen Ordner.
- `init` kopiert `targets.example.yml` und die Konfiguration der genannten Module und legt `reports/` an.
- Gleichwertig: Env `SAK_PROJECT_DIR`, `make <target> PROJECT=<name|ordner>`, `.\audit.ps1 <modul> -Project <name|ordner>`.
- Zugangsdaten bleiben in Umgebungsvariablen, sodass jedes Terminal andere Werte nutzen kann.

Bei gleichzeitigem Betrieb:

- Trivy nutzt einen gemeinsamen DB-Cache (`~/.cache/sak-trivy`); parallele Läufe werden per Dateisperre eingereiht. Mit `trivy_cache_dir` erhalten Sie einen eigenen Cache.
- ZAP full, Trivy und semgrep belasten den RAM stark; führen Sie sie bei knappem Speicher nacheinander aus.
- Führen Sie nie zwei destruktive Module gleichzeitig gegen dasselbe Ziel aus.

### Aus einem beliebigen Verzeichnis ausführen

`python audit.py` funktioniert nur im Kit-Ordner. Aus einem anderen Ordner nutzen Sie den vollständigen Pfad zu `audit.py`.
Der Projektordner kann beliebig liegen, da die Konfiguration aus dem Projektordner gelesen wird.

```
python C:\tools\ronda-sentinel\audit.py --project C:\Users\you\sak-projects\my-app all
& C:\tools\ronda-sentinel\audit.ps1 all -Project C:\Users\you\sak-projects\my-app
python3 /opt/ronda-sentinel/audit.py --project ~/sak-projects/my-app all
make -C /opt/ronda-sentinel all PROJECT=/home/you/sak-projects/my-app
```

Zeile 1-2 gelten für Windows PowerShell, Zeile 3-4 für Linux/macOS. Bei `make -C` einen absoluten Pfad verwenden, da `make` in den Kit-Ordner wechselt.

Die Abkürzung `sak` erspart den langen Pfad. Einmalig einrichten:

```
function sak { python C:\tools\ronda-sentinel\audit.py @args }
alias sak='python3 /opt/ronda-sentinel/audit.py'
sak --project C:\Users\you\sak-projects\my-app all
sak --project C:\Users\you\sak-projects\client-b headers
```

Zeile 1 gehört in das PowerShell-Profil (`notepad $PROFILE`), Zeile 2 in `~/.bashrc` oder `~/.zshrc`. Zeile 3-4: Aufruf aus jedem Ordner.

Ein relativer Projektpfad wird vom Ordner aus aufgelöst, in dem der Befehl ausgeführt wird. Legen Sie Projektordner außerhalb des Kit-Ordners ab, damit sie beim Löschen des Kit-Ordners nicht verloren gehen.

### Bug-Bounty-Modus

Für Programme auf HackerOne, Bugcrowd, Intigriti und ähnlichen Plattformen. Scope und Rate-Limit von der Programmseite übernehmen und den Block `bounty:` in der `targets.yml` des Projekts aktivieren.

```yaml
bounty:
  enabled: true
  in_scope: ["app.example.com", "*.example.com"]
  out_of_scope: ["admin.example.com"]
  max_rps: 5
  allow_active: []
```

- `in_scope` verwendet Hostnamen. `*.example.com` passt nur auf Subdomains, nicht auf die Apex-Domain; diese separat eintragen. `out_of_scope` gewinnt immer.
- Jedes Modul lehnt Hosts außerhalb des Scopes ab, auch die `base_url` in der Modulkonfiguration.
- Module mit aktivem Datenverkehr werden abgelehnt: `injection`, `ratelimit`, `session-mgmt`, `mass-assignment`, `upload`, `ssrf`, `auth-policy`, `jwt`, `role-escalation`, `bola`, `llm-injection`, `zap api`/`zap full`, Portscan, nuclei, Crawl und Fuzzing in `recon` sowie die Blöcke `solve`, `attempt_limit` und `enforcement` von `captcha` (der passive Teil läuft weiter). Den Namen nur dann in `allow_active` eintragen (`recon-active`, `zap-api`, `zap-full`, `captcha-active` für die Fälle, die kein vollständiges Python-Modul sind), wenn die Programmregeln es erlauben. Das Modul `load` wird im Bounty-Modus immer abgelehnt, auch wenn sein Name in `allow_active` steht.
- `recon` verwirft Subdomains außerhalb des Scopes vor dem Probing und übergibt `max_rps` an httpx (`-rl`).
- Alle Python-Module werden automatisch begrenzt, ohne Konfiguration je Modul: Jede Anfrage (auch jeder Redirect und Retry) wird gegen den Scope geprüft und so getaktet, dass die Gesamtrate `max_rps` nie überschreitet, gleichmäßig verteilt ohne Spitzen. Ein Redirect auf einen Host außerhalb des Scopes wird vor dem Senden blockiert. Lässt sich der Scope nicht laden, läuft das Modul gar nicht erst.
- Ausnahmen: Docker-Tools (`zap` baseline und `tls`) erhalten nur die Scope-Prüfung, da `max_rps` für einen Prozess außerhalb von Python nicht erzwingbar ist. Die Browser-Cache-Prüfung in `clientleak` ist im Bounty-Modus deaktiviert, weil Chromium sich nicht beschränken lässt, ohne den Cache abzuschalten; Beweis-Screenshots in `authz` laufen weiterhin über den Guard.

Empfohlener Ablauf:

```
python audit.py --project acme-h1 init recon,clientleak,cors,open-redirect,cookie-flags,response-leak,webstack
python audit.py --project acme-h1 scope https://app.example.com
python audit.py --project acme-h1 recon
python audit.py --project acme-h1 clientleak
```

`scope` ohne Argument zeigt den aktiven Scope; mit Host oder URL antwortet es *in scope* oder *out of scope* (Exit-Code 1). Scanner-Ergebnisse sind nur eine erste Karte: vor dem Melden manuell verifizieren und einen PoC schreiben, da automatische Funde oft als Duplicate gelten.

### Autor und Unternehmen im Bericht

Die Zeile „Operator" in den HTML-, Markdown- und Folienberichten stammt aus dem Block `report:` in `targets.yml`.
Der Kredit für Ronda Sentinel bleibt immer in der Zeile „Alat" (Werkzeug).

```yaml
report:
  operator: "Jane Doe"
  organization: "Example Corp"      # "" blendet das Unternehmen aus
  contact: "audit@example.com"      # "" blendet den Kontakt aus
  # version: "2.0"                 # optional, siehe Dokumentversion unten
```

- Nicht gesetzte Felder übernehmen die Standardwerte des Kits: Autor „Sapto Hadi", Firma „PT. Wahana Reka Tekindo", Kontakt „wahanarekatekindo@gmail.com" (der Kontakt gilt nur für die Standardfirma). Den Block oben ausfüllen, damit Berichte Ihre Identität tragen.
- Die Optionen `--operator`, `--org` und `--contact` überschreiben `targets.yml` und die Env für einen Lauf, z. B. `python audit.py --operator "Jane Doe" --org "Example Corp" --contact audit@example.com report`. Ein leerer Wert (`--org ""`) blendet das Feld aus.
- Die Env `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG` und `SAK_REPORT_CONTACT` überschreiben `targets.yml`. Die älteren Namen `prepared_by` und `SAK_REPORT_AUTHOR` funktionieren weiterhin.
- Die **Dokumentversion** wird automatisch ab 1 nummeriert und steigt um eins, sobald ein Lauf den Berichtsinhalt ändert, z. B. nach einer Korrektur und einem erneuten Lauf. Ein erneuter Lauf mit demselben Ergebnis erhöht die Nummer nicht. Pentest- und Kapazitätsbericht werden getrennt nummeriert. Die Nummer liegt in `reports/document-versions.json`, das `clean` beibehält; die Datei löschen, um wieder bei 1 zu beginnen. Mit `version` in `targets.yml` lässt sich die Nummer manuell festlegen.

### Technologie und Umgebung im Bericht

Pentest-Bericht und Kapazitätsbericht enthalten einen Abschnitt *Technology and Environment* nach der Berichtspraxis von Beratungen (PTES, NIST SP 800-115, OWASP WSTG und die Testumgebung nach ISO/IEC/IEEE 29119-3). Er hat drei getrennte Gruppen, damit klar ist, was belegt und was nur angegeben ist:

- **Detected**: direkt vom Ziel gelesen, nämlich die Banner `Server`, `X-Powered-By` und `Via`, die ausgehandelte TLS-Version und HTTP/2 (ALPN). Quellen sind die Module `headers`, `webstack` und `load`. Jede Zeile nennt das *Ziel* (`host:port`) des zugehörigen Dienstes.
- **Declared**: vom Systemeigner angegeben, nämlich der Block `stack:` in `targets.yml` und `plan.system` des Kapazitätstests. Der Test überprüft diesen Teil nicht.
- **Test tools**: die Versionen der Werkzeuge, die die Daten erzeugt haben (OWASP ZAP, Trivy, semgrep, Gitleaks, testssl.sh), die Kit-Version und die Python-Version.

```yaml
stack:
  Database: "PostgreSQL 16"
  Cache: "Redis 7"
  Application: "Laravel 11"
```

**Microservice-Architekturen.** Die Erkennung arbeitet pro getesteter URL, daher wird nicht jeder Dienst automatisch erkannt. `headers` liest nur `base_url`, und `load` liest nur den ersten Endpoint. Bei einem Gateway (z. B. Traefik) ist nur das Gateway sichtbar, sofern nicht jeder direkt erreichbare Dienst in `extra_targets` von `webstack.yml` steht. Interne Komponenten wie Datenbank, Cache, Queue und Framework-Version sind von außen nicht sichtbar; sie gehören in den Block `stack:`.

**Versionen maskieren.** Die Stack-Versionen sind für Angreifer wertvoll. Mit `--redact` (oder `SAK_REDACT=1` oder `report.redact: true` in `targets.yml`) lässt sich der Bericht für Empfänger außerhalb des Testteams vorbereiten:

```bash
python audit.py --project my-app --redact report
```

Die Versionsnummern des *Detected*-Stacks und der *Test tools* werden durch `[x.x.x]` ersetzt, auch in den Banner-Zitaten der Befunde der Module `webstack` und `headers`. Komponentennamen, TLS-Version und HTTP/2-Unterstützung bleiben, weil die Schlussfolgerungen der Befunde davon abhängen. Die Trivy-Dependency-Tabellen, Texte von Drittwerkzeugen und CVE-Nummern werden nicht maskiert. Ohne die Option zeigt der Bericht die Versionen vollständig.

### Farben in der Konsole

Farben erscheinen nur in einem interaktiven Terminal (`auto`) und gelangen nie in JSON-Dateien oder Berichte.

| Methode | Wirkung |
|---|---|
| `--color always` (oder nur `--color`) | Erzwingt Farben, auch in eine Pipe |
| `--no-color` oder `--color never` | Ausschalten |
| Env `NO_COLOR=1` | Ausschalten |
| Env `SAK_COLOR=always\|never\|auto` | Wie `--color`; überschreibt `NO_COLOR` und `FORCE_COLOR` |
| Env `FORCE_COLOR=1` oder `CLICOLOR_FORCE=1` | Erzwingt Farben |

Git Bash wird oft nicht als Terminal erkannt; verwenden Sie `--color always`.

### Sprache und technische Begriffe

Technische Begriffe bleiben englisch und werden in Berichten kursiv gesetzt; die Liste steht in `glosarium.yml` (id, en, de).

- Wählen Sie die Sprache mit `--lang id|en|de`, der Env `SAK_LANG` oder `report.language` in `targets.yml` (Standard `en`).
- Der vollständige Textkatalog existiert derzeit nur für `id`; andere Sprachen verwenden den `id`-Text mit dem Glossar der gewählten Sprache.
- Details und Ergänzen von Begriffen: [Glossar und Sprache](glosarium.de.md).

## 9. CI-Integration

- `deps` kann bei jedem PR laufen, da kein laufendes Ziel nötig ist. Das Ergebnis ist informativ (Exit-Code 0).
- Dynamische Tests benötigen ein laufendes Ziel; führen Sie sie geplant gegen Dev/Staging aus, nicht gegen Produktion.
- Zugangsdaten über GitHub Secrets. Testmodule liefern Exit-Code 1, wenn Fehler auftreten.

Beispiel-Pipeline: [security-audit.yml](../.github/workflows/security-audit.yml).

## 10. Befunde in Tests übersetzen

Um einen Befund aus einem Pentest-Bericht abzusichern, siehe [temuan-to-test-mapping.de.md](temuan-to-test-mapping.de.md): Zuordnung von Befundklassen zu Modulen samt Hinweis, wie der Testfall ergänzt wird.

## 11. Troubleshooting

| Symptom | Ursache und Lösung |
|---|---|
| `can't open file '...\audit.py'` | Ausführung außerhalb des Kit-Ordners. Vollständigen Pfad, `audit.ps1` oder die Abkürzung `sak` verwenden (Abschnitt 8). |
| `config/targets.yml belum ada` oder `<ordner>\config\targets.yml belum ada (project: ...)` | Konfiguration nicht angelegt oder falscher Projektpfad. `python audit.py --project <name> init` ausführen. |
| `<config> belum ada - salin dari contoh .example-nya` | Modulkonfiguration fehlt. `init <modul>` ausführen oder die `.example.yml` kopieren. |
| `Docker tidak ditemukan di PATH` oder Scanner schlägt fehl | Docker installieren und sicherstellen, dass es läuft und Images laden kann. |
| ZAP oder testssl `Connection refused` bei `localhost`-Ziel | Im Container zeigt `localhost` auf den Container selbst. `docker_network` in `targets.yml` setzen. |
| Sanctum-Login schlägt mit 500 „Session store not set" fehl | `auth.sanctum.origin` stimmt nicht mit `SANCTUM_STATEFUL_DOMAINS` des Servers überein. |
| Login schlägt trotz korrekter Zugangsdaten fehl | Umgebungsvariable nicht gesetzt (leerer Wert). Im selben Terminal setzen. |
| Viele Login-Requests mit 429 abgelehnt | Rate Limit des Ziels. Pause zwischen den Requests einlegen. |
| Zertifikatsfehler bei Dev-Ziel mit selbstsigniertem Zertifikat | Speichern Sie das Serverzertifikat als PEM-Datei und setzen Sie `REQUESTS_CA_BUNDLE=<datei>.pem`; die Prüfung bleibt aktiv und gilt für alle Python-Runner. `SAK_INSECURE_TLS=1` schaltet die Prüfung nur in `headers` und einigen Runnern ab. Beides gilt nicht für ZAP und `tls`. |
| `clientleak` überspringt die Browser-Prüfung | Playwright ist nicht installiert (optional). |
| `semgrep` überschreitet das Zeitlimit | `semgrep_paths` einengen oder `semgrep_timeout_minutes` erhöhen. |
| `trivy` überschreitet das Zeitlimit | Große, irrelevante Ordner zu `trivy_skip_dirs` hinzufügen oder `trivy_timeout_minutes` erhöhen. |
| Seltsamer Text wie `^[[32m` oder gar keine Farbe | Terminal unterstützt kein ANSI: `--no-color` verwenden. Keine Farbe, weil die Ausgabe umgeleitet ist oder das Terminal nicht erkannt wird: `--color always` verwenden und sicherstellen, dass `NO_COLOR` nicht gesetzt ist. |
