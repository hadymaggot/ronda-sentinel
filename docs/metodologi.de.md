[<img src="https://flagcdn.com/id.svg" width="18" alt="ID"> Indonesia](metodologi.md) · [<img src="https://flagcdn.com/gb.svg" width="18" alt="EN"> English](metodologi.en.md) · **<img src="https://flagcdn.com/de.svg" width="18" alt="DE"> Deutsch**

# Methodik

Das Kit macht aus einem OWASP-basierten Pentest-Ablauf automatisierte Regressionstests: Eine einmal gefundene Schwachstellenklasse darf nicht unbemerkt wiederkehren, und mechanische Klassen (Security-Header, TLS, Password Policy, verwundbare Abhängigkeiten) werden bei jedem Lauf abgedeckt.

## Referenzen

| Thema | Standard oder Tool |
|---|---|
| Severity | OWASP Risk Rating (Likelihood x Impact) |
| Befundkategorien | OWASP Top 10 2021, OWASP API Security Top 10 2023 |
| Geprüfte Controls | OWASP ASVS |
| DAST | OWASP ZAP |
| CVE-Abhängigkeiten und Secrets | Trivy |
| TLS | testssl.sh |
| SAST und committete Secrets | semgrep, gitleaks |

## Testansatz (Blackbox, Greybox, Whitebox)

Der Pentest-Bericht enthält einen Abschnitt *Testing approach*, den das Kit automatisch aus den tatsächlich ausgeführten Modulen bestimmt. Der Operator wählt ihn nicht, und es gibt keine Option `--*box`, sodass ein Bericht keinen Ansatz behaupten kann, der nicht durchgeführt wurde.

| Ansatz | Informationen des Testers | Module, die ihn kennzeichnen |
|---|---|---|
| Blackbox | Keine internen Informationen und keine Zugangsdaten; das System wird von außen getestet | `headers`, `zap`, `cors`, `webstack`, `injection`, `clientleak` und weitere Module ohne Konto |
| Greybox | Teilinformationen: Testkonten je Rolle und/oder die API-Spezifikation | `authz`, `upload`, `mass-assignment`, `session-mgmt`, `role-escalation`, `bola` |
| Whitebox | Zugriff auf Quellcode und Dependencies | `deps` (Trivy, semgrep, gitleaks) |

Das Gesamtlabel verbindet die durchgeführten Ansätze, z. B. *Blackbox + Greybox*. Ein nicht durchgeführter Ansatz erscheint mit ❌ in der Berichtstabelle. Daher wird `python audit.py all` auf einem Ziel ohne Konten und ohne `code_path` als Blackbox berichtet.

## Phasen

**Statischer Scan zuerst:** `python audit.py deps`. Er benötigt kein laufendes Ziel und ist daher auf einem PR gefahrlos ausführbar: CVE-Abhängigkeiten, SAST OWASP Top 10 und committete Secrets.

**Dynamische Prüfungen**, sobald ein dev/staging-Ziel verfügbar ist:

| Modul | Was geprüft wird |
|---|---|
| `zap baseline` | Passive Scan, greift nicht an. |
| `zap api` | Scan aus einer OpenAPI-Definition; kann über `ZAP_AUTH_HEADER` hinter einem Login laufen. |
| `authz` | Regression der Zugriffskontrolle je Rolle: Privilege Escalation, IDOR, gefälschte `X-Auth-*`-Header vom Client, Gateway-Bypass direkt zum Service-Port. |
| `mass-assignment` | Mass Assignment / Broken Object Property Level Authorization (BOPLA). |
| `clientleak` | Caching sensibler Responses, Secrets/Endpoints in JS- und HTML-Bundles, Source Maps, offengelegte Dateien. |
| `upload` | Abweisung gefährlicher Datei-Uploads. |
| `auth-policy` | Passwortstärke und Captcha-Regenerierung. |
| `cors`, `open-redirect` | CORS-Fehlkonfiguration und Open Redirect. |
| `injection` | SQL Injection (error-based, boolean-based, optional time-based); nicht-destruktiv, nur lesendes Probing. |
| `webstack` | Webserver-Version aus dem Banner, abgeglichen mit bekannten CVEs (z. B. Apache mod_http2, NGINX HTTP/2); nicht-destruktiv. |
| `tls`, `headers` | Veraltete TLS-Protokolle/-Cipher und fehlende Security-Header. |

**Bericht:** `python audit.py report` baut `reports/<prefix>-pentest-report-v<N>.html`, `.md` und `<prefix>-pentest-slides-v<N>.html` zusammen. `audit.py all` ruft report am Ende automatisch auf. Der Kapazitätstest (Modul `load`) landet immer in getrennten Berichten, `<prefix>-capacity-report-v<N>.html` und `.md`, nie im Pentest-Bericht.

**OWASP-ZAP-Alerts** werden einzeln berichtet, jeder als eigener Befund (`zap-<alertRef>`). Severity, Confidence, Beschreibung, Lösung, Referenzen, CWE/WASC sowie jede Instanz (URL, Parameter, Beleg) stammen direkt aus dem ZAP-Ergebnis, nicht aus einem generischen Text. Beschreibung und Lösung behalten den Originalwortlaut von ZAP (Englisch). Die Management-Zusammenfassung nennt jeden Alert je Severity, einschließlich Low und Info.

Weitere Module in `PY_MODULES`: `cookie-flags`, `response-leak`, `openapi-coverage`, `ratelimit`, `session-mgmt`, `captcha`, `jwt`, `ssrf`, `role-escalation`, `bola`, `llm-injection` sowie `recon`. Das Modul `load` (Kapazitätstest) läuft nur explizit und mit schriftlicher Freigabe; das Vorgehen beschreibt der [Leitfaden Kapazitätstest](uji-kapasitas.de.md).

## Nicht-destruktiv und Rollback

Die meisten Runner senden gewöhnliche Requests und lesen Status/Inhalt der Response: kein Exploit, kein Löschen von Daten, kein Brute-Force. Upload-Payloads sind bewusst harmlos (nur Marker), um die Validierung zu prüfen.

`zap full` (Active Scan) ist abgetrennt und mit einer Warnung versehen; nur in einem eigenen Environment ausführen, nie in Production.

Einige Module schreiben ins Ziel (`mass-assignment` injiziert verbotene Felder) oder erzeugen Testdaten (`ratelimit`, `session-mgmt`). Für sie gilt:

1. Jeder Schreibvorgang wird unmittelbar nach der Ausführung ins Rollback-Journal protokolliert.
2. Als letzter Schritt nach der Berichterstellung wird das Ziel automatisch in den Ausgangszustand zurückversetzt.
3. Das Wiederherstellungsprotokoll liegt in `reports/rollback.json`; `python audit.py rollback` führt die Wiederherstellung bei Bedarf erneut aus.

So hinterlässt auch destruktives Testen das Ziel unverändert.

## OS-übergreifend

Alle Befehle laufen über `python audit.py ...`, daher ist das Verhalten unter Windows und Linux identisch. Die Scanner nutzen offizielle Docker-Images. Die `.sh`-Skripte in `scanners/` sind für Linux-Nutzer optional; `.gitattributes` erzwingt das Zeilenende LF, damit ein Bind-Mount in Container von Windows aus unproblematisch bleibt.

## Grenzen

- Der Bericht ist das Ergebnis einer Automatisierung, kein Ersatz für einen manuellen Pentest.
- Scanner-Befunde können False Positives sein; vor der finalen Severity verifizieren.
- Business-Logic-Lücken werden nur erkannt, wenn ein Test eigens dafür geschrieben wurde.
- Der Prüfumfang beschränkt sich auf die beim Lauf konfigurierten Ziele und Endpoints.
