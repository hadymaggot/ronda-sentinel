# Leitfaden Kapazitätstest (Modul `load`)

[Bahasa Indonesia](uji-kapasitas.md) · [English](uji-kapasitas.en.md)

Das Modul `load` steigert die Last schrittweise, bis das System seine Grenze erreicht, bestätigt die maximale Kapazität durch Wiederholungen und erstellt einen Bericht im Aufbau eines Testabschlussberichts (ISO/IEC/IEEE 29119-3). Dieser Leitfaden beschreibt das in der Beratung übliche Vorgehen: Einsatzregeln, Standort des Lastgenerators, Vorgehen mit oder ohne vereinbarte Kapazität, Vorbereitung, Durchführung, Abbruch und das Lesen des Berichts.

## Wann dieses Modul eingesetzt wird

- Ermittlung der maximalen Kapazität und des Punkts, ab dem die Leistung nachlässt (Basistest).
- Nachweis, dass das System vereinbarte nichtfunktionale Anforderungen (NFR) oder ein SLA erfüllt (Verifikationstest).
- Prüfung der Belastbarkeit bei Dauerlast (Soak) und der Erholung nach einer Lastspitze (Spike).
- Vergleich der Kapazität vor und nach Architektur-, größeren Dependency- oder Infrastrukturänderungen.

Ein Kapazitätstest ist ein kontrollierter Denial of Service (DoS). Das Modul wird daher weder von `audit.py all` noch von der Standard-Pipeline des Runners ausgeführt, ist im Bounty-Modus deaktiviert und verweigert jedes Ziel außer Loopback, solange `plan.approval` leer ist.

## Einsatzregeln (Rules of Engagement)

Vereinbaren Sie vor dem Test schriftlich mit dem Systemeigentümer:

| Punkt | Inhalt | Konfigurationsschlüssel |
|---|---|---|
| Freigabe | Referenz des Schreibens, Tickets oder der E-Mail mit der Freigabe | `plan.approval` |
| Zeitfenster | Datum und Uhrzeit des Tests, möglichst außerhalb der Spitzenzeiten | `plan.window` |
| Lastobergrenze | Höchste erlaubte Last; keine Phase überschreitet sie | `plan.max_load` |
| Umfang | Getestete und ausgenommene Endpoints; nur lesende Requests | `endpoints`, `plan.scope`, `plan.out_of_scope` |
| Abnahmekriterien | Durchsatzziel, p95- und Fehlergrenze, falls vorhanden | `acceptance` |
| Abbruchkriterien | Fehler- und Latenzgrenzen, die den Test automatisch beenden | `max_error_rate`, `max_p95_ms` |
| Kontakte | Verantwortliche für Anwendung, Infrastruktur und NOC/SOC während des Tests | in der Freigabe erfasst |
| Rollen | Tester, Prüfer und Freigeber | `plan.tester`, `plan.reviewer`, `plan.approver` |

## Topologie: von wo der Test läuft

Der Standort des Lastgenerators entscheidet, ob der Messwert die Kapazität des Systems oder eine Grenze des Testpfads ist.

| Topologie (`plan.topology`) | Bewertung | Einsatz |
|---|---|---|
| `same-network` | **Empfohlen** für formale Tests | Separate Maschine (VM) im selben Netz oder Rechenzentrum wie das System, ausreichend dimensioniert (z. B. 4 vCPUs oder mehr), die denselben Einstiegspunkt wie die Nutzer verwendet (Domain und Reverse Proxy) |
| `remote-internet` | Ergänzend | Misst die Nutzererfahrung von außen, inklusive CDN und WAF; mit niedrigerer Lastobergrenze und in Abstimmung mit dem CDN- oder WAF-Anbieter |
| `remote-vpn` | Eingeschränkt | Wenn das System nur über VPN oder Tunnel erreichbar ist; das VPN sättigt oft vor dem System |
| `same-host` | **Nicht empfohlen** | Nur zum Ausprobieren des Moduls oder zur Diagnose einer Komponente; der Generator konkurriert mit der Anwendung um CPU und Speicher und umgeht den Netzpfad der Nutzer, der Bericht markiert das Ergebnis als verzerrt |

Übliches Muster: ein formaler Lauf aus `same-network` für die Anwendungskapazität, bei Bedarf ein weiterer Lauf aus `remote-internet` mit niedrigerer Last für den End-to-End-Pfad. Ein Tester-Laptop über WLAN, VPN oder WARP eignet sich nur für kleine Versuche, da dessen Uplink zuerst sättigt. Der Bericht prüft dies (Little'sches Gesetz und Planungsverzug) und warnt, wenn der Lastgenerator vermutlich der Engpass war. Geprüft werden die Stufen, die das Ergebnis bestimmen: die beste bestandene Stufe und die erste Stufe darüber. Generator-Worker, die aufgebraucht sind, weil der Server langsam antwortet (angebotene Rate × Bedienzeit über der Worker-Anzahl), gelten nicht als schwacher Generator: das ist die Warteschlange des Servers, die bis zum Generator reicht.

## Mit oder ohne vereinbarte Kapazität

**Vereinbarung vorhanden (Verifikationstest).** Füllen Sie `acceptance` mit der Zahl gleichzeitig aktiver Nutzer zur Spitzenzeit (`concurrent_users`); das Durchsatzziel wird als Nutzer ÷ `request_interval_seconds` (Standard 10 s) × `headroom` (Standard 1,5) berechnet und mit einer p95-Grenze von standardmäßig 1000 ms und einer Fehlergrenze von standardmäßig 1 % bewertet. Jeder Wert kann überschrieben oder `target_rps` direkt gesetzt werden. Füllen Sie außerdem, falls der Systemeigentümer die Last begrenzt, `plan.max_load`. Der Bericht bewertet jedes Kriterium (erfüllt oder nicht), berechnet die Reserve (Kapazität geteilt durch Ziel) und macht nicht erfüllte Kriterien zu Befunden. Wird `plan.max_load` vor der Sättigung erreicht, endet der Test mit dem Grund „vereinbarte Lastobergrenze erreicht" und der Bericht nennt die Kapazität „mindestens diesen Wert", nicht die Systemgrenze. Um die echte Grenze zu kennen, vereinbaren Sie eine höhere Obergrenze oder testen Sie in einer produktionsnahen Staging-Umgebung.

**Keine Vereinbarung (Basistest).** Lassen Sie `acceptance` weg. Schriftliche Freigabe und eine Sicherheitsgrenze (`max_rps` oder, falls angegeben, `plan.max_load`) bleiben Pflicht, denn ein Test ohne Grenze ist ein Angriff. Das Ergebnis ist informativ, und der Bericht schlägt Abnahmekriterien aus der Messung vor: ein Ziel von etwa 70 % der Kapazität, eine p95-Grenze vom 1,5-Fachen des dort gemessenen Werts und eine Fehlergrenze von 1 %. Besprechen Sie den Vorschlag mit dem Systemeigentümer und verwenden Sie ihn im nächsten Verifikationstest als `acceptance`.

## Rate Limiter und Allowlist

Ein Rate Limiter hält eine Flut von Requests aus einer Quelle zurück. Da der Lastgenerator eine Quelle ist, bestimmt der Zustand des Rate Limiters, was gemessen wird. Das Modul unterstützt drei Szenarien (`rate_limit.scenario`):

| Szenario | Bedingung | Was belegt wird |
|---|---|---|
| `without-allowlist` (Standard) | Der Generator durchläuft den Rate Limiter wie jeder Client | Der Rate Limiter greift mit HTTP 429 (der erste begrenzte Request wird erfasst) und der Dienst bleibt ohne Anstieg von 5xx oder Timeouts gesund |
| `with-allowlist` | Die Generatoradresse ist im Testfenster vom Rate Limiter ausgenommen | Die echte Kapazität der Anwendung hinter dem Rate Limiter |
| `both` | Zuerst `with-allowlist`, dann wird die Allowlist abgeschaltet und `without-allowlist` läuft | Beides, dazu der Nachweis, dass der Rate Limiter nach dem Test wieder aktiv ist |

Das Szenario lässt sich je Lauf über die Umgebungsvariable `SAK_LOAD_SCENARIO` ändern. Ein Lauf einer Bedingung wird mit einem Lauf der anderen Bedingung gegen dasselbe Ziel zusammengeführt, sodass der Bericht beide auch bei getrennten Läufen vergleicht. Setzen Sie `expected: true`, wenn das Ziel einen Rate Limiter haben muss: Ein Limiter, der nie greift, wird dann zum Befund. Ohne diese Angabe ist das Ergebnis informativ. Hat der Limiter bereits einige HTTP 429 beantwortet, der Dienst aber zuerst versagt (5xx oder Timeouts über der Grenze, bevor 429 überwog), weist der Bericht das gesondert aus: die Grenze liegt über der Kapazität des Dienstes und schützt ihn daher nicht.

Ein Urteil über den Rate Limiter gibt es nur, wenn er tatsächlich geprüft wurde. Das Modul erfasst je Stufe die gesendete Rate, also die Requests, die den Generator wirklich verlassen haben, nicht die angebotene Rate. Tragen Sie in `expected_requests` und `window_seconds` (Standard 1) die am Ziel konfigurierte Grenze ein. Bleibt die höchste gesendete Rate unter dieser Grenze oder fällt der Generator hinter die angebotene Rate zurück, meldet der Bericht den Rate Limiter als „nicht geprüft“ und erzeugt keinen Befund. Ohne `expected_requests` und ohne `expected: true` gilt das Ausbleiben von HTTP 429 als „nicht ausgelöst“, nicht als Beleg, dass kein Rate Limiter existiert.

Um einen Rate Limiter nachzuweisen, muss die gesendete Rate seine Grenze überschreiten, auch wenn das Backend dahinter bereits langsam ist. Die Standard-Engine (`engine: threads`) nutzt einen Thread je laufendem Request und erschöpft die CPU, wenn Hunderte Requests warten. Verwenden Sie `engine: async` (Open-Modell), eine asyncio-Event-Loop mit Keep-alive-Verbindungspool, und setzen Sie `max_workers` auf Rate mal schlechteste Bedienzeit, etwa 150 Requests/Sekunde × 5 Sekunden = 750. Die Async-Engine liest keine Proxy-Umgebungsvariablen.

Kapazität des Dienstes und Rate Limiter lassen sich in einem Lauf prüfen, mit der Rate-Limiter-Phase (`rate_limit.probe.enabled: true`). Die Phase läuft nach Steigerung, Bestätigung, Soak und Spike in der Bedingung ohne Allowlist: eine Stufe mit dem `multiplier`-fachen der Grenze (`expected_requests` / `window_seconds`, standardmäßig 1,5-fach) für `seconds` Sekunden, innerhalb von `plan.max_load`, auf den in `endpoints` gewählten Endpoints (leer bedeutet der gesamte Mix). Das Urteil über den Rate Limiter stammt dann aus dieser Phase, und der Bericht zeigt ihre Messwerte: Last, Senderate, HTTP 429, Fehler, Latenz sowie die Grenze des Rate Limiters im Vergleich zur gemessenen Kapazität. Liegt die Grenze über der Kapazität und versagt der Dienst trotzdem, stellt der Bericht fest, dass der Rate Limiter den Dienst nicht schützt.

Im Szenario `both` laufen `allowlist_on` und `allowlist_off` auf dem Generatorrechner und ändern die Allowlist am Ziel, etwa ein Skript, das die Allowlist-Variable der Anwendung setzt und den Dienst neu startet. Sind beide leer, bittet das Modul den Operator um die manuelle Änderung. Die Allowlist wird am Ende immer abgeschaltet, auch bei einem Abbruch mit Strg+C.

```
rate_limit:
  scenario: both
  expected: true
  expected_requests: 300
  allowlist_on: "./allowlist.sh on"
  allowlist_off: "./allowlist.sh off"
```

Die Allowlist enthält nur die Generatoradresse, gilt nur im vereinbarten Zeitfenster und wird in `rate_limit.note` festgehalten, damit sie im Bericht erscheint. Rate Limiter für Login und Anti-Spam sollten nicht ausgenommen werden.

## Vorbereitung

1. Holen Sie die schriftliche Freigabe ein und tragen Sie die Referenz in `plan.approval` ein.
2. Wählen Sie die Umgebung. Bevorzugt eine produktionsnahe Staging-Umgebung. Produktion nur mit ausdrücklicher Freigabe, außerhalb der Spitzenzeiten und mit vereinbarter Lastobergrenze.
3. Informieren Sie NOC/SOC, Hosting-Anbieter sowie WAF- oder CDN-Betreiber, damit der Testverkehr nicht als Angriff gilt. Um die Anwendung hinter einem Rate Limiter zu messen, lassen Sie die IP-Adresse des Generators in der Testumgebung ausnehmen. Ohne diese Ausnahme wird der Rate Limiter gemessen.
4. **Pflicht:** Installieren Sie [node_exporter](https://github.com/prometheus/node_exporter) auf dem Zielserver (standardmäßig Port 9100) und tragen Sie dessen `/metrics`-URL in `monitor.sources` ein. Ohne node_exporter verweigert `load` den Start, da sich der Sättigungspunkt nicht CPU und Speicher zuordnen lässt und die Abschnitte zu Ressourcen und Engpässen im Bericht leer bleiben. Vor der ersten Last prüft das Modul jede Quelle: Sie muss vom Generator erreichbar sein, im Prometheus-Textformat antworten und `node_cpu_seconds_total`, `node_memory_MemAvailable_bytes` sowie `node_memory_MemTotal_bytes` enthalten. Eine Quelle ohne `metrics`-Liste nutzt den Standardsatz (CPU, Speicher, `node_load1`); zusätzliche Metriken, z. B. von postgres_exporter, müssen am Endpoint tatsächlich vorhanden sein. Metriken werden ohne den Authentifizierungs-Header des Ziels abgerufen; beschränken Sie Port 9100 während des Testfensters auf den Generator.
5. Wählen Sie lesende Endpoints mit Gewichten, die dem realen Zugriffsmuster entsprechen.
6. Stellen Sie einen ausreichend dimensionierten Lastgenerator bereit und halten Sie dessen CPU-Auslastung während des Tests unter etwa 70 %.
7. Beginnen Sie mit niedriger Last (`start_rps`) als Smoke-Test vor der vollen Rampe.

```
python audit.py --project my-app init load
```

Der Befehl kopiert die Beispielkonfiguration nach `tests/load/load.yml` im Projektordner. Ergänzen Sie die Blöcke `plan`, `endpoints` und `monitor` sowie `acceptance`, sobald es vereinbart ist.

## Test ausführen

```
python audit.py --project my-app load
python audit.py --project my-app report
```

Während des Laufs gibt jede Stufe Last, RPS, p95 und Fehlerrate aus. Die Phasen: Aufwärmen, Rampe bis zur ersten erreichten Grenze, Verfeinerung (endet die Rampe wegen Fehlern, Latenz oder weil das System zurückfällt, wird die Lücke zwischen der letzten bestandenen und der nicht bestandenen Stufe `refine_steps`-mal halbiert, standardmäßig 2, um die Kapazitätsgrenze genauer zu bestimmen), Kapazitätsbestätigung, Soak und Spike (standardmäßig aktiv; mit `enabled: false` abschaltbar), danach die Erholungsprüfung. Beispielausgabe mit fiktiven Daten: [contoh-laporan-kapasitas.md](contoh-laporan-kapasitas.md) und [HTML](contoh-laporan-kapasitas-html.html). Das Ergebnis wird in getrennte Berichte geschrieben, `reports/<prefix>-capacity-report-v<N>.html` und `.md`, mit SVG-Diagrammen namens `<prefix>-capacity-report-v<N>-*.svg`. Die Pentest-Berichte (`<prefix>-pentest-report-v<N>.*` und `<prefix>-pentest-slides-v<N>.html`) enthalten den Kapazitätstest nicht, sodass beide Berichte getrennt übergeben werden können.

Pentest und Kapazitätstest lassen sich in einem Befehl ausführen, z. B. `python audit.py --project my-app all,load`. Die Module laufen in der angegebenen Reihenfolge, und `all` startet `load` nie von selbst. `load` gehört ans Ende, damit die Testlast die Pentest-Ergebnisse nicht beeinflusst.

## Test abbrechen

- Die Laststeigerung endet automatisch an der ersten erreichten Grenze: Fehler, p95-Latenz, das System fällt hinter die angebotene Rate zurück, flacher Durchsatz, HTTP 429 oder die Lastobergrenze.
- Einmal Strg+C beendet sofort. Noch nicht gestartete Requests werden verworfen, abgeschlossene Stufen werden mit dem Grund „manuell abgebrochen" in den Bericht geschrieben, danach wird die Erholung geprüft. Ein zweites Strg+C überspringt die Erholungsprüfung.
- Brechen Sie sofort ab, wenn der Betriebskontakt es verlangt oder das Monitoring Auswirkungen außerhalb des Umfangs zeigt.

## Den Bericht lesen

Das Kapitel zum Kapazitätstest enthält: Management-Zusammenfassung, Ziel und Vorgehen (einschließlich Art des Auftrags, vereinbarter Lastobergrenze und Topologie), Umgebung und Parameter, Abnahmekriterien (oder den Vorschlag), Ergebnisse der Rampe mit Diagrammen, Kapazitätsbestätigung, Soak und Spike, Rate Limiter und Allowlist, Ressourcennutzung des Servers, Werte je Endpoint, Analyse, Empfehlungen, Risiken und Einschränkungen, Referenzen auf Standards, ein Glossar und das Freigabeblatt. Das Glossar erläutert jeden verwendeten Fachbegriff, etwa Durchsatz, Perzentil, Apdex, offenes Lastmodell, Coordinated Omission, Reserve, Soak und Spike.

Latenz, Fehler und Apdex beim Kapazitätsmaximum stammen aus derselben Quelle wie der Kapazitätswert: dem Median der Bestätigungsläufe oder der besten Steigerungsstufe, wenn keine Bestätigung lief. Der Bericht nennt die Quelle neben den Werten. Die Zeile zum Ende der Laststeigerung nennt den Wert, der die Grenze überschritt, die Last, bei der das geschah, und die Grenze. Das Rate-Limiter-Urteil „ausgelöst, doch der Dienst versagte“ bedeutet, dass der Rate Limiter mit HTTP 429 antwortete, die durchgelassenen Requests aber weiterhin die Kapazität des Dienstes überstiegen.

Die Bestätigungsläufe müssen dieselben Fehler- und Latenzgrenzen einhalten wie eine Steigerungsstufe (`max_error_rate`, `max_p95_ms`, bewertet am Median). Andernfalls wird die Lücke zwischen dieser Last und der bestandenen Stufe darunter mit `refine_steps` Einzelstufen halbiert und die höchste bestandene Stufe unterhalb der gescheiterten Last erneut bestätigt, höchstens `confirm_retries`-mal (Standard 2). So fällt die Kapazität nicht weit ab, wenn die Stufen der Steigerung weit auseinanderliegen. Vor jedem Versuch und jeder Stufe wartet das Modul, bis der Dienst wieder normal antwortet (`cooldown_seconds`, `recovery_seconds`), damit die Überlast der Steigerung nicht in die Bestätigung hineinwirkt. Hält kein Versuch die Grenzen ein, weist der Bericht die maximale Kapazität als „nicht bestätigt“ aus und berechnet keine Betriebsobergrenze; das Kapazitätskriterium gilt als nicht messbar.

## Einschränkungen

- Die Kapazität gilt nur für die getestete Umgebung, den Endpoint-Mix und die Topologie.
- Ein Python-basierter Generator eignet sich für einige hundert Requests pro Sekunde. Für deutlich höhere Lasten nutzen Sie mehrere Generatoren oder ein spezialisiertes Werkzeug und vergleichen die Ergebnisse.
- Ohne Servermetriken wird die Ursache der Sättigung nur aus dem externen Verhalten abgeleitet.
