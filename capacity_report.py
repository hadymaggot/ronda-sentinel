"""Capacity test section of the report, laid out like a test completion report (ISO/IEC/IEEE 29119-3).

Outline: executive summary, objective and scope, approach, environment and parameters, acceptance criteria,
ramp results with charts, confirmation of the maximum, soak and spike, server resources, per endpoint figures,
analysis, recommendations, risks and limitations, references, glossary and sign-off.

The data comes from `load.json` (module `load`). The section is rendered for the Markdown and the HTML report;
the charts are SVG files next to the report (Markdown links them) and are inlined in the HTML.
Texts are kept here in the three report languages instead of the shared catalog, so the section stays in one place.
"""
from __future__ import annotations

import html
import json
import statistics
from pathlib import Path

import charts as CH
import i18n

# key -> (Indonesian, English, German)
TXT = {
    "title": ("Laporan Uji Kapasitas", "Capacity Test Report", "Bericht zum Kapazitätstest"),
    "intro": (
        "Bagian ini adalah laporan penyelesaian uji kapasitas. Beban dinaikkan bertahap sampai sistem mencapai batasnya, "
        "kapasitas maksimum dikonfirmasi dengan pengulangan, lalu hasilnya dibandingkan dengan kriteria penerimaan bila "
        "kriteria itu ditetapkan.",
        "This section is the completion report of the capacity test. The load was raised stage by stage until the system "
        "reached its limit, the maximum was confirmed by repeated runs, and the result was compared with the acceptance "
        "criteria where such criteria were set.",
        "Dieser Abschnitt ist der Abschlussbericht des Kapazitätstests. Die Last wurde schrittweise gesteigert, bis das "
        "System seine Grenze erreichte, das Maximum wurde durch Wiederholungen bestätigt und das Ergebnis, sofern "
        "festgelegt, mit den Abnahmekriterien verglichen."),
    # 1 executive summary
    "exec": ("Ringkasan Eksekutif", "Executive Summary", "Management-Zusammenfassung"),
    "exec_cap": (
        "Sistem yang diuji melayani kapasitas maksimum {cap} RPS pada beban {level} dengan latency p95 {p95} ms dan "
        "tingkat error {err}%{src}. Ramp beban berhenti karena {reason}.",
        "The system under test served a maximum capacity of {cap} RPS at a load of {level} with a p95 latency of {p95} ms "
        "and an error rate of {err}%{src}. The load ramp stopped because {reason}.",
        "Das getestete System bediente eine maximale Kapazität von {cap} RPS bei einer Last von {level} mit einer "
        "p95-Latenz von {p95} ms und einer Fehlerrate von {err} %{src}. Die Laststeigerung endete, weil {reason}."),
    "exec_none": (
        "Kapasitas maksimum tidak dapat ditetapkan karena tidak ada tahap yang memenuhi batas error dan latency. "
        "Ramp beban berhenti karena {reason}.",
        "The maximum capacity can not be stated because no stage met the error and latency limits. The load ramp stopped "
        "because {reason}.",
        "Die maximale Kapazität lässt sich nicht angeben, da keine Stufe die Fehler- und Latenzgrenzen einhielt. Die "
        "Laststeigerung endete, weil {reason}."),
    "exec_unconfirmed": (
        "Kapasitas maksimum tidak terkonfirmasi: pengulangan konfirmasi pada beban {levels} melewati batas error "
        "atau latency (percobaan terakhir: median error {err}%, p95 {p95} ms). Ramp beban berhenti karena {reason}.",
        "The maximum capacity is not confirmed: the confirmation runs at a load of {levels} broke the error or latency "
        "limit (last attempt: median errors {err}%, p95 {p95} ms). The load ramp stopped because {reason}.",
        "Die maximale Kapazität ist nicht bestätigt: Die Bestätigungsläufe bei einer Last von {levels} überschritten die "
        "Fehler- oder Latenzgrenze (letzter Versuch: Median Fehler {err} %, p95 {p95} ms). Die Laststeigerung endete, "
        "weil {reason}."),
    "exec_partial": ("Kesimpulan: kriteria yang dapat diukur terpenuhi, tetapi sebagian kriteria tidak dapat dinilai; "
                     "lihat bagian kriteria penerimaan.",
                     "Conclusion: the measurable criteria are met, but some criteria could not be judged; see the "
                     "acceptance criteria section.",
                     "Fazit: Die messbaren Kriterien sind erfüllt, einige Kriterien ließen sich jedoch nicht bewerten; "
                     "siehe Abschnitt Abnahmekriterien."),
    "n_unconfirmed": ("tidak terkonfirmasi (lihat konfirmasi kapasitas)", "not confirmed (see the capacity confirmation)",
                      "nicht bestätigt (siehe Kapazitätsbestätigung)"),
    "partly_met": ("terpenuhi sebagian, sisanya tidak dapat dinilai", "partly met, the rest could not be judged",
                   "teilweise erfüllt, der Rest ließ sich nicht bewerten"),
    "conf_attempt": ("Percobaan {i} pada beban {level}: median {rps} RPS, p95 {p95} ms, error {err}%: {verdict}.",
                     "Attempt {i} at a load of {level}: median {rps} RPS, p95 {p95} ms, errors {err}%: {verdict}.",
                     "Versuch {i} bei einer Last von {level}: Median {rps} RPS, p95 {p95} ms, Fehler {err} %: {verdict}."),
    "conf_pass": ("memenuhi batas", "within the limits", "innerhalb der Grenzen"),
    "conf_fail": ("melewati batas", "beyond the limits", "jenseits der Grenzen"),
    "conf_stepdown": ("Bila pengulangan melewati batas error atau latency (median), celah antara beban itu dan tahap "
                      "lolos di bawahnya dibagi dua dengan tahap tunggal (tanda +), lalu tahap lolos tertinggi di bawah "
                      "beban yang gagal dikonfirmasi ulang, paling banyak {n} kali; sebelum setiap percobaan dan tahap, "
                      "layanan ditunggu sampai kembali menjawab normal.",
                      "When the repeats break the error or latency limit (median), the gap between that load and the "
                      "passing stage below it is bisected with single stages (marked +), and the highest passing stage "
                      "below the failed load is confirmed again, at most {n} times; before each attempt and stage the "
                      "service is given time to answer normally again.",
                      "Überschreiten die Wiederholungen die Fehler- oder Latenzgrenze (Median), wird die Lücke zwischen "
                      "dieser Last und der bestandenen Stufe darunter mit Einzelstufen halbiert (Zeichen +) und die "
                      "höchste bestandene Stufe unterhalb der gescheiterten Last erneut bestätigt, höchstens {n}-mal; "
                      "vor jedem Versuch und jeder Stufe wird gewartet, bis der Dienst wieder normal antwortet."),
    "conf_unconfirmed": ("Kapasitas maksimum tidak terkonfirmasi: setiap percobaan melewati batas.",
                         "The maximum capacity is not confirmed: every attempt broke the limits.",
                         "Die maximale Kapazität ist nicht bestätigt: Jeder Versuch überschritt die Grenzen."),
    "r_unconfirmed": ("Kapasitas tidak terkonfirmasi: telusuri penyebab error dan latency pada beban tersebut "
                      "(sumber daya CPU, koneksi database, antrean worker), lalu ulangi pengujian setelah layanan stabil.",
                      "The capacity is not confirmed: trace the cause of the errors and latency at that load (CPU, "
                      "database connections, worker queue), then repeat the test once the service is stable.",
                      "Die Kapazität ist nicht bestätigt: Ermitteln Sie die Ursache der Fehler und Latenz bei dieser Last "
                      "(CPU, Datenbankverbindungen, Worker-Warteschlange) und wiederholen Sie den Test, sobald der Dienst "
                      "stabil ist."),
    "exec_pass": ("Kesimpulan: seluruh kriteria penerimaan terpenuhi.", "Conclusion: all acceptance criteria are met.",
                  "Fazit: Alle Abnahmekriterien sind erfüllt."),
    "exec_fail": ("Kesimpulan: sebagian kriteria penerimaan tidak terpenuhi; lihat bagian kriteria penerimaan.",
                  "Conclusion: some acceptance criteria are not met; see the acceptance criteria section.",
                  "Fazit: Einige Abnahmekriterien sind nicht erfüllt; siehe Abschnitt Abnahmekriterien."),
    "exec_info": (
        "Kesimpulan: kriteria penerimaan tidak ditetapkan, sehingga hasil ini bersifat informatif sebagai garis dasar "
        "kapasitas.",
        "Conclusion: no acceptance criteria were set, so the result is informational and serves as a capacity baseline.",
        "Fazit: Es wurden keine Abnahmekriterien festgelegt; das Ergebnis ist informativ und dient als "
        "Kapazitäts-Basislinie."),
    "metric": ("Indikator", "Indicator", "Kennzahl"),
    "value": ("Nilai", "Value", "Wert"),
    "m_cap": ("Kapasitas maksimum (throughput terkonfirmasi)", "Maximum capacity (confirmed throughput)",
              "Maximale Kapazität (bestätigter Durchsatz)"),
    "m_level": ("Beban pada kapasitas maksimum", "Load at the maximum capacity", "Last bei der maximalen Kapazität"),
    "m_p95": ("Latency p95 / p99 pada kapasitas maksimum", "p95 / p99 latency at the maximum",
              "p95-/p99-Latenz beim Maximum"),
    "m_err": ("Tingkat error pada kapasitas maksimum", "Error rate at the maximum", "Fehlerrate beim Maximum"),
    "m_apdex": ("Apdex pada kapasitas maksimum", "Apdex at the maximum", "Apdex beim Maximum"),
    "m_stable": ("Kestabilan hasil (koefisien variasi)", "Stability of the result (coefficient of variation)",
                 "Stabilität des Ergebnisses (Variationskoeffizient)"),
    "m_stop": ("Penyebab ramp beban berhenti", "Why the load ramp stopped", "Grund für das Ende der Laststeigerung"),
    "stop_errors": ("{reason}: error {v}% pada {level} (batas {limit}%)", "{reason}: errors {v}% at {level} (limit {limit}%)",
                    "{reason}: Fehler {v} % bei {level} (Grenze {limit} %)"),
    "stop_latency": ("{reason}: p95 {v} ms pada {level} (batas {limit} ms)", "{reason}: p95 {v} ms at {level} (limit {limit} ms)",
                     "{reason}: p95 {v} ms bei {level} (Grenze {limit} ms)"),
    "stop_behind": ("{reason}: {v} RPS selesai dari {level}", "{reason}: {v} RPS completed of {level}",
                    "{reason}: {v} RPS abgeschlossen von {level}"),
    "stop_limited": ("{reason}: HTTP 429 {v}% pada {level}", "{reason}: HTTP 429 {v}% at {level}",
                     "{reason}: HTTP 429 {v} % bei {level}"),
    "stop_level": ("{reason} ({level})", "{reason} ({level})", "{reason} ({level})"),
    "src_conf": (" (median {n} pengulangan konfirmasi)", " (median of {n} confirmation runs)",
                 " (Median aus {n} Bestätigungsläufen)"),
    "src_conf_level": (" (median {n} pengulangan konfirmasi pada {level})", " (median of {n} confirmation runs at {level})",
                       " (Median aus {n} Bestätigungsläufen bei {level})"),
    "src_ramp": (" (tahap ramp)", " (ramp stage)", " (Steigerungsstufe)"),
    "v_triggered_above": ("terpicu (HTTP 429 {lim}%), tetapi layanan gagal (error {err}%): batas {limit} request/detik di "
                          "atas kapasitas {cap} RPS",
                          "triggered (HTTP 429 {lim}%), but the service failed (errors {err}%): limit {limit} "
                          "requests/second above the capacity of {cap} RPS",
                          "ausgelöst (HTTP 429 {lim} %), doch der Dienst versagte (Fehler {err} %): Grenze {limit} "
                          "Requests/Sekunde über der Kapazität von {cap} RPS"),
    "v_triggered_unhealthy": ("terpicu (HTTP 429 {lim}%), tetapi layanan gagal (error {err}%)",
                              "triggered (HTTP 429 {lim}%), but the service failed (errors {err}%)",
                              "ausgelöst (HTTP 429 {lim} %), doch der Dienst versagte (Fehler {err} %)"),
    "m_knee": ("Titik tekuk latency (p95 melewati 2 kali nilai dasar)", "Latency knee (p95 above 2x the baseline)",
               "Latenz-Knick (p95 über dem Doppelten der Basis)"),
    "m_rec": ("Batas beban operasional yang disarankan", "Recommended operating ceiling",
              "Empfohlene betriebliche Lastgrenze"),
    "m_acc": ("Kriteria penerimaan", "Acceptance criteria", "Abnahmekriterien"),
    "m_soak": ("Ketahanan beban berkelanjutan (soak)", "Sustained load (soak)", "Dauerlast (Soak)"),
    "m_spike": ("Pemulihan setelah lonjakan", "Recovery after a spike", "Erholung nach einer Lastspitze"),
    "m_recov": ("Pemulihan setelah beban maksimum", "Recovery after the maximum load", "Erholung nach der Maximallast"),
    "stable": ("stabil", "stable", "stabil"),
    "unstable": ("tidak stabil", "not stable", "nicht stabil"),
    "met": ("terpenuhi", "met", "erfüllt"),
    "not_met": ("tidak terpenuhi", "not met", "nicht erfüllt"),
    "not_set": ("tidak ditetapkan", "not set", "nicht festgelegt"),
    "not_run": ("tidak dijalankan", "not run", "nicht durchgeführt"),
    "n_unmeasured": ("tidak terukur: tidak ada tahap yang lolos batas error dan latency",
                     "not measured: no stage passed the error and latency limits",
                     "nicht gemessen: keine Stufe hielt die Fehler- und Latenzgrenzen ein"),
    "n_limited": ("tidak terukur: rate limiter membalas 429 sebelum batas aplikasi tercapai",
                  "not measured: the rate limiter answered 429 before the application limit was reached",
                  "nicht gemessen: der Rate Limiter antwortete mit 429, bevor die Anwendungsgrenze erreicht war"),
    "n_off": ("dimatikan di konfigurasi", "disabled in the configuration", "in der Konfiguration deaktiviert"),
    "n_no_cap": ("dilewati: kapasitas tidak terukur", "skipped: capacity not measured",
                 "übersprungen: Kapazität nicht gemessen"),
    "n_one_stage": ("tidak dapat ditentukan: hanya satu tahap", "cannot be determined: one stage only",
                    "nicht bestimmbar: nur eine Stufe"),
    "n_no_rec": ("tidak dapat dihitung tanpa kapasitas terukur", "cannot be computed without a measured capacity",
                 "ohne gemessene Kapazität nicht berechenbar"),
    "not_measurable": ("tidak terukur", "not measurable", "nicht messbar"),
    "degraded": ("terjadi degradasi", "degraded", "verschlechtert"),
    "recovered": ("pulih normal", "recovered", "erholt"),
    "not_recovered": ("tidak pulih", "did not recover", "nicht erholt"),
    "recovered_in": ("pulih dalam {s} detik", "recovered in {s} seconds", "erholt in {s} Sekunden"),
    "none": ("tidak terdeteksi", "not detected", "nicht erkannt"),
    "u_rps": ("request/detik", "requests/second", "Requests/Sekunde"),
    "u_users": ("pengguna paralel", "parallel users", "parallele Nutzer"),
    "reason_errors": ("tingkat error melewati batas", "the error rate passed the limit", "die Fehlerrate die Grenze überschritt"),
    "reason_latency": ("latency p95 melewati batas", "the p95 latency passed the limit", "die p95-Latenz die Grenze überschritt"),
    "reason_behind": ("sistem tidak lagi menyelesaikan laju yang ditawarkan",
                      "the system no longer completed the offered rate",
                      "das System die angebotene Rate nicht mehr abarbeitete"),
    "reason_plateau": ("throughput tidak naik lagi (jenuh)", "throughput stopped growing (saturation)",
                       "der Durchsatz nicht mehr wuchs (Sättigung)"),
    "reason_limited": ("rate limiter membalas HTTP 429", "a rate limiter answered HTTP 429",
                       "ein Rate Limiter mit HTTP 429 antwortete"),
    "reason_cap": ("batas atas beban tercapai sebelum sistem jenuh", "the upper load limit was reached before saturation",
                   "die obere Lastgrenze vor der Sättigung erreicht wurde"),
    "reason_agreed_cap": ("batas beban yang disepakati tercapai sebelum sistem jenuh",
                          "the agreed load ceiling was reached before saturation",
                          "die vereinbarte Lastobergrenze vor der Sättigung erreicht wurde"),
    "reason_aborted": ("pengujian dihentikan manual oleh penguji", "the tester aborted the test manually",
                       "der Tester den Test manuell abbrach"),
    # engagement and topology
    "s_engagement": ("Jenis keterlibatan", "Engagement type", "Art des Auftrags"),
    "eng_verification": ("Verifikasi terhadap kriteria penerimaan yang disepakati",
                         "Verification against agreed acceptance criteria",
                         "Verifikation gegen vereinbarte Abnahmekriterien"),
    "eng_baseline": ("Garis dasar kapasitas (belum ada kriteria penerimaan yang disepakati)",
                     "Capacity baseline (no acceptance criteria agreed yet)",
                     "Kapazitäts-Basislinie (noch keine Abnahmekriterien vereinbart)"),
    "s_ceiling": ("Batas beban maksimum yang disepakati", "Agreed maximum load", "Vereinbarte Höchstlast"),
    "ceiling_none": (
        "tidak disepakati; batas pengaman konfigurasi dipakai ({cap})",
        "not agreed; the configured safety limit was used ({cap})",
        "nicht vereinbart; die konfigurierte Sicherheitsgrenze wurde verwendet ({cap})"),
    "s_topology": ("Topologi generator beban", "Load generator topology", "Topologie des Lastgenerators"),
    "topo_same-host": ("di host yang sama dengan sistem yang diuji (tidak direkomendasikan)",
                       "on the same host as the system under test (not recommended)",
                       "auf demselben Host wie das getestete System (nicht empfohlen)"),
    "topo_same-network": ("mesin terpisah di jaringan atau data center yang sama (direkomendasikan)",
                          "a separate machine in the same network or data center (recommended)",
                          "separate Maschine im selben Netz oder Rechenzentrum (empfohlen)"),
    "topo_remote-vpn": ("jarak jauh melalui VPN atau tunnel", "remote through a VPN or tunnel",
                        "entfernt über VPN oder Tunnel"),
    "topo_remote-internet": ("jarak jauh melalui internet publik", "remote over the public internet",
                             "entfernt über das öffentliche Internet"),
    "topo_unrecorded": ("tidak dicatat (`plan.topology`)", "not recorded (`plan.topology`)",
                        "nicht erfasst (`plan.topology`)"),
    "acc_derived": (
        "Target {target} RPS diturunkan dari {users} pengguna aktif bersamaan: {users} pengguna ÷ {interval} detik "
        "antar-request per pengguna × cadangan {headroom} = {target} RPS.",
        "The target of {target} RPS is derived from {users} concurrent active users: {users} users ÷ {interval} s "
        "between requests per user × headroom {headroom} = {target} RPS.",
        "Das Ziel von {target} RPS ergibt sich aus {users} gleichzeitig aktiven Nutzern: {users} Nutzer ÷ {interval} s "
        "zwischen Anfragen je Nutzer × Reserve {headroom} = {target} RPS."),
    "acc_headroom": (
        "Headroom terhadap target: kapasitas terukur {ratio} kali target {target} RPS.",
        "Headroom over the target: the measured capacity is {ratio} times the target of {target} RPS.",
        "Reserve gegenüber dem Ziel: Die gemessene Kapazität beträgt das {ratio}-Fache des Ziels von {target} RPS."),
    "acc_proposed": (
        "Usulan kriteria penerimaan dari hasil pengukuran, untuk disepakati dengan pemilik sistem sebelum uji "
        "verifikasi berikutnya. Usulan ini bukan penilaian lulus atau gagal.",
        "Proposed acceptance criteria derived from the measurement, to be agreed with the system owner before the next "
        "verification test. The proposal is not a pass or fail verdict.",
        "Aus der Messung abgeleitete Vorschläge für Abnahmekriterien, mit dem Systemeigentümer vor dem nächsten "
        "Verifikationstest abzustimmen. Der Vorschlag ist keine Bewertung."),
    "h_proposed": ("Usulan", "Proposed", "Vorschlag"),
    "h_basis": ("Dasar", "Basis", "Grundlage"),
    "b_target": ("{share}% dari kapasitas terukur", "{share}% of the measured capacity", "{share} % der gemessenen Kapazität"),
    "b_p95": ("1,5 kali p95 terukur pada beban itu, dibulatkan ke atas", "1.5 times the p95 measured at that load, rounded up",
              "1,5-Faches der dort gemessenen p95, aufgerundet"),
    "b_error": ("praktik umum layanan web", "common practice for web services", "übliche Praxis für Webdienste"),
    "not_measured": ("tidak terukur (pengujian dihentikan)", "not measured (test aborted)", "nicht gemessen (Test abgebrochen)"),
    # 2 objective, scope and approach
    "scope": ("Tujuan, Ruang Lingkup, dan Pendekatan", "Objective, Scope and Approach", "Ziel, Umfang und Vorgehen"),
    "s_obj": ("Tujuan", "Objective", "Ziel"),
    "s_obj_default": (
        "Menentukan kapasitas maksimum sistem pada campuran endpoint yang diuji, titik saat kinerja mulai menurun, dan "
        "perilaku sistem saat beban melewati batasnya.",
        "Determine the maximum capacity of the system for the tested endpoint mix, the point where performance starts "
        "to degrade, and the behaviour of the system when the load passes its limit.",
        "Ermittlung der maximalen Kapazität des Systems für den getesteten Endpoint-Mix, des Punkts, ab dem die "
        "Leistung nachlässt, und des Verhaltens bei Überschreiten der Grenze."),
    "s_in": ("Dalam ruang lingkup", "In scope", "Im Umfang"),
    "s_out": ("Di luar ruang lingkup", "Out of scope", "Außerhalb des Umfangs"),
    "s_out_default": (
        "Endpoint yang tidak tercantum pada campuran endpoint, alur yang membutuhkan interaksi pengguna, dan komponen "
        "pihak ketiga di luar kendali pemilik sistem.",
        "Endpoints that are not in the endpoint mix, flows that need user interaction, and third party components "
        "outside the control of the system owner.",
        "Endpoints außerhalb des Endpoint-Mix, Abläufe mit Nutzerinteraktion und Komponenten Dritter außerhalb der "
        "Kontrolle des Systemeigentümers."),
    "s_auth": ("Otorisasi dan jendela waktu", "Authorization and test window", "Freigabe und Testfenster"),
    "s_auth_missing": (
        "Tidak dicatat pada konfigurasi. Uji kapasitas setara serangan DoS terkontrol; simpan bukti persetujuan tertulis "
        "pemilik sistem bersama laporan ini.",
        "Not recorded in the configuration. A capacity test is a controlled DoS; keep the written approval of the system "
        "owner with this report.",
        "In der Konfiguration nicht erfasst. Ein Kapazitätstest ist ein kontrollierter DoS; bewahren Sie die "
        "schriftliche Freigabe des Systemeigentümers mit diesem Bericht auf."),
    "s_type": ("Jenis pengujian", "Test type", "Testart"),
    "s_type_soak": (", uji ketahanan (soak)", ", soak test", ", Dauertest (Soak)"),
    "s_type_spike": (", uji lonjakan (spike)", ", spike test", ", Spitzentest (Spike)"),
    "approach": ("Pendekatan", "Approach", "Vorgehen"),
    "ap_open": (
        "Model beban terbuka (open model): request datang pada laju tetap yang tidak bergantung pada kecepatan server, "
        "seperti pengguna nyata di internet. Latency diukur dari waktu mulai yang dijadwalkan, sehingga antrean di "
        "sisi server tetap terlihat (bebas coordinated omission).",
        "Open workload model: requests arrive at a fixed rate that does not depend on the speed of the server, like real "
        "users on the internet. Latency is measured from the scheduled start, so queueing on the server stays visible "
        "(free of coordinated omission).",
        "Offenes Lastmodell: Requests treffen mit fester Rate ein, unabhängig von der Geschwindigkeit des Servers, wie "
        "echte Nutzer im Internet. Die Latenz wird ab dem geplanten Start gemessen, Warteschlangen am Server bleiben "
        "also sichtbar (ohne Coordinated Omission)."),
    "ap_closed": (
        "Model beban tertutup (closed model): sejumlah pengguna paralel mengirim request berulang dengan jeda berpikir "
        "{think} ms. Model ini mewakili populasi pengguna yang tetap, misalnya aplikasi internal.",
        "Closed workload model: a number of parallel users send requests in a loop with a think time of {think} ms. "
        "The model represents a fixed user population, for example an internal application.",
        "Geschlossenes Lastmodell: eine Anzahl paralleler Nutzer sendet Requests in Schleife mit {think} ms Denkzeit. "
        "Das Modell steht für eine feste Nutzerpopulation, etwa eine interne Anwendung."),
    "ap_steps": (
        "Pemanasan {warm} detik (tidak diukur); tiap tahap berlangsung {step} detik dengan {settle} detik pertama tidak "
        "diukur; beban naik {growth} kali per tahap. Ramp beban berhenti pada batas pertama yang tercapai: error di atas "
        "{err}%, p95 di atas {p95} ms, sistem tertinggal dari laju yang ditawarkan, throughput mendatar, HTTP 429, atau "
        "batas atas beban.",
        "Warm-up of {warm} seconds (not measured); each stage lasts {step} seconds and its first {settle} seconds are not "
        "measured; the load grows {growth} times per stage. The ramp stops at the first limit it meets: errors above "
        "{err}%, p95 above {p95} ms, the system falling behind the offered rate, flat throughput, HTTP 429, or the upper "
        "load limit.",
        "Aufwärmphase von {warm} Sekunden (nicht gemessen); jede Stufe dauert {step} Sekunden, die ersten {settle} "
        "Sekunden werden nicht gemessen; die Last wächst je Stufe um den Faktor {growth}. Die Steigerung endet an der ersten "
        "Grenze: Fehler über {err} %, p95 über {p95} ms, das System fällt hinter die angebotene Rate zurück, flacher "
        "Durchsatz, HTTP 429 oder die obere Lastgrenze."),
    # 3 environment and parameters
    "params": ("Lingkungan dan Parameter Uji", "Test Environment and Parameters", "Testumgebung und Parameter"),
    "param": ("Parameter", "Parameter", "Parameter"),
    "p_model": ("Model beban", "Workload model", "Lastmodell"),
    "p_open": ("terbuka (laju kedatangan tetap)", "open (fixed arrival rate)", "offen (feste Ankunftsrate)"),
    "p_closed": ("tertutup (pengguna paralel)", "closed (parallel users)", "geschlossen (parallele Nutzer)"),
    "p_start": ("Beban awal", "Starting load", "Startlast"),
    "p_cap": ("Batas atas beban", "Upper load limit", "Obere Lastgrenze"),
    "p_growth": ("Faktor kenaikan per tahap", "Growth factor per stage", "Steigerungsfaktor je Stufe"),
    "p_refine": ("Langkah penyempurnaan setelah batas", "Refinement steps after the limit",
                 "Verfeinerungsschritte nach der Grenze"),
    "p_engine": ("Mesin generator", "Generator engine", "Generator-Engine"),
    "p_engine_threads": ("thread (satu thread per request berjalan)", "threads (one thread per request in flight)",
                         "Threads (ein Thread je laufendem Request)"),
    "p_engine_async": ("async (asyncio, satu event loop dengan pool koneksi keep-alive)",
                       "async (asyncio, one event loop with a keep-alive connection pool)",
                       "async (asyncio, eine Event-Loop mit Keep-alive-Verbindungspool)"),
    "p_workers": ("Request berjalan bersamaan maksimum", "Maximum requests in flight",
                  "Maximal gleichzeitig laufende Requests"),
    "p_step": ("Durasi tahap / tidak diukur di awal (detik)", "Stage duration / unmeasured start (seconds)",
               "Stufendauer / ungemessener Anfang (Sekunden)"),
    "p_warm": ("Pemanasan (detik)", "Warm-up (seconds)", "Aufwärmphase (Sekunden)"),
    "p_err": ("Batas tingkat error", "Error rate limit", "Fehlerratengrenze"),
    "p_p95": ("Batas latency p95 (ms)", "p95 latency limit (ms)", "p95-Latenzgrenze (ms)"),
    "p_plateau": ("Kenaikan minimum agar tidak dianggap jenuh", "Minimum gain to avoid saturation",
                  "Mindestzuwachs gegen Sättigung"),
    "p_apdex": ("Ambang puas Apdex T (ms)", "Apdex satisfied threshold T (ms)", "Apdex-Zufriedenheitsschwelle T (ms)"),
    "p_timeout": ("Timeout request (detik)", "Request timeout (seconds)", "Request-Timeout (Sekunden)"),
    "p_confirm": ("Pengulangan konfirmasi x durasi (detik)", "Confirmation runs x duration (seconds)",
                  "Bestätigungsläufe x Dauer (Sekunden)"),
    "p_mix": ("Campuran endpoint", "Endpoint mix", "Endpoint-Mix"),
    "p_monitor": ("Metrik server yang dipantau", "Monitored server metrics", "Überwachte Servermetriken"),
    "e_target": ("Target", "Target", "Ziel"),
    "e_system": ("Spesifikasi sistem yang diuji", "Specification of the system under test",
                 "Spezifikation des getesteten Systems"),
    "e_location": ("Lokasi mesin penguji", "Load generator location", "Standort des Lastgenerators"),
    "e_cpu": ("CPU mesin penguji", "Load generator CPUs", "CPUs des Lastgenerators"),
    "e_platform": ("Platform mesin penguji", "Load generator platform", "Plattform des Lastgenerators"),
    "e_python": ("Versi Python", "Python version", "Python-Version"),
    "e_time": ("Waktu pengujian (UTC)", "Test time (UTC)", "Testzeitraum (UTC)"),
    "e_duration": ("Durasi total (detik)", "Total duration (seconds)", "Gesamtdauer (Sekunden)"),
    "unrecorded": ("tidak dicatat", "not recorded", "nicht erfasst"),
    # 4 acceptance criteria
    "acc": ("Kriteria Penerimaan", "Acceptance Criteria", "Abnahmekriterien"),
    "acc_none": (
        "Kriteria penerimaan tidak ditetapkan pada konfigurasi (`acceptance`). Tetapkan target throughput, batas p95, "
        "dan batas error bersama pemilik sistem sebelum pengujian berikutnya agar hasil dapat dinilai.",
        "No acceptance criteria were set in the configuration (`acceptance`). Agree a throughput target, a p95 limit and "
        "an error limit with the system owner before the next test so that the result can be judged.",
        "In der Konfiguration (`acceptance`) wurden keine Abnahmekriterien festgelegt. Vereinbaren Sie vor dem nächsten "
        "Test mit dem Systemeigentümer ein Durchsatzziel, eine p95- und eine Fehlergrenze."),
    "h_crit": ("Kriteria", "Criterion", "Kriterium"),
    "h_limit": ("Batas", "Limit", "Grenze"),
    "h_measured": ("Terukur", "Measured", "Gemessen"),
    "h_verdict": ("Penilaian", "Verdict", "Bewertung"),
    "c_capacity": ("Kapasitas minimum (RPS)", "Minimum capacity (RPS)", "Mindestkapazität (RPS)"),
    "c_p95": ("Latency p95 pada beban target (ms)", "p95 latency at the target load (ms)", "p95-Latenz bei Ziellast (ms)"),
    "c_error": ("Tingkat error pada beban target", "Error rate at the target load", "Fehlerrate bei Ziellast"),
    # 5 results
    "results": ("Hasil Ramp Beban", "Load Ramp Results", "Ergebnisse der Laststeigerung"),
    "fig": ("Gambar", "Figure", "Abbildung"),
    "c_rps": ("Throughput terhadap beban", "Throughput against load", "Durchsatz gegenüber der Last"),
    "c_rps_d": ("Kurva yang mendatar atau menjauh dari laju yang ditawarkan menandai jenuh; titik tertinggi yang masih "
                "lolos batas adalah kapasitas maksimum.",
                "A curve that flattens or falls away from the offered rate marks saturation; the highest point that still "
                "passes the limits is the maximum capacity.",
                "Eine Kurve, die abflacht oder hinter der angebotenen Rate zurückbleibt, zeigt Sättigung; der höchste "
                "Punkt innerhalb der Grenzen ist die maximale Kapazität."),
    "c_lat": ("Persentil latency terhadap beban", "Latency percentiles against load", "Latenzperzentile gegenüber der Last"),
    "c_lat_d": ("Jarak antara p50 dan p99 menunjukkan ketidakmerataan layanan; kenaikan tajam menandai antrean.",
                "The gap between p50 and p99 shows uneven service; a sharp rise marks queueing.",
                "Der Abstand zwischen p50 und p99 zeigt ungleichmäßige Bedienung; ein steiler Anstieg zeigt Warteschlangen."),
    "c_err": ("Tingkat error dan pembatasan 429 per tahap", "Error and 429 rate per stage", "Fehler- und 429-Rate je Stufe"),
    "c_err_d": ("Garis putus-putus adalah batas error yang menghentikan pengujian.",
                "The dashed line is the error limit that stops the test.",
                "Die gestrichelte Linie ist die Fehlergrenze, die den Test beendet."),
    "c_cls": ("Komposisi response per tahap", "Response composition per stage", "Zusammensetzung der Antworten je Stufe"),
    "c_cls_d": ("Persentase response menurut kelas status HTTP; timeout berarti koneksi gagal atau tidak dijawab.",
                "Share of responses by HTTP status class; a timeout means the connection failed or got no answer.",
                "Anteil der Antworten nach HTTP-Statusklasse; ein Timeout bedeutet fehlgeschlagene oder unbeantwortete "
                "Verbindung."),
    "c_apdex": ("Indeks Apdex per tahap", "Apdex index per stage", "Apdex-Index je Stufe"),
    "c_apdex_d": ("Skor kepuasan pengguna 0 sampai 1; pita menunjukkan peringkat standar Apdex.",
                  "User satisfaction score from 0 to 1; the bands show the standard Apdex ratings.",
                  "Zufriedenheitswert von 0 bis 1; die Bänder zeigen die Standard-Apdex-Bewertungen."),
    "c_conf": ("Throughput pada pengulangan konfirmasi", "Throughput of the confirmation runs",
               "Durchsatz der Bestätigungsläufe"),
    "c_conf_d": ("Batang yang setinggi menunjukkan hasil yang dapat diulang; selisih besar menandai gangguan lingkungan.",
                 "Bars of equal height show a repeatable result; a large spread marks interference in the environment.",
                 "Gleich hohe Balken zeigen ein wiederholbares Ergebnis; große Streuung deutet auf Störungen hin."),
    "c_soak": ("Latency p95 selama uji ketahanan", "p95 latency during the soak test", "p95-Latenz während des Dauertests"),
    "c_soak_d": ("Kenaikan bertahap pada beban tetap menandai resource leak (memori, koneksi, atau file).",
                 "A gradual rise at a constant load marks a resource leak (memory, connections or files).",
                 "Ein allmählicher Anstieg bei konstanter Last deutet auf ein Ressourcenleck hin (Speicher, Verbindungen, "
                 "Dateien)."),
    "c_spike": ("Latency p95 sebelum, selama, dan setelah lonjakan", "p95 latency before, during and after the spike",
                "p95-Latenz vor, während und nach der Lastspitze"),
    "c_spike_d": ("Garis putus-putus adalah latency dasar; waktu sampai kurva kembali ke garis itu adalah waktu pemulihan.",
                  "The dashed line is the baseline latency; the time until the curve returns to it is the recovery time.",
                  "Die gestrichelte Linie ist die Basislatenz; die Zeit bis zur Rückkehr der Kurve ist die Erholungszeit."),
    "c_res": ("Pemakaian sumber daya server terhadap beban", "Server resource use against load",
              "Ressourcennutzung des Servers gegenüber der Last"),
    "c_res_d": ("Sumber daya yang mendekati 100% saat throughput mendatar adalah bottleneck utama.",
                "The resource that approaches 100% when throughput flattens is the main bottleneck.",
                "Die Ressource, die bei flachem Durchsatz gegen 100 % geht, ist der Hauptengpass."),
    "x_rps": ("Laju yang ditawarkan (request/detik)", "Offered rate (requests/second)", "Angebotene Rate (Requests/Sekunde)"),
    "x_users": ("Pengguna paralel", "Parallel users", "Parallele Nutzer"),
    "x_run": ("Pengulangan", "Run", "Lauf"),
    "x_time": ("Waktu sejak awal fase (detik)", "Time since the start of the phase (seconds)",
               "Zeit seit Beginn der Phase (Sekunden)"),
    "y_rps": ("Request per detik", "Requests per second", "Requests pro Sekunde"),
    "y_ms": ("Latency (ms)", "Latency (ms)", "Latenz (ms)"),
    "y_pct": ("Persentase (%)", "Share (%)", "Anteil (%)"),
    "y_apdex": ("Skor Apdex", "Apdex score", "Apdex-Wert"),
    "l_offered": ("Ditawarkan", "Offered", "Angeboten"),
    "l_done": ("Selesai", "Completed", "Abgeschlossen"),
    "l_max": ("Kapasitas maksimum", "Maximum capacity", "Maximale Kapazität"),
    "l_stop": ("Batas tercapai", "Limit reached", "Grenze erreicht"),
    "l_errlimit": ("Batas error", "Error limit", "Fehlergrenze"),
    "l_p95limit": ("Batas p95", "p95 limit", "p95-Grenze"),
    "l_baseline": ("Dasar", "Baseline", "Basis"),
    "l_spike": ("Lonjakan", "Spike", "Spitze"),
    "l_error": ("Error (5xx, timeout)", "Error (5xx, timeout)", "Fehler (5xx, Timeout)"),
    "l_limited": ("Dibatasi (429)", "Rate limited (429)", "Begrenzt (429)"),
    "l_4xx": ("4xx", "4xx", "4xx"),
    "l_ok": ("2xx/3xx", "2xx/3xx", "2xx/3xx"),
    "l_timeout": ("Timeout", "Timeout", "Timeout"),
    "ap_excellent": ("Sangat baik", "Excellent", "Ausgezeichnet"),
    "ap_good": ("Baik", "Good", "Gut"),
    "ap_fair": ("Cukup", "Fair", "Befriedigend"),
    "ap_poor": ("Buruk", "Poor", "Schlecht"),
    "ap_unacceptable": ("Tidak dapat diterima", "Unacceptable", "Inakzeptabel"),
    "stages": ("Tabel hasil per tahap", "Results per stage", "Ergebnisse je Stufe"),
    "h_stage": ("Tahap", "Stage", "Stufe"),
    "h_load": ("Beban", "Load", "Last"),
    "h_req": ("Request", "Requests", "Requests"),
    "h_err": ("Error %", "Error %", "Fehler %"),
    "h_lim": ("429 %", "429 %", "429 %"),
    "h_run": ("Pengulangan", "Run", "Lauf"),
    "stage_note": ("Tanda * menandai tahap kapasitas maksimum. RPS adalah request yang selesai per detik pada jendela "
                   "terukur; latency dalam milidetik.",
                   "An asterisk marks the stage of the maximum capacity. RPS counts the requests completed per second in "
                   "the measured window; latency is in milliseconds.",
                   "Ein Sternchen markiert die Stufe der maximalen Kapazität. RPS zählt die im Messfenster abgeschlossenen "
                   "Requests pro Sekunde; Latenz in Millisekunden."),
    "stage_refine_note": ("Tanda + menandai tahap penyempurnaan: beban di antara tahap terakhir yang lolos dan tahap "
                          "pertama yang gagal, dibagi dua berulang agar batas kapasitas lebih presisi.",
                          "A plus sign marks a refinement stage: a load between the last passing and the first failing "
                          "stage, halved repeatedly to locate the capacity limit more precisely.",
                          "Ein Pluszeichen markiert eine Verfeinerungsstufe: eine Last zwischen der letzten bestandenen "
                          "und der ersten nicht bestandenen Stufe, wiederholt halbiert, um die Kapazitätsgrenze genauer "
                          "zu bestimmen."),
    # 6 confirmation
    "confirm": ("Konfirmasi Kapasitas Maksimum", "Confirmation of the Maximum Capacity",
                "Bestätigung der maximalen Kapazität"),
    "conf_text": (
        "Beban tahap terbaik diulang {runs} kali. Median throughput {median} RPS (rentang {low} sampai {high}), koefisien "
        "variasi {cv}%: hasil {verdict} terhadap batas {limit}%.",
        "The load of the best stage was repeated {runs} times. Median throughput {median} RPS (range {low} to {high}), "
        "coefficient of variation {cv}%: the result is {verdict} against the limit of {limit}%.",
        "Die Last der besten Stufe wurde {runs}-mal wiederholt. Median-Durchsatz {median} RPS (Spanne {low} bis {high}), "
        "Variationskoeffizient {cv} %: das Ergebnis ist {verdict} gegenüber der Grenze von {limit} %."),
    "conf_text_level": (
        "Beban {level} diulang {runs} kali. Median throughput {median} RPS (rentang {low} sampai {high}), koefisien "
        "variasi {cv}%: hasil {verdict} terhadap batas {limit}%.",
        "The load of {level} was repeated {runs} times. Median throughput {median} RPS (range {low} to {high}), "
        "coefficient of variation {cv}%: the result is {verdict} against the limit of {limit}%.",
        "Die Last von {level} wurde {runs}-mal wiederholt. Median-Durchsatz {median} RPS (Spanne {low} bis {high}), "
        "Variationskoeffizient {cv} %: das Ergebnis ist {verdict} gegenüber der Grenze von {limit} %."),
    "conf_none": ("Konfirmasi tidak dijalankan (`confirm_runs: 0` atau tidak ada tahap yang lolos batas).",
                  "The confirmation was not run (`confirm_runs: 0` or no stage passed the limits).",
                  "Die Bestätigung wurde nicht durchgeführt (`confirm_runs: 0` oder keine Stufe innerhalb der Grenzen)."),
    "conf_off": ("Konfirmasi tidak dijalankan: dimatikan di konfigurasi (`confirm_runs: 0`).",
                 "The confirmation was not run: disabled in the configuration (`confirm_runs: 0`).",
                 "Die Bestätigung wurde nicht durchgeführt: in der Konfiguration deaktiviert (`confirm_runs: 0`)."),
    "conf_no_cap": ("Konfirmasi tidak dijalankan: tidak ada tahap yang lolos batas, sehingga tidak ada kapasitas "
                    "yang dapat diulang.",
                    "The confirmation was not run: no stage passed the limits, so there was no capacity to repeat.",
                    "Die Bestätigung wurde nicht durchgeführt: keine Stufe hielt die Grenzen ein, es gab keine "
                    "Kapazität zum Wiederholen."),
    "soak_off": ("Uji ketahanan tidak dijalankan: dimatikan di konfigurasi (`soak.enabled: false`).",
                 "The soak test was not run: disabled in the configuration (`soak.enabled: false`).",
                 "Der Dauertest wurde nicht durchgeführt: in der Konfiguration deaktiviert (`soak.enabled: false`)."),
    "soak_no_cap": ("Uji ketahanan tidak dijalankan: bebannya diturunkan dari kapasitas maksimum, yang tidak terukur.",
                    "The soak test was not run: its load derives from the maximum capacity, which was not measured.",
                    "Der Dauertest wurde nicht durchgeführt: seine Last leitet sich aus der maximalen Kapazität ab, "
                    "die nicht gemessen wurde."),
    "spike_off": ("Uji lonjakan tidak dijalankan: dimatikan di konfigurasi (`spike.enabled: false`).",
                  "The spike test was not run: disabled in the configuration (`spike.enabled: false`).",
                  "Der Spitzentest wurde nicht durchgeführt: in der Konfiguration deaktiviert (`spike.enabled: false`)."),
    "spike_closed": ("Uji lonjakan tidak dijalankan: hanya tersedia pada model terbuka.",
                     "The spike test was not run: it is only available with the open model.",
                     "Der Spitzentest wurde nicht durchgeführt: nur im offenen Modell verfügbar."),
    "spike_no_cap": ("Uji lonjakan tidak dijalankan: bebannya diturunkan dari kapasitas maksimum, yang tidak terukur.",
                     "The spike test was not run: its load derives from the maximum capacity, which was not measured.",
                     "Der Spitzentest wurde nicht durchgeführt: seine Last leitet sich aus der maximalen Kapazität ab, "
                     "die nicht gemessen wurde."),
    "ep_highest": ("Kapasitas maksimum tidak terukur; tabel menampilkan rincian tahap beban tertinggi ({level}).",
                   "The maximum capacity was not measured; the table shows the stage with the highest load ({level}).",
                   "Die maximale Kapazität wurde nicht gemessen; die Tabelle zeigt die Stufe mit der höchsten Last "
                   "({level})."),
    "ep_none": ("Tidak ada tahap yang terukur.", "No stage was measured.", "Keine Stufe wurde gemessen."),
    "h_sent": ("Laju kirim maks.", "Max. sent rate", "Max. Senderate"),
    "c_unmeasured": ("tidak terukur", "not measured", "nicht gemessen"),
    "c_unrecorded": ("tidak tercatat", "not recorded", "nicht erfasst"),
    "c_none429": ("tidak ada", "none", "keiner"),
    # 7 soak and spike
    "endurance": ("Uji Ketahanan dan Lonjakan", "Soak and Spike Tests", "Dauer- und Spitzentest"),
    "soak_text": (
        "Beban {level} dipertahankan selama {seconds} detik. Latency p95 berubah {drift}% antara seperempat awal dan "
        "akhir (batas {limit}%), error maksimum {err}%: {verdict}.",
        "A load of {level} was held for {seconds} seconds. The p95 latency changed by {drift}% between the first and "
        "the last quarter (limit {limit}%), maximum error {err}%: {verdict}.",
        "Eine Last von {level} wurde {seconds} Sekunden gehalten. Die p95-Latenz änderte sich zwischen erstem und letztem "
        "Viertel um {drift} % (Grenze {limit} %), maximaler Fehler {err} %: {verdict}."),
    "spike_text": (
        "Beban dasar {base} request/detik (p95 {bp95} ms) dilonjakkan ke {peak} request/detik selama lonjakan; p95 "
        "{pp95} ms dan error {perr}% saat lonjakan. Setelah lonjakan: {verdict}.",
        "A baseline of {base} requests/second (p95 {bp95} ms) was raised to {peak} requests/second during the spike; "
        "p95 {pp95} ms and error {perr}% during the spike. After the spike: {verdict}.",
        "Eine Basis von {base} Requests/Sekunde (p95 {bp95} ms) wurde während der Spitze auf {peak} Requests/Sekunde "
        "erhöht; p95 {pp95} ms und Fehler {perr} % während der Spitze. Nach der Spitze: {verdict}."),
    "soak_none": ("Uji ketahanan tidak dijalankan (`soak.enabled: false`).", "The soak test was not run (`soak.enabled: false`).",
                  "Der Dauertest wurde nicht durchgeführt (`soak.enabled: false`)."),
    "spike_none": ("Uji lonjakan tidak dijalankan (`spike.enabled: false` atau model tertutup).",
                   "The spike test was not run (`spike.enabled: false` or the closed model).",
                   "Der Spitzentest wurde nicht durchgeführt (`spike.enabled: false` oder geschlossenes Modell)."),
    # 8 resources
    "resources": ("Pemakaian Sumber Daya Server", "Server Resource Utilization", "Ressourcennutzung des Servers"),
    "res_none": (
        "Metrik server tidak dipantau (`monitor` kosong), sehingga titik jenuh tidak dapat dikaitkan dengan sumber daya "
        "tertentu. Pasang node_exporter atau endpoint Prometheus lain dan isi `monitor.sources` pada pengujian berikutnya.",
        "Server metrics were not monitored (`monitor` is empty), so the saturation point can not be tied to a resource. "
        "Install node_exporter or another Prometheus endpoint and fill `monitor.sources` for the next test.",
        "Servermetriken wurden nicht überwacht (`monitor` leer), der Sättigungspunkt lässt sich daher keiner Ressource "
        "zuordnen. Installieren Sie node_exporter oder einen anderen Prometheus-Endpoint und füllen Sie `monitor.sources`."),
    "res_note": ("Nilai rata-rata dan maksimum selama jendela terukur tiap tahap.",
                 "Mean and maximum over the measured window of each stage.",
                 "Mittelwert und Maximum im Messfenster jeder Stufe."),
    # 9 endpoints
    "endpoints": ("Rincian per Endpoint pada Kapasitas Maksimum", "Per Endpoint at the Maximum Capacity",
                  "Aufschlüsselung je Endpoint bei der maximalen Kapazität"),
    "h_endpoint": ("Endpoint", "Endpoint", "Endpoint"),
    # 10 analysis
    "analysis": ("Analisis dan Interpretasi", "Analysis and Interpretation", "Analyse und Interpretation"),
    "a_errors": (
        "Tingkat error melewati batas. Periksa log aplikasi dan batas sumber daya pada saat itu: pool koneksi database, "
        "jumlah worker atau thread, memori, dan batas file descriptor.",
        "The error rate passed the limit. Check the application logs and the resource limits at that moment: database "
        "connection pool, number of workers or threads, memory and file descriptor limits.",
        "Die Fehlerrate überschritt die Grenze. Prüfen Sie Anwendungslogs und Ressourcengrenzen zu diesem Zeitpunkt: "
        "Datenbank-Connection-Pool, Worker oder Threads, Speicher und File-Descriptor-Limits."),
    "a_latency": (
        "Latency p95 melewati batas. Pola ini lazim pada antrean di belakang sumber daya yang jenuh; periksa query lambat, "
        "lock, dan pemakaian CPU.",
        "The p95 latency passed the limit. This pattern is common with queueing behind a saturated resource; check slow "
        "queries, locks and CPU use.",
        "Die p95-Latenz überschritt die Grenze. Typisch für Warteschlangen vor einer gesättigten Ressource; prüfen Sie "
        "langsame Abfragen, Locks und CPU-Auslastung."),
    "a_behind": (
        "Sistem tidak lagi menyelesaikan laju yang ditawarkan: request menumpuk dalam antrean. Ini batas throughput yang "
        "sebenarnya pada model terbuka.",
        "The system no longer completed the offered rate: requests piled up in queues. This is the real throughput limit "
        "under the open model.",
        "Das System arbeitete die angebotene Rate nicht mehr ab: Requests stauten sich. Das ist die tatsächliche "
        "Durchsatzgrenze im offenen Modell."),
    "a_plateau": (
        "Throughput tidak naik lagi meski beban ditambah, tanda sistem jenuh pada satu sumber daya (CPU, koneksi "
        "database, atau I/O).",
        "Throughput no longer grew when load was added, a sign that one resource is saturated (CPU, database connections "
        "or I/O).",
        "Der Durchsatz wuchs trotz höherer Last nicht mehr, ein Zeichen für Sättigung einer Ressource (CPU, "
        "Datenbankverbindungen oder I/O)."),
    "a_limited": (
        "Rate limiter membalas HTTP 429. Kapasitas di balik rate limiter tidak terukur; angka ini adalah batas rate "
        "limiter, bukan kapasitas aplikasi.",
        "A rate limiter answered HTTP 429. The capacity behind it was not measured; this figure is the limit of the rate "
        "limiter, not the capacity of the application.",
        "Ein Rate Limiter antwortete mit HTTP 429. Die Kapazität dahinter wurde nicht gemessen; der Wert ist die Grenze "
        "des Rate Limiters, nicht die Kapazität der Anwendung."),
    "a_agreed_cap": (
        "Batas beban yang disepakati tercapai sebelum sistem jenuh. Sesuai kesepakatan, beban tidak dinaikkan lagi; "
        "kapasitas sistem minimal sebesar angka ini, tetapi batas sebenarnya tidak diukur.",
        "The agreed load ceiling was reached before the system saturated. As agreed, the load was not raised further; "
        "the capacity is at least this figure, but the real limit was not measured.",
        "Die vereinbarte Lastobergrenze wurde vor der Sättigung erreicht. Vereinbarungsgemäß wurde die Last nicht "
        "weiter erhöht; die Kapazität liegt mindestens bei diesem Wert, die echte Grenze wurde nicht gemessen."),
    "a_aborted": (
        "Pengujian dihentikan manual oleh penguji sebelum batas tercapai; hasil hanya mencakup tahap yang sudah selesai.",
        "The tester aborted the test before a limit was reached; the result covers only the completed stages.",
        "Der Tester brach den Test vor Erreichen einer Grenze ab; das Ergebnis umfasst nur die abgeschlossenen Stufen."),
    "a_cap_reached": (
        "Batas atas beban tercapai sebelum sistem jenuh; kapasitas sebenarnya lebih tinggi dari angka ini.",
        "The upper load limit was reached before the system saturated; the real capacity is higher than this figure.",
        "Die obere Lastgrenze wurde vor der Sättigung erreicht; die tatsächliche Kapazität liegt höher."),
    "a_knee": (
        "Latency p95 melewati dua kali nilai dasar pada beban {knee}. Di atas titik ini antrean mulai terbentuk, sehingga "
        "pengalaman pengguna memburuk sebelum sistem benar-benar gagal.",
        "The p95 latency passed twice the baseline at a load of {knee}. Above this point queues start to form, so the user "
        "experience degrades before the system actually fails.",
        "Die p95-Latenz überschritt bei einer Last von {knee} das Doppelte der Basis. Darüber bilden sich "
        "Warteschlangen, die Nutzererfahrung leidet also vor dem eigentlichen Ausfall."),
    "a_apdex": ("Peringkat Apdex pada kapasitas maksimum: {rating} ({score}).",
                "Apdex rating at the maximum capacity: {rating} ({score}).",
                "Apdex-Bewertung bei der maximalen Kapazität: {rating} ({score})."),
    "a_bottleneck": ("Sumber daya tertinggi pada tahap terakhir: {name} rata-rata {mean}{unit} (maksimum {max}{unit}).",
                     "Highest resource at the last stage: {name} mean {mean}{unit} (maximum {max}{unit}).",
                     "Höchste Ressource in der letzten Stufe: {name} Mittel {mean}{unit} (Maximum {max}{unit})."),
    "a_hidden_limit": ("Tidak ada sumber daya host yang jenuh saat sistem berhenti bertambah (tertinggi {name} "
                       "{max}{unit}). Bottleneck kemungkinan berada pada batas per layanan yang tidak terlihat dari "
                       "metrik host, misalnya batas CPU container, jumlah worker atau thread, atau pool koneksi; "
                       "pantau metrik per container pada uji berikutnya.",
                       "No host resource was saturated when the system stopped scaling (highest {name} {max}{unit}). "
                       "The bottleneck probably sits in a per-service limit that host metrics do not show, such as a "
                       "container CPU limit, the number of workers or threads, or a connection pool; monitor "
                       "per-container metrics in the next test.",
                       "Keine Host-Ressource war gesättigt, als das System nicht mehr skalierte (höchste {name} "
                       "{max}{unit}). Der Engpass liegt vermutlich in einer Grenze je Dienst, die Host-Metriken nicht "
                       "zeigen, etwa ein CPU-Limit des Containers, die Zahl der Worker oder Threads oder ein "
                       "Verbindungspool; im nächsten Test Metriken je Container überwachen."),
    "a_recover_ok": ("Setelah beban dihentikan, layanan kembali menjawab normal; tidak ditemukan kerusakan yang bertahan.",
                     "After the load stopped, the service answered normally again; no lasting damage was found.",
                     "Nach dem Ende der Last antwortete der Dienst wieder normal; kein bleibender Schaden."),
    "a_recover_bad": (
        "Layanan tidak pulih sendiri setelah beban dihentikan. Ini temuan ketersediaan.",
        "The service did not recover by itself after the load stopped. This is an availability finding.",
        "Der Dienst erholte sich nach dem Ende der Last nicht von selbst. Das ist ein Verfügbarkeitsbefund."),
    # 11 recommendations
    "recs": ("Rekomendasi", "Recommendations", "Empfehlungen"),
    "r_ceiling": (
        "Rencanakan beban operasional di bawah {rec} RPS ({share}% dari kapasitas maksimum) agar tersedia ruang cadangan "
        "untuk lonjakan, dan pasang alarm pemantauan pada ambang tersebut.",
        "Plan the operating load below {rec} RPS ({share}% of the maximum capacity) to keep headroom for spikes, and set a "
        "monitoring alarm at that threshold.",
        "Planen Sie die Betriebslast unter {rec} RPS ({share} % der maximalen Kapazität) als Reserve für Spitzen und "
        "setzen Sie an dieser Schwelle einen Monitoring-Alarm."),
    "r_errors": ("Profilkan komponen yang gagal pada tahap terakhir dan atur pool koneksi, worker, dan timeout agar beban "
                 "berlebih ditolak cepat (HTTP 503) alih-alih menimbulkan error.",
                 "Profile the components that failed at the last stage and size connection pools, workers and timeouts "
                 "so excess load is refused quickly (HTTP 503) instead of causing errors.",
                 "Profilieren Sie die in der letzten Stufe ausgefallenen Komponenten und dimensionieren Sie Pools, Worker "
                 "und Timeouts so, dass Überlast schnell abgewiesen wird (HTTP 503)."),
    "r_latency": ("Optimalkan query dan jalur yang paling lambat (indeks, cache, pengurangan lock) lalu ukur ulang "
                  "titik tekuk latency.",
                  "Optimize the slowest queries and paths (indexes, caching, fewer locks) and measure the latency knee again.",
                  "Optimieren Sie die langsamsten Abfragen und Pfade (Indizes, Caching, weniger Locks) und messen Sie den "
                  "Latenz-Knick erneut."),
    "r_saturation": ("Identifikasi sumber daya yang jenuh dengan data pemantauan server, lalu optimalkan atau tambah "
                     "kapasitasnya (scale up atau scale out).",
                     "Identify the saturated resource with server monitoring data, then optimize it or add capacity "
                     "(scale up or scale out).",
                     "Ermitteln Sie die gesättigte Ressource mit Server-Monitoring und optimieren oder erweitern Sie sie "
                     "(Scale-up oder Scale-out)."),
    "r_limited": ("Ulangi pengujian dengan alamat sumber atau akun yang dikecualikan dari rate limiter pada lingkungan "
                  "uji agar kapasitas aplikasi di baliknya terukur.",
                  "Repeat the test with a source address or account that is exempt from the rate limiter in the test "
                  "environment so the capacity of the application behind it is measured.",
                  "Wiederholen Sie den Test mit einer vom Rate Limiter ausgenommenen Quelladresse oder einem Konto."),
    "r_cap": ("Naikkan batas atas beban (`max_rps` atau `max_concurrency`) dan ulangi pengujian untuk menemukan batas "
              "sebenarnya.",
              "Raise the upper load limit (`max_rps` or `max_concurrency`) and repeat the test to find the real limit.",
              "Erhöhen Sie die obere Lastgrenze (`max_rps` oder `max_concurrency`) und wiederholen Sie den Test."),
    "r_agreed": ("Bila batas sistem yang sebenarnya perlu diketahui, sepakati batas beban yang lebih tinggi atau uji pada "
                 "lingkungan staging yang setara produksi.",
                 "If the real limit of the system is needed, agree a higher load ceiling or test on a production-like "
                 "staging environment.",
                 "Falls die echte Systemgrenze benötigt wird, vereinbaren Sie eine höhere Lastobergrenze oder testen Sie "
                 "in einer produktionsnahen Staging-Umgebung."),
    "r_aborted": ("Jadwalkan ulang pengujian penuh pada jendela waktu yang disepakati.",
                  "Reschedule a full test in an agreed time window.",
                  "Planen Sie einen vollständigen Test in einem vereinbarten Zeitfenster neu ein."),
    "r_baseline": ("Sepakati kriteria penerimaan (target throughput, batas p95, batas error) bersama pemilik sistem, "
                   "misalnya dari usulan pada bagian kriteria penerimaan, lalu jalankan uji verifikasi.",
                   "Agree acceptance criteria (throughput target, p95 limit, error limit) with the system owner, for "
                   "example from the proposal in the acceptance criteria section, then run a verification test.",
                   "Vereinbaren Sie mit dem Systemeigentümer Abnahmekriterien (Durchsatzziel, p95- und Fehlergrenze), etwa "
                   "aus dem Vorschlag im Abschnitt Abnahmekriterien, und führen Sie dann einen Verifikationstest durch."),
    "r_baseline_none": ("Sepakati kriteria penerimaan (target throughput, batas p95, batas error) bersama pemilik "
                        "sistem setelah kapasitas terukur, lalu jalankan uji verifikasi.",
                        "Agree acceptance criteria (throughput target, p95 limit, error limit) with the system owner "
                        "once capacity has been measured, then run a verification test.",
                        "Vereinbaren Sie mit dem Systemeigentümer Abnahmekriterien (Durchsatzziel, p95- und "
                        "Fehlergrenze), sobald die Kapazität gemessen ist, und führen Sie dann einen Verifikationstest durch."),
    "r_topology": ("Ulangi pengujian formal dari mesin generator terpisah di jaringan atau data center yang sama dengan "
                   "sistem, yang memukul entry point yang sama dengan pengguna.",
                   "Repeat the formal test from a separate load generator in the same network or data center as the "
                   "system, hitting the same entry point as the users.",
                   "Wiederholen Sie den formalen Test von einem separaten Lastgenerator im selben Netz oder Rechenzentrum, "
                   "der denselben Einstiegspunkt wie die Nutzer verwendet."),
    "r_client": ("Gunakan mesin penguji yang lebih kuat atau beberapa mesin penguji, karena generator beban kemungkinan "
                 "menjadi bottleneck.",
                 "Use a stronger load generator or several of them, because the load generator was probably the "
                 "bottleneck.",
                 "Nutzen Sie einen stärkeren oder mehrere Lastgeneratoren, da der Generator vermutlich der Engpass war."),
    "r_unstable": ("Ulangi pengujian pada jendela waktu yang lebih tenang; hasil konfirmasi belum stabil.",
                   "Repeat the test in a quieter time window; the confirmation runs were not stable.",
                   "Wiederholen Sie den Test in einem ruhigeren Zeitfenster; die Bestätigungsläufe waren nicht stabil."),
    "r_soak": ("Telusuri resource leak (memori, koneksi database, file terbuka) yang menyebabkan degradasi "
               "pada beban berkelanjutan.",
               "Investigate the resource leak (memory, database connections, open files) behind the degradation under "
               "sustained load.",
               "Untersuchen Sie das Ressourcenleck (Speicher, Datenbankverbindungen, offene Dateien) hinter der "
               "Verschlechterung bei Dauerlast."),
    "r_spike": ("Terapkan load shedding, antrean berbatas, dan circuit breaker agar sistem pulih cepat setelah lonjakan.",
                "Apply load shedding, bounded queues and circuit breakers so the system recovers quickly after a spike.",
                "Setzen Sie Load Shedding, begrenzte Warteschlangen und Circuit Breaker ein, damit sich das System nach "
                "Spitzen schnell erholt."),
    "r_recover": ("Pasang health check dan kebijakan restart otomatis serta batas memori agar layanan pulih tanpa "
                  "intervensi manual.",
                  "Add health checks, an automatic restart policy and memory limits so the service recovers without "
                  "manual intervention.",
                  "Richten Sie Health Checks, automatischen Neustart und Speichergrenzen ein, damit sich der Dienst ohne "
                  "manuellen Eingriff erholt."),
    "r_monitor": ("Pantau metrik server (CPU, memori, koneksi database) pada pengujian berikutnya agar bottleneck dapat "
                  "ditetapkan dengan bukti.",
                  "Monitor server metrics (CPU, memory, database connections) in the next test so the bottleneck can be "
                  "stated with evidence.",
                  "Überwachen Sie beim nächsten Test Servermetriken (CPU, Speicher, DB-Verbindungen), um den Engpass "
                  "belegen zu können."),
    "r_regress": ("Jadikan hasil ini garis dasar dan ulangi uji kapasitas setelah setiap perubahan arsitektur, dependency "
                  "besar, atau perubahan infrastruktur.",
                  "Use this result as a baseline and repeat the capacity test after every architecture change, major "
                  "dependency upgrade or infrastructure change.",
                  "Nutzen Sie das Ergebnis als Basislinie und wiederholen Sie den Test nach Architektur-, größeren "
                  "Dependency- oder Infrastrukturänderungen."),
    # 12 limitations
    "limits": ("Risiko, Keterbatasan, dan Deviasi", "Risks, Limitations and Deviations",
               "Risiken, Einschränkungen und Abweichungen"),
    "lim_env": (
        "Kapasitas hanya berlaku untuk lingkungan yang diuji. Angka dari lingkungan dengan sumber daya lebih kecil daripada "
        "produksi tidak dapat dipakai langsung sebagai kapasitas produksi.",
        "The capacity applies only to the environment that was tested. A figure from an environment with fewer resources "
        "than production can not be used directly as the production capacity.",
        "Die Kapazität gilt nur für die getestete Umgebung; Werte aus kleineren Umgebungen sind nicht direkt auf die "
        "Produktion übertragbar."),
    "lim_network": (
        "Latency mencakup jaringan antara mesin penguji dan target. Pengujian dari lokasi lain dapat memberi angka "
        "berbeda.",
        "Latency includes the network between the load generator and the target. A test from another location can give "
        "different figures.",
        "Die Latenz umfasst das Netzwerk zwischen Lastgenerator und Ziel; andere Standorte können andere Werte liefern."),
    "lim_network_local": (
        "Generator dan target berada di host yang sama, sehingga latency hanya mencakup TLS dan reverse proxy, tanpa "
        "jaringan antara pengguna dan sistem. Latency dari lokasi pengguna akan lebih tinggi.",
        "The generator and the target share one host, so latency covers only TLS and the reverse proxy, not the "
        "network between users and the system. Latency from user locations will be higher.",
        "Generator und Ziel teilen sich einen Host; die Latenz umfasst daher nur TLS und den Reverse Proxy, nicht das "
        "Netzwerk zwischen Nutzern und System. Von Nutzerstandorten aus ist die Latenz höher."),
    "lim_client": (
        "Peringatan: mesin penguji kemungkinan menjadi bottleneck (request terlambat dimulai di sisi penguji, atau request "
        "yang berjalan bersamaan jauh di bawah pengguna yang dikonfigurasi), sehingga kapasitas sebenarnya dapat lebih "
        "tinggi.",
        "Warning: the load generator was probably the bottleneck (requests started late on the generator, or requests in "
        "flight stayed far below the configured users), so the real capacity can be higher.",
        "Warnung: Der Lastgenerator war vermutlich der Engpass (verspätet gestartete Requests oder deutlich weniger "
        "gleichzeitige Requests als konfiguriert); die echte Kapazität kann höher sein."),
    "lim_sample": (
        "Hasil dipengaruhi cache, kondisi jaringan, dan beban lain pada lingkungan yang sama. Pengulangan konfirmasi "
        "mengurangi, tetapi tidak menghilangkan, pengaruh tersebut.",
        "The result is affected by caches, the network and other load on the same environment. The confirmation runs "
        "reduce, but do not remove, this effect.",
        "Das Ergebnis wird von Caches, Netzwerk und anderer Last beeinflusst; Bestätigungsläufe verringern diesen "
        "Effekt, beseitigen ihn aber nicht."),
    "lim_mix": (
        "Hanya endpoint dan campuran yang dikonfigurasi yang diukur; endpoint lain dapat memiliki batas yang berbeda.",
        "Only the configured endpoints and mix were measured; other endpoints can have different limits.",
        "Nur die konfigurierten Endpoints und der Mix wurden gemessen; andere Endpoints können andere Grenzen haben."),
    "lim_same_host": (
        "Generator beban berjalan di host yang sama dengan sistem yang diuji. Generator berebut CPU, memori, dan "
        "jaringan dengan aplikasi dan melewati jalur jaringan pengguna (TLS, reverse proxy, WAF); hasil ini bias dan "
        "tidak layak menjadi angka kapasitas formal.",
        "The load generator ran on the same host as the system under test. It competes with the application for CPU, "
        "memory and network and skips the user network path (TLS, reverse proxy, WAF); the result is biased and not fit "
        "as a formal capacity figure.",
        "Der Lastgenerator lief auf demselben Host wie das getestete System. Er konkurriert mit der Anwendung um CPU, "
        "Speicher und Netz und umgeht den Netzpfad der Nutzer (TLS, Reverse Proxy, WAF); das Ergebnis ist verzerrt."),
    "lim_remote": (
        "Generator beban berada jauh dari sistem ({topo}). Uplink, VPN, atau tunnel dapat menjadi bottleneck sebelum "
        "sistem jenuh; periksa bahwa batas yang tercapai berasal dari sistem, bukan dari jalur jaringan.",
        "The load generator was remote from the system ({topo}). The uplink, VPN or tunnel can become the bottleneck "
        "before the system saturates; check that the limit came from the system, not from the network path.",
        "Der Lastgenerator war vom System entfernt ({topo}). Uplink, VPN oder Tunnel können vor dem System zum Engpass "
        "werden; prüfen Sie, dass die Grenze vom System und nicht vom Netzpfad stammt."),
    "lim_monitor": (
        "Tanpa metrik server, penyebab jenuh disimpulkan dari perilaku eksternal saja.",
        "Without server metrics the cause of saturation is inferred from external behaviour only.",
        "Ohne Servermetriken wird die Ursache der Sättigung nur aus dem externen Verhalten abgeleitet."),
    "lim_closed": (
        "Model tertutup dapat meremehkan latency saat sistem melambat karena pengguna menunggu jawaban sebelum mengirim "
        "request berikutnya (coordinated omission).",
        "The closed model can understate latency when the system slows down, because users wait for an answer before "
        "they send the next request (coordinated omission).",
        "Das geschlossene Modell kann die Latenz bei Verlangsamung unterschätzen, da Nutzer vor dem nächsten Request auf "
        "eine Antwort warten (Coordinated Omission)."),
    # 13 references and 14 sign-off
    "refs": ("Acuan dan Standar", "References and Standards", "Referenzen und Standards"),
    "ref_list": (
        ("ISO/IEC 25010:2011, efisiensi kinerja: perilaku waktu, pemanfaatan sumber daya, dan kapasitas",
         "ISO/IEC 25023:2016, pengukuran kualitas produk", "ISO/IEC/IEEE 29119-3:2021, dokumentasi pengujian "
         "(rencana dan laporan penyelesaian uji)", "ISTQB Certified Tester Performance Testing, model beban terbuka dan "
         "tertutup serta profil beban", "OWASP API Security Top 10 2023, API4 Unrestricted Resource Consumption",
         "CWE-400 Uncontrolled Resource Consumption", "NIST SP 800-53 Rev. 5, kontrol SC-5 Denial-of-Service Protection",
         "Spesifikasi Apdex untuk indeks kepuasan pengguna", "Hukum Little (L = λW) untuk memeriksa keterbatasan "
         "generator beban"),
        ("ISO/IEC 25010:2011, performance efficiency: time behaviour, resource utilization and capacity",
         "ISO/IEC 25023:2016, measurement of product quality", "ISO/IEC/IEEE 29119-3:2021, test documentation (test plan "
         "and test completion report)", "ISTQB Certified Tester Performance Testing, open and closed workload models and "
         "load profiles", "OWASP API Security Top 10 2023, API4 Unrestricted Resource Consumption",
         "CWE-400 Uncontrolled Resource Consumption", "NIST SP 800-53 Rev. 5, control SC-5 Denial-of-Service Protection",
         "The Apdex specification for the user satisfaction index", "Little's law (L = λW) to check the limits of the "
         "load generator"),
        ("ISO/IEC 25010:2011, Leistungseffizienz: Zeitverhalten, Ressourcennutzung und Kapazität",
         "ISO/IEC 25023:2016, Messung der Produktqualität", "ISO/IEC/IEEE 29119-3:2021, Testdokumentation (Testplan und "
         "Testabschlussbericht)", "ISTQB Certified Tester Performance Testing, offene und geschlossene Lastmodelle sowie "
         "Lastprofile", "OWASP API Security Top 10 2023, API4 Unrestricted Resource Consumption",
         "CWE-400 Uncontrolled Resource Consumption", "NIST SP 800-53 Rev. 5, Kontrolle SC-5 Denial-of-Service Protection",
         "Die Apdex-Spezifikation für den Zufriedenheitsindex", "Das Little'sche Gesetz (L = λW) zur Prüfung der Grenzen "
         "des Lastgenerators")),
    "glossary": ("Daftar Istilah", "Glossary", "Glossar"),
    "glossary_intro": ("Istilah teknis yang dipakai pada laporan ini.", "Technical terms used in this report.",
                       "In diesem Bericht verwendete Fachbegriffe."),
    "h_term": ("Istilah", "Term", "Begriff"),
    "h_definition": ("Penjelasan", "Explanation", "Erläuterung"),
    "signoff": ("Pengesahan", "Sign-off", "Freigabe"),
    "h_role": ("Role", "Role", "Rolle"),
    "h_name": ("Nama", "Name", "Name"),
    "h_sign": ("Tanda tangan", "Signature", "Unterschrift"),
    "h_date": ("Tanggal", "Date", "Datum"),
    "role_tester": ("Penguji", "Tester", "Tester"),
    "role_reviewer": ("Peninjau", "Reviewer", "Prüfer"),
    "role_approver": ("Pemberi persetujuan (pemilik sistem)", "Approver (system owner)", "Freigeber (Systemeigentümer)"),
    "ratelimit": ("Kondisi Rate Limiter dan Allowlist", "Rate Limiter and Allowlist Conditions",
                  "Rate Limiter und Allowlist"),
    "rl_intro": (
        "Pengujian dapat dijalankan dalam dua kondisi. Tanpa allowlist, generator beban melewati rate limiter seperti "
        "klien biasa; kondisi ini membuktikan rate limiter menahan banjir request dan layanan tetap sehat. Dengan "
        "allowlist, alamat generator dikecualikan dari rate limiter selama jendela uji yang disepakati, sehingga "
        "kapasitas aplikasi di baliknya terukur. Analisis utama bab ini memakai kondisi {primary}.",
        "The test can run under two conditions. Without allowlist, the load generator goes through the rate limiter "
        "like any client; this proves that the limiter holds back a flood of requests and the service stays healthy. "
        "With allowlist, the generator address is exempt from the limiter during the agreed window, so the capacity "
        "of the application behind it is measured. The main analysis of this chapter uses the condition {primary}.",
        "Der Test kann unter zwei Bedingungen laufen. Ohne Allowlist durchläuft der Lastgenerator den Rate Limiter wie "
        "jeder Client; das belegt, dass der Limiter eine Flut von Requests zurückhält und der Dienst gesund bleibt. "
        "Mit Allowlist ist die Generatoradresse im vereinbarten Zeitfenster vom Limiter ausgenommen, sodass die "
        "Kapazität der Anwendung dahinter gemessen wird. Die Hauptanalyse dieses Kapitels nutzt die Bedingung "
        "{primary}."),
    "cond_with": ("allowlist aktif", "allowlist active", "Allowlist aktiv"),
    "cond_without": ("allowlist tidak aktif", "allowlist inactive", "Allowlist inaktiv"),
    "h_condition": ("Kondisi", "Condition", "Bedingung"),
    "h_stop": ("Alasan berhenti", "Stop reason", "Abbruchgrund"),
    "h_cap": ("Kapasitas (RPS)", "Capacity (RPS)", "Kapazität (RPS)"),
    "h_first429": ("HTTP 429 pertama", "First HTTP 429", "Erstes HTTP 429"),
    "h_maxerr": ("Error 5xx/timeout maks.", "Max 5xx/timeout", "Max. 5xx/Timeout"),
    "h_recovery": ("Pemulihan", "Recovery", "Erholung"),
    "first429": ("request ke-{n} pada {level}", "request {n} at {level}", "Request {n} bei {level}"),
    "rl_ok": ("Rate limiter menahan klien tunggal dengan HTTP 429 mulai request ke-{n} pada beban {level}, dan "
              "layanan tetap sehat (error 5xx dan timeout maksimum {err}%).",
              "The rate limiter held back a single client with HTTP 429 from request {n} at {level}, and the service "
              "stayed healthy (5xx errors and timeouts peaked at {err}%).",
              "Der Rate Limiter hielt einen einzelnen Client ab Request {n} bei {level} mit HTTP 429 zurück, und der "
              "Dienst blieb gesund (5xx-Fehler und Timeouts höchstens {err} %)."),
    "rl_unhealthy": ("Rate limiter menahan klien tunggal dengan HTTP 429 mulai request ke-{n} pada beban {level}, "
                     "tetapi layanan tidak sehat saat menahan: error 5xx dan timeout mencapai {err}%.",
                     "The rate limiter held back a single client with HTTP 429 from request {n} at {level}, but the "
                     "service was unhealthy while it did: 5xx errors and timeouts reached {err}%.",
                     "Der Rate Limiter hielt einen einzelnen Client ab Request {n} bei {level} mit HTTP 429 zurück, "
                     "doch der Dienst war dabei ungesund: 5xx-Fehler und Timeouts erreichten {err} %."),
    "rl_overrun": ("Rate limiter mulai membalas HTTP 429 pada request ke-{n} pada beban {level}, tetapi layanan sudah "
                   "gagal lebih dulu (error 5xx dan timeout {err}%) sebelum pembatasan menjadi dominan: batas rate "
                   "limiter berada di atas kapasitas layanan sehingga tidak melindunginya.",
                   "The rate limiter started answering HTTP 429 from request {n} at {level}, but the service failed "
                   "first (5xx errors and timeouts {err}%) before limiting became dominant: the rate limit lies above "
                   "the capacity of the service, so it does not protect it.",
                   "Der Rate Limiter antwortete ab Request {n} bei {level} mit HTTP 429, doch der Dienst versagte "
                   "zuerst (5xx-Fehler und Timeouts {err} %), bevor die Begrenzung überwog: die Grenze liegt über der "
                   "Kapazität des Dienstes und schützt ihn daher nicht."),
    "rlp_head": ("Fase uji rate limiter: beban {level} ({mult} kali batas {limit} request/detik) selama {s} detik, "
                 "laju kirim {sent} request/detik, HTTP 429 untuk {lim}% request, error 5xx dan timeout {err}%.",
                 "Rate limiter phase: load {level} ({mult} times the limit of {limit} requests/second) for {s} seconds, "
                 "sent rate {sent} requests/second, HTTP 429 for {lim}% of requests, 5xx errors and timeouts {err}%.",
                 "Rate-Limiter-Phase: Last {level} ({mult}-fache Grenze von {limit} Requests/Sekunde) für {s} "
                 "Sekunden, Senderate {sent} Requests/Sekunde, HTTP 429 für {lim} % der Requests, 5xx-Fehler und "
                 "Timeouts {err} %."),
    "rlp_held": ("Rate limiter menahan kelebihan beban dan layanan tetap sehat.",
                 "The rate limiter held back the excess load and the service stayed healthy.",
                 "Der Rate Limiter hielt die Überlast zurück und der Dienst blieb gesund."),
    "rlp_unhealthy": ("Rate limiter membalas HTTP 429, tetapi layanan tetap tidak sehat: request yang diloloskan "
                      "rate limiter masih melebihi kapasitas layanan.",
                      "The rate limiter answered HTTP 429, but the service still became unhealthy: the requests it let "
                      "through still exceed the capacity of the service.",
                      "Der Rate Limiter antwortete mit HTTP 429, doch der Dienst wurde trotzdem ungesund: die "
                      "durchgelassenen Requests übersteigen weiterhin die Kapazität des Dienstes."),
    "rlp_overrun": ("HTTP 429 muncul, tetapi layanan gagal sebelum pembatasan menjadi dominan.",
                    "HTTP 429 appeared, but the service failed before limiting became dominant.",
                    "HTTP 429 trat auf, doch der Dienst versagte, bevor die Begrenzung überwog."),
    "rlp_untested": ("Rate limiter tidak teruji: laju yang sampai ke target tidak melewati batasnya.",
                     "Rate limiter not exercised: the rate that reached the target did not exceed its limit.",
                     "Rate Limiter nicht geprüft: die am Ziel angekommene Rate überschritt die Grenze nicht."),
    "rlp_none_expected": ("Tidak ada HTTP 429 dominan: rate limiter yang diharapkan tidak menahan.",
                          "No dominant HTTP 429: the expected rate limiter did not hold.",
                          "Kein dominantes HTTP 429: der erwartete Rate Limiter griff nicht."),
    "rlp_none": ("Tidak ada HTTP 429 dominan; target tidak dinyatakan memakai rate limiter.",
                 "No dominant HTTP 429; the target is not declared to use a rate limiter.",
                 "Kein dominantes HTTP 429; für das Ziel ist kein Rate Limiter angegeben."),
    "rlp_above": ("Batas rate limiter ({limit} request/detik) berada di atas kapasitas terukur ({cap} RPS), sehingga "
                  "tidak melindungi layanan dari beban berlebih.",
                  "The rate limit ({limit} requests/second) lies above the measured capacity ({cap} RPS), so it does "
                  "not protect the service from overload.",
                  "Die Grenze des Rate Limiters ({limit} Requests/Sekunde) liegt über der gemessenen Kapazität ({cap} "
                  "RPS) und schützt den Dienst daher nicht vor Überlast."),
    "rlp_skipped": ("Fase uji rate limiter tidak dijalankan: {why}.",
                    "The rate limiter phase did not run: {why}.",
                    "Die Rate-Limiter-Phase lief nicht: {why}."),
    "rlp_why_model": ("fase ini hanya untuk model beban terbuka", "this phase is for the open model only",
                      "diese Phase gilt nur für das offene Lastmodell"),
    "rlp_why_limit": ("batas rate limiter tidak diketahui (`rate_limit.expected_requests` kosong)",
                      "the rate limit is unknown (`rate_limit.expected_requests` is empty)",
                      "die Grenze ist unbekannt (`rate_limit.expected_requests` ist leer)"),
    "rlp_why_cap": ("batas beban yang disepakati (`plan.max_load`) tidak melebihi batas rate limiter",
                    "the agreed load limit (`plan.max_load`) does not exceed the rate limit",
                    "die vereinbarte Lastgrenze (`plan.max_load`) liegt nicht über der Grenze des Rate Limiters"),
    "rlp_why_endpoints": ("`rate_limit.probe.endpoints` tidak cocok dengan endpoint mana pun",
                          "`rate_limit.probe.endpoints` matches no endpoint",
                          "`rate_limit.probe.endpoints` passt zu keinem Endpoint"),
    "rlp_title": ("Nilai terukur pada fase uji rate limiter", "Values measured in the rate limiter phase",
                  "Gemessene Werte der Rate-Limiter-Phase"),
    "rlp_offered": ("Beban yang ditawarkan", "Offered load", "Angebotene Last"),
    "rlp_sent": ("Laju kirim ke target", "Rate sent to the target", "An das Ziel gesendete Rate"),
    "rlp_done": ("Request selesai per detik", "Requests completed per second", "Abgeschlossene Requests pro Sekunde"),
    "rlp_429": ("Response HTTP 429", "HTTP 429 responses", "HTTP-429-Responses"),
    "rlp_err": ("Error 5xx dan timeout", "5xx errors and timeouts", "5xx-Fehler und Timeouts"),
    "rlp_p95": ("Latency p50 / p95", "Latency p50 / p95", "Latenz p50 / p95"),
    "rlp_classes": ("Komposisi response", "Response mix", "Zusammensetzung der Responses"),
    "rlp_first": ("HTTP 429 pertama pada fase ini", "First HTTP 429 in this phase", "Erstes HTTP 429 in dieser Phase"),
    "rlp_eps": ("Endpoint", "Endpoint", "Endpoint"),
    "rlp_limit": ("Batas rate limiter / kapasitas terukur", "Rate limit / measured capacity",
                  "Grenze des Rate Limiters / gemessene Kapazität"),
    "rlp_none_429": ("tidak ada", "none", "keines"),
    "sent_note": ("Laju kirim adalah request yang benar-benar terkirim ke target per detik. Request yang gagal membuka "
                  "koneksi tidak pernah sampai ke target dan tidak dihitung, sehingga laju kirim dapat lebih rendah "
                  "dari beban yang ditawarkan; request selesai per detik juga mencakup request yang dikirim sebelum "
                  "jendela ukur.",
                  "The sent rate counts the requests that actually reached the target per second. Requests that failed "
                  "to open a connection never reached it and are not counted, so the sent rate can be lower than the "
                  "offered load; requests completed per second also include requests sent before the measured window.",
                  "Die Senderate zählt die Requests, die das Ziel tatsächlich pro Sekunde erreichten. Requests, die "
                  "keine Verbindung öffnen konnten, erreichten es nie und zählen nicht; die Senderate kann daher unter "
                  "der angebotenen Last liegen. Abgeschlossene Requests pro Sekunde enthalten auch Requests, die vor dem "
                  "Messfenster gesendet wurden."),
    "p_probe": ("Fase uji rate limiter", "Rate limiter phase", "Rate-Limiter-Phase"),
    "p_probe_on": ("{mult} kali batas {limit} request/detik selama {s} detik", "{mult} times the limit of {limit} "
                   "requests/second for {s} seconds", "{mult}-fache Grenze von {limit} Requests/Sekunde für {s} Sekunden"),
    "p_probe_off": ("dimatikan di konfigurasi (`rate_limit.probe.enabled: false`)",
                    "disabled in the configuration (`rate_limit.probe.enabled: false`)",
                    "in der Konfiguration deaktiviert (`rate_limit.probe.enabled: false`)"),
    "stage_note_plain": ("RPS adalah request yang selesai per detik pada jendela terukur; latency dalam milidetik.",
                         "RPS counts the requests completed per second in the measured window; latency is in "
                         "milliseconds.",
                         "RPS zählt die im Messfenster abgeschlossenen Requests pro Sekunde; Latenz in Millisekunden."),
    "ap_confirm": (" Tahap terbaik diulang {runs} kali selama {conf} detik untuk konfirmasi.",
                   " The best stage is repeated {runs} times for {conf} seconds as confirmation.",
                   " Die beste Stufe wird {runs}-mal für {conf} Sekunden zur Bestätigung wiederholt."),
    "ap_no_confirm": (" Konfirmasi dengan pengulangan dimatikan di konfigurasi (`confirm_runs: 0`).",
                      " Confirmation by repetition is disabled in the configuration (`confirm_runs: 0`).",
                      " Die Bestätigung durch Wiederholung ist in der Konfiguration deaktiviert (`confirm_runs: 0`)."),
    "s_type_base": ("Uji kapasitas (load ramp sampai batas){extra}", "Capacity test (load ramp up to the limit){extra}",
                    "Kapazitätstest (Laststeigerung bis zur Grenze){extra}"),
    "s_type_confirm": (", konfirmasi kapasitas", ", capacity confirmation", ", Kapazitätsbestätigung"),
    "s_type_probe": (", uji rate limiter", ", rate limiter test", ", Rate-Limiter-Test"),
    "rl_absent_expected": ("Rate limiter yang diharapkan tidak menahan: tidak ada HTTP 429 dominan sampai beban {level}.",
                           "The expected rate limiter did not hold: no dominant HTTP 429 up to {level}.",
                           "Der erwartete Rate Limiter griff nicht: kein dominantes HTTP 429 bis {level}."),
    "rl_absent": ("Tidak ada HTTP 429 dominan sampai beban {level}: generator tidak dibatasi pada beban ini. Uji ini "
                  "tidak membuktikan ada atau tidaknya rate limiter.",
                  "No dominant HTTP 429 up to {level}: the generator was not limited at this load. This test does not "
                  "prove whether a rate limiter is present.",
                  "Kein dominantes HTTP 429 bis {level}: der Generator wurde bei dieser Last nicht begrenzt. Dieser "
                  "Test belegt weder das Vorhandensein noch das Fehlen eines Rate Limiters."),
    "rl_untested": ("Rate limiter tidak teruji: laju kirim tertinggi ke target {sent} request/detik tidak melewati batas "
                    "{limit} request/detik. Hasil ini bukan bukti ada atau tidaknya rate limiter.",
                    "Rate limiter not exercised: the highest rate sent to the target, {sent} requests/second, stayed "
                    "under the limit of {limit} requests/second. This is no evidence either way.",
                    "Rate Limiter nicht geprüft: die höchste an das Ziel gesendete Rate von {sent} Requests/Sekunde "
                    "blieb unter der Grenze von {limit} Requests/Sekunde. Das ist kein Beleg in die eine oder andere "
                    "Richtung."),
    "rl_untested_client": ("Rate limiter tidak teruji: generator beban tertinggal dari laju yang ditawarkan, sehingga "
                           "laju yang sampai ke target ({sent} request/detik) tidak cukup untuk memicunya. Ulangi dengan "
                           "generator yang lebih kuat (misalnya `engine: async`).",
                           "Rate limiter not exercised: the load generator fell behind the offered rate, so the rate "
                           "that reached the target ({sent} requests/second) was too low to trigger it. Repeat with a "
                           "stronger generator (for example `engine: async`).",
                           "Rate Limiter nicht geprüft: der Lastgenerator blieb hinter der angebotenen Rate zurück, "
                           "sodass die am Ziel ankommende Rate ({sent} Requests/Sekunde) nicht ausreichte, um ihn "
                           "auszulösen. Mit einem stärkeren Generator wiederholen (etwa `engine: async`)."),
    "rl_without_none": ("Kondisi allowlist tidak aktif tidak dijalankan; efektivitas rate limiter di bawah beban tidak "
                        "diverifikasi.",
                        "The run without allowlist was not done; the effectiveness of the rate limiter under load was "
                        "not verified.",
                        "Der Lauf ohne Allowlist wurde nicht durchgeführt; die Wirksamkeit des Rate Limiters unter Last "
                        "ist nicht verifiziert."),
    "rl_with_none": ("Kondisi allowlist aktif tidak dijalankan; bila rate limiter menahan, kapasitas aplikasi di "
                     "baliknya belum terukur.",
                     "The run with allowlist was not done; if the rate limiter holds, the capacity of the application "
                     "behind it is not measured.",
                     "Der Lauf mit Allowlist wurde nicht durchgeführt; greift der Rate Limiter, ist die Kapazität der "
                     "Anwendung dahinter nicht gemessen."),
    "rl_with_limited": ("Pada kondisi allowlist aktif rate limiter masih membalas HTTP 429; periksa apakah alamat "
                        "generator yang terlihat oleh aplikasi benar-benar tercantum di allowlist.",
                        "With the allowlist active the rate limiter still answered HTTP 429; check that the generator "
                        "address seen by the application is really on the allowlist.",
                        "Mit aktiver Allowlist antwortete der Rate Limiter weiterhin mit HTTP 429; prüfen Sie, ob die "
                        "von der Anwendung gesehene Generatoradresse wirklich auf der Allowlist steht."),
    "rl_note": ("Cara allowlist diterapkan: {note}", "How the allowlist was applied: {note}",
                "Umsetzung der Allowlist: {note}"),
    "rl_expected": ("Batas yang diharapkan: {n} request per {w} detik.", "Expected limit: {n} requests per {w} seconds.",
                    "Erwartete Grenze: {n} Requests pro {w} Sekunden."),
    "m_limiter": ("Rate limiter (allowlist tidak aktif)", "Rate limiter (allowlist inactive)",
                  "Rate Limiter (Allowlist inaktiv)"),
    "v_held": ("menahan, layanan sehat", "holds, service healthy", "greift, Dienst gesund"),
    "v_unhealthy": ("menahan, layanan tidak sehat", "holds, service unhealthy", "greift, Dienst ungesund"),
    "v_absent": ("tidak menahan", "does not hold", "greift nicht"),
    "v_overrun": ("layanan gagal sebelum rate limiter menahan", "service fails before the rate limiter holds",
                  "Dienst versagt, bevor der Rate Limiter greift"),
    "v_untested": ("tidak teruji", "not exercised", "nicht geprüft"),
    "v_not_triggered": ("tidak terpicu", "not triggered", "nicht ausgelöst"),
    "s_ratelimit": ("Kondisi rate limiter", "Rate limiter condition", "Rate-Limiter-Bedingung"),
    "s_rl_runs": ("Dijalankan: {runs}; analisis utama: {primary}", "Run: {runs}; main analysis: {primary}",
                  "Durchgeführt: {runs}; Hauptanalyse: {primary}"),
    "c_lim": ("Respons per tahap tanpa allowlist", "Responses per stage without allowlist",
              "Antworten je Stufe ohne Allowlist"),
    "c_lim_d": ("Porsi jawaban berhasil, HTTP 429, dan error per tahap saat generator melewati rate limiter. HTTP 429 "
                "yang muncul sebelum error menandakan rate limiter bekerja.",
                "Share of successful answers, HTTP 429 and errors per stage while the generator goes through the rate "
                "limiter. HTTP 429 that appears before errors shows the limiter at work.",
                "Anteil erfolgreicher Antworten, HTTP 429 und Fehler je Stufe, während der Generator den Rate Limiter "
                "durchläuft. HTTP 429 vor Fehlern zeigt, dass der Limiter wirkt."),
    "r_nolimit": ("Terapkan atau perbaiki rate limiting per sumber agar banjir request dari satu klien ditolak cepat "
                  "dengan HTTP 429 sebelum layanan menjadi tidak sehat.",
                  "Apply or fix rate limiting per source so a flood of requests from one client is refused quickly "
                  "with HTTP 429 before the service becomes unhealthy.",
                  "Setzen Sie Rate Limiting pro Quelle um oder korrigieren Sie es, damit eine Flut von Requests eines "
                  "Clients schnell mit HTTP 429 abgelehnt wird, bevor der Dienst ungesund wird."),
    "r_run_without": ("Jalankan juga kondisi tanpa allowlist (scenario without-allowlist atau both) untuk membuktikan "
                      "rate limiter menahan beban dan sudah aktif kembali setelah jendela uji.",
                      "Also run the condition without allowlist (scenario without-allowlist or both) to prove that "
                      "the rate limiter holds under load and is active again after the window.",
                      "Führen Sie auch die Bedingung ohne Allowlist aus (Szenario without-allowlist oder both), um zu "
                      "belegen, dass der Rate Limiter unter Last greift und nach dem Zeitfenster wieder aktiv ist."),
    "r_allowlist_clear": ("Pastikan allowlist generator beban dikosongkan setelah jendela uji; allowlist yang "
                          "tertinggal membuka jalan banjir request dari alamat itu.",
                          "Make sure the load generator allowlist is emptied after the window; a forgotten allowlist "
                          "leaves the way open for a flood of requests from that address.",
                          "Stellen Sie sicher, dass die Allowlist des Lastgenerators nach dem Zeitfenster geleert wird; "
                          "eine vergessene Allowlist lässt eine Flut von Requests von dieser Adresse zu."),
}

# (term id, term en, term de, definition id, definition en, definition de)
GLOSSARY = (
    ("Throughput (RPS)", "Throughput (RPS)", "Durchsatz (RPS)",
     "Jumlah request yang diselesaikan sistem per detik (requests per second).",
     "Number of requests the system completes per second.",
     "Anzahl der Requests, die das System pro Sekunde abschließt."),
    ("Kapasitas maksimum", "Maximum capacity", "Maximale Kapazität",
     "Throughput tertinggi yang masih memenuhi batas error dan latency yang ditetapkan.",
     "The highest throughput that still meets the set error and latency limits.",
     "Höchster Durchsatz, der die festgelegten Fehler- und Latenzgrenzen noch einhält."),
    ("Latency", "Latency", "Latenz",
     "Waktu sejak request seharusnya dikirim sampai jawaban lengkap diterima, dalam milidetik (ms).",
     "Time from when a request was due to be sent until the full answer arrived, in milliseconds (ms).",
     "Zeit vom geplanten Senden eines Requests bis zum Eingang der vollständigen Antwort, in Millisekunden (ms)."),
    ("Persentil (p50, p90, p95, p99)", "Percentile (p50, p90, p95, p99)", "Perzentil (p50, p90, p95, p99)",
     "Nilai latency yang tidak dilampaui oleh persentase request tertentu. p95 = 500 ms berarti 95% request selesai "
     "dalam 500 ms atau kurang; p50 adalah median. Persentil lebih jujur daripada rata-rata karena tidak "
     "menyembunyikan request yang lambat.",
     "The latency that a given share of requests does not exceed. p95 = 500 ms means 95% of requests finished within "
     "500 ms; p50 is the median. Percentiles are more honest than the mean because they do not hide slow requests.",
     "Latenz, die ein bestimmter Anteil der Requests nicht überschreitet. p95 = 500 ms bedeutet, 95 % der Requests "
     "waren in höchstens 500 ms fertig; p50 ist der Median. Perzentile verbergen langsame Requests nicht."),
    ("Tingkat error", "Error rate", "Fehlerrate",
     "Persentase request yang dijawab 5xx, timeout, atau koneksinya ditolak. Jawaban 4xx tidak dihitung sebagai "
     "error sistem.",
     "Share of requests answered with 5xx, timed out or refused. 4xx answers do not count as system errors.",
     "Anteil der Requests mit 5xx, Timeout oder abgewiesener Verbindung. 4xx-Antworten zählen nicht als Systemfehler."),
    ("Timeout", "Timeout", "Timeout",
     "Request yang tidak mendapat jawaban dalam batas waktu yang ditetapkan, atau koneksinya gagal.",
     "A request that got no answer within the set time limit, or whose connection failed.",
     "Ein Request ohne Antwort innerhalb der Frist oder mit fehlgeschlagener Verbindung."),
    ("HTTP 429 / rate limiting", "HTTP 429 / rate limiting", "HTTP 429 / Rate Limiting",
     "Pembatasan jumlah request per sumber. Jawaban 429 berarti pembatas laju menolak request, sehingga yang terukur "
     "adalah batas pembatas itu, bukan kapasitas aplikasi.",
     "Limiting the number of requests per source. A 429 answer means the rate limiter refused the request, so what is "
     "measured is the limiter, not the capacity of the application.",
     "Begrenzung der Requests je Quelle. 429 bedeutet, dass der Rate Limiter ablehnte; gemessen wird dann der "
     "Limiter, nicht die Kapazität der Anwendung."),
    ("Allowlist", "Allowlist", "Allowlist",
     "Daftar alamat sumber yang dikecualikan dari rate limiter. Dalam uji kapasitas hanya berisi alamat generator "
     "beban, hanya selama jendela uji yang disepakati, lalu dikosongkan kembali.",
     "List of source addresses exempt from the rate limiter. In a capacity test it holds only the load generator "
     "address, only during the agreed window, and is emptied again afterwards.",
     "Liste von Quelladressen, die vom Rate Limiter ausgenommen sind. Im Kapazitätstest enthält sie nur die Adresse "
     "des Lastgenerators, nur im vereinbarten Zeitfenster, und wird danach wieder geleert."),
    ("Apdex", "Apdex", "Apdex",
     "Indeks kepuasan pengguna 0 sampai 1 berdasarkan ambang T: request <= T dianggap puas, <= 4T ditoleransi "
     "(dihitung setengah), di atasnya tidak puas. Peringkat: >= 0,94 sangat baik, >= 0,85 baik, >= 0,70 cukup, "
     ">= 0,50 buruk, di bawahnya tidak dapat diterima.",
     "User satisfaction index from 0 to 1 based on a threshold T: requests <= T are satisfied, <= 4T tolerated "
     "(count half), slower ones frustrated. Ratings: >= 0.94 excellent, >= 0.85 good, >= 0.70 fair, >= 0.50 poor, "
     "below that unacceptable.",
     "Zufriedenheitsindex von 0 bis 1 mit Schwelle T: Requests <= T zufrieden, <= 4T toleriert (halb gezählt), "
     "langsamere frustriert. Bewertung: >= 0,94 ausgezeichnet, >= 0,85 gut, >= 0,70 befriedigend, >= 0,50 schlecht, "
     "darunter inakzeptabel."),
    ("Model beban terbuka (open model)", "Open workload model", "Offenes Lastmodell",
     "Request datang pada laju tetap tanpa menunggu jawaban sebelumnya, seperti pengguna internet yang datang "
     "terus-menerus. Model ini menunjukkan antrean saat sistem melambat.",
     "Requests arrive at a fixed rate without waiting for earlier answers, like internet users who keep arriving. "
     "The model shows queueing when the system slows down.",
     "Requests treffen mit fester Rate ein, ohne auf frühere Antworten zu warten, wie stetig ankommende "
     "Internetnutzer. Das Modell zeigt Warteschlangen bei Verlangsamung."),
    ("Model beban tertutup (closed model)", "Closed workload model", "Geschlossenes Lastmodell",
     "Sejumlah pengguna tetap yang masing-masing menunggu jawaban (dan jeda berpikir) sebelum mengirim request "
     "berikutnya.",
     "A fixed number of users who each wait for the answer (and a think time) before sending the next request.",
     "Eine feste Zahl von Nutzern, die jeweils auf die Antwort (und eine Denkzeit) warten, bevor sie erneut senden."),
    ("Coordinated omission", "Coordinated omission", "Coordinated Omission",
     "Kesalahan pengukuran ketika alat uji ikut melambat bersama server sehingga request yang seharusnya tertunda "
     "tidak tercatat lambat. Modul ini menghindarinya dengan mengukur latency dari waktu mulai yang dijadwalkan.",
     "A measurement error where the test tool slows down together with the server, so requests that should have "
     "waited are not recorded as slow. This module avoids it by measuring latency from the scheduled start.",
     "Messfehler, bei dem das Testwerkzeug mit dem Server langsamer wird und verzögerte Requests nicht als langsam "
     "erfasst. Dieses Modul misst ab dem geplanten Start und vermeidet ihn."),
    ("Tahap (stage) dan ramp", "Stage and ramp", "Stufe und Rampe",
     "Ramp adalah kenaikan beban bertahap; tiap tahap mempertahankan satu tingkat beban selama durasi tertentu.",
     "The ramp raises the load step by step; each stage holds one load level for a set duration.",
     "Die Rampe steigert die Last schrittweise; jede Stufe hält ein Lastniveau für eine feste Dauer."),
    ("Pemanasan dan jendela terukur", "Warm-up and measured window", "Aufwärmphase und Messfenster",
     "Pemanasan adalah beban awal yang tidak diukur agar cache dan pool koneksi siap. Detik pertama tiap tahap juga "
     "tidak diukur; sisanya adalah jendela terukur.",
     "The warm-up is an unmeasured initial load so caches and connection pools are ready. The first seconds of each "
     "stage are not measured either; the rest is the measured window.",
     "Die Aufwärmphase ist eine ungemessene Anfangslast, damit Caches und Pools bereit sind. Auch die ersten Sekunden "
     "jeder Stufe werden nicht gemessen; der Rest ist das Messfenster."),
    ("Titik tekuk (knee)", "Knee point", "Knickpunkt",
     "Beban saat latency mulai naik tajam (di sini: p95 melewati dua kali nilai tahap pertama). Di atas titik ini "
     "antrean terbentuk.",
     "The load where latency starts to rise sharply (here: p95 passes twice the first stage). Queues form above it.",
     "Last, ab der die Latenz stark steigt (hier: p95 über dem Doppelten der ersten Stufe). Darüber bilden sich "
     "Warteschlangen."),
    ("Saturasi (jenuh)", "Saturation", "Sättigung",
     "Kondisi ketika menambah beban tidak lagi menambah throughput karena satu sumber daya (CPU, koneksi database, "
     "I/O) sudah penuh.",
     "The state where more load no longer adds throughput because one resource (CPU, database connections, I/O) is full.",
     "Zustand, in dem mehr Last keinen Durchsatz mehr bringt, weil eine Ressource (CPU, DB-Verbindungen, I/O) voll ist."),
    ("Bottleneck", "Bottleneck", "Engpass",
     "Komponen atau sumber daya yang paling dulu jenuh dan membatasi kapasitas seluruh sistem.",
     "The component or resource that saturates first and limits the capacity of the whole system.",
     "Die Komponente oder Ressource, die zuerst sättigt und die Kapazität des Gesamtsystems begrenzt."),
    ("Headroom", "Headroom", "Reserve (Headroom)",
     "Ruang cadangan antara beban yang direncanakan atau target dan kapasitas maksimum.",
     "The spare room between the planned or target load and the maximum capacity.",
     "Reserve zwischen geplanter Last bzw. Ziel und maximaler Kapazität."),
    ("Batas beban operasional", "Operating ceiling", "Betriebliche Lastgrenze",
     "Beban yang disarankan untuk operasi sehari-hari, umumnya sekitar 70% dari kapasitas maksimum, agar tersisa "
     "ruang untuk lonjakan.",
     "The load recommended for daily operation, commonly about 70% of the maximum capacity, to leave room for spikes.",
     "Für den Betrieb empfohlene Last, üblich etwa 70 % der maximalen Kapazität, als Reserve für Spitzen."),
    ("Koefisien variasi (CV)", "Coefficient of variation (CV)", "Variationskoeffizient (VK)",
     "Simpangan baku dibagi rata-rata dari hasil pengulangan. Nilai kecil (di sini <= 10%) berarti hasil dapat diulang.",
     "Standard deviation divided by the mean of the repeated runs. A small value (here <= 10%) means a repeatable result.",
     "Standardabweichung geteilt durch den Mittelwert der Wiederholungen. Kleine Werte (hier <= 10 %) bedeuten "
     "wiederholbare Ergebnisse."),
    ("Uji ketahanan (soak test)", "Soak test", "Dauertest (Soak)",
     "Beban tetap di bawah kapasitas yang dipertahankan lama untuk menemukan resource leak dan degradasi "
     "bertahap.",
     "A constant load below capacity held for a long time to find resource leaks and gradual degradation.",
     "Konstante Last unterhalb der Kapazität über längere Zeit, um Ressourcenlecks und schleichende Verschlechterung "
     "zu finden."),
    ("Uji lonjakan (spike test)", "Spike test", "Spitzentest (Spike)",
     "Kenaikan beban mendadak di atas kapasitas lalu kembali normal, untuk mengukur dampak dan waktu pemulihan.",
     "A sudden jump of load above capacity and back, to measure the impact and the recovery time.",
     "Plötzlicher Lastsprung über die Kapazität und zurück, um Auswirkung und Erholungszeit zu messen."),
    ("Pemulihan (recovery)", "Recovery", "Erholung",
     "Kemampuan layanan kembali menjawab normal setelah beban berlebih berhenti, tanpa intervensi manual.",
     "The ability of the service to answer normally again after excess load stops, without manual intervention.",
     "Fähigkeit des Dienstes, nach Ende der Überlast ohne manuellen Eingriff wieder normal zu antworten."),
    ("Generator beban", "Load generator", "Lastgenerator",
     "Mesin dan perangkat lunak yang mengirim request uji. Generator yang kurang kuat atau terletak jauh dapat "
     "menjadi bottleneck sendiri.",
     "The machine and software that send the test requests. A weak or distant generator can become the bottleneck "
     "itself.",
     "Maschine und Software, die die Test-Requests senden. Ein schwacher oder entfernter Generator kann selbst zum "
     "Engpass werden."),
    ("Topologi pengujian", "Test topology", "Testtopologie",
     "Letak generator beban terhadap sistem: di host yang sama, mesin terpisah di jaringan yang sama, atau jarak jauh "
     "lewat VPN atau internet.",
     "Where the load generator sits relative to the system: same host, a separate machine in the same network, or "
     "remote through a VPN or the internet.",
     "Lage des Lastgenerators zum System: derselbe Host, separate Maschine im selben Netz oder entfernt über VPN oder "
     "Internet."),
    ("Hukum Little", "Little's law", "Little'sches Gesetz",
     "L = λ x W: jumlah request yang sedang berjalan sama dengan throughput dikali latency rata-rata. Dipakai untuk "
     "memeriksa apakah generator beban benar-benar memberi beban sebesar yang dikonfigurasi.",
     "L = λ x W: requests in flight equal throughput times mean latency. Used to check that the load generator really "
     "applied the configured load.",
     "L = λ x W: gleichzeitige Requests gleich Durchsatz mal mittlere Latenz. Prüft, ob der Lastgenerator die "
     "konfigurierte Last tatsächlich erzeugte."),
    ("Kriteria penerimaan", "Acceptance criteria", "Abnahmekriterien",
     "Batas yang disepakati sebelum pengujian (target throughput, batas p95, batas error) untuk menilai lulus atau "
     "tidak; biasanya diturunkan dari kebutuhan non-fungsional (NFR) atau SLA/SLO.",
     "Limits agreed before the test (throughput target, p95 limit, error limit) to judge pass or fail; usually derived "
     "from non-functional requirements (NFR) or an SLA/SLO.",
     "Vor dem Test vereinbarte Grenzen (Durchsatzziel, p95- und Fehlergrenze) zur Bewertung; meist aus "
     "nichtfunktionalen Anforderungen (NFR) oder SLA/SLO abgeleitet."),
    ("SLA / SLO / NFR", "SLA / SLO / NFR", "SLA / SLO / NFR",
     "SLA: perjanjian tingkat layanan dengan pengguna atau pelanggan. SLO: sasaran internal yang terukur, misalnya "
     "p95 < 1 detik. NFR: kebutuhan non-fungsional sistem seperti kinerja dan ketersediaan.",
     "SLA: service level agreement with users or customers. SLO: a measurable internal objective, for example "
     "p95 < 1 second. NFR: non-functional requirements such as performance and availability.",
     "SLA: Service-Level-Vereinbarung mit Nutzern oder Kunden. SLO: messbares internes Ziel, etwa p95 < 1 Sekunde. "
     "NFR: nichtfunktionale Anforderungen wie Leistung und Verfügbarkeit."),
    ("Uji verifikasi dan garis dasar (baseline)", "Verification and baseline test", "Verifikations- und Basistest",
     "Uji verifikasi menilai hasil terhadap kriteria yang disepakati. Uji garis dasar mengukur kapasitas tanpa "
     "kriteria, sebagai pembanding untuk pengujian berikutnya.",
     "A verification test judges the result against agreed criteria. A baseline test measures the capacity without "
     "criteria, as a reference for later tests.",
     "Ein Verifikationstest bewertet gegen vereinbarte Kriterien. Ein Basistest misst die Kapazität ohne Kriterien "
     "als Referenz für spätere Tests."),
    ("Denial of Service (DoS)", "Denial of Service (DoS)", "Denial of Service (DoS)",
     "Gangguan ketersediaan akibat beban berlebih. Uji kapasitas adalah DoS terkontrol, sehingga wajib memiliki "
     "persetujuan tertulis, jendela waktu, dan batas beban yang disepakati.",
     "An availability outage caused by excess load. A capacity test is a controlled DoS, so it needs written "
     "approval, a time window and an agreed load ceiling.",
     "Verfügbarkeitsausfall durch Überlast. Ein Kapazitätstest ist ein kontrollierter DoS und braucht schriftliche "
     "Freigabe, ein Zeitfenster und eine vereinbarte Lastobergrenze."),
)


# Chart file suffixes; the file is <stem>-<suffix>, where the stem is the capacity report's file name
# without extension, so every report version keeps its own charts (see report_files.py).
CHART_FILES = {"rps": "throughput.svg", "lat": "latency.svg", "err": "error.svg",
               "cls": "responses.svg", "apdex": "apdex.svg", "conf": "confirmation.svg",
               "soak": "soak.svg", "spike": "spike.svg", "res": "resources.svg",
               "lim": "rate-limiter.svg"}
DEFAULT_CHART_STEM = "capacity"


def chart_file(key, stem=DEFAULT_CHART_STEM):
    return f"{stem}-{CHART_FILES[key]}"
CHART_TEXT = {"rps": ("c_rps", "c_rps_d"), "lat": ("c_lat", "c_lat_d"), "err": ("c_err", "c_err_d"),
              "cls": ("c_cls", "c_cls_d"), "apdex": ("c_apdex", "c_apdex_d"), "conf": ("c_conf", "c_conf_d"),
              "soak": ("c_soak", "c_soak_d"), "spike": ("c_spike", "c_spike_d"), "res": ("c_res", "c_res_d"),
              "lim": ("c_lim", "c_lim_d")}
LANG_INDEX = {"id": 0, "en": 1, "de": 2}
SERIES_COLORS = ("blue", "orange", "green", "red", "purple", "sky")


def tx(key, **values):
    text = TXT[key][LANG_INDEX.get(i18n.language(), 0)]
    return text.format(**values) if values else text


def num(v):
    return CH.fmt_number(float(v)) if isinstance(v, (int, float)) else str(v)


def load_capacity(d: Path):
    """The load.json data when the capacity test ran and produced stages; otherwise None."""
    path = Path(d) / "load.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if data.get("stages") and data.get("capacity") else None


def apdex_rating(score):
    for limit, key in ((0.94, "ap_excellent"), (0.85, "ap_good"), (0.70, "ap_fair"), (0.50, "ap_poor")):
        if score >= limit:
            return tx(key)
    return tx("ap_unacceptable")


def is_open(data):
    return data["capacity"].get("model", "open") == "open"


def unit(data):
    return tx("u_rps") if is_open(data) else tx("u_users")


def level_text(data, level):
    return f"{num(level)} {unit(data)}"


def unconfirmed(cap):
    """The confirmation ran and every attempt broke the limits. An older output without the verdict is judged from
    its recorded runs against the recorded limits (medians), the same rule the load module applies now."""
    conf = cap.get("confirmed")
    if not conf:
        return False
    if conf.get("ok") is not None:
        return conf["ok"] is False
    runs, p = conf.get("runs") or [], cap.get("parameters") or {}
    if not runs or "max_error_rate" not in p or "max_p95_ms" not in p:
        return False
    return (statistics.median(r["error_rate"] for r in runs) > p["max_error_rate"]
            or statistics.median(r["p95"] for r in runs) > p["max_p95_ms"])


def capacity_value(cap):
    if unconfirmed(cap):
        return None
    if cap.get("capacity_rps") is not None:
        return cap["capacity_rps"]
    return cap["best"]["rps"] if cap.get("best") else None


def resource_keys(stages):
    keys = []
    for s in stages:
        for k in (s.get("resources") or {}):
            if k not in keys:
                keys.append(k)
    return keys


def acceptance_verdict(cap):
    """True, False, None when no criterion was set or measurable, or "partial" when every judged criterion is met
    but some could not be judged."""
    rows = cap.get("acceptance") or []
    judged = [a["ok"] for a in rows if a.get("ok") is not None]
    if not judged:
        return None
    if all(judged) and len(judged) < len(rows):
        return "partial"
    return all(judged)


def topology_text(cap):
    key = f"topo_{cap.get('topology', 'unrecorded')}"
    return tx(key) if key in TXT else str(cap.get("topology"))


def recovery_text(cap):
    value = cap.get("recovered", True)
    return tx("not_measured") if value is None else tx("recovered") if value else tx("not_recovered")


def _stable(cap):
    conf = cap.get("confirmed")
    return conf is not None and conf["cv"] <= cap["parameters"].get("stable_cv", 0.10)


def _soak_ok(cap):
    soak = cap.get("soak")
    return soak is not None and soak["drift"] <= soak["max_drift"] and \
        soak["error_rate"] <= cap["parameters"].get("max_error_rate", 0.01)


def runs_of(data):
    """Runs per rate limiter condition; an older output without `runs` is one run under its own condition."""
    runs = data.get("runs")
    if isinstance(runs, dict) and runs:
        return runs
    cap = data["capacity"]
    return {cap.get("condition", "without-allowlist"): {"stages": data["stages"], "capacity": cap,
                                                        "stop_reason": cap.get("stop_reason")}}


def primary_condition(data):
    return data.get("primary") or data["capacity"].get("condition", "without-allowlist")


def condition_text(condition):
    return tx("cond_with") if condition == "with-allowlist" else tx("cond_without")


def limiter_state(run):
    """Rate limiter behavior of one run; derived from the stop reason for an older output."""
    cap = run["capacity"]
    state = cap.get("rate_limit")
    if state is None:
        stages = run.get("stages") or []
        state = {"engaged": cap.get("stop_reason") == "limited", "healthy": True, "first_limited": None,
                 "max_error_rate": max((s["error_rate"] for s in stages), default=0.0), "expected": False}
    return state


def limiter_ok(state):
    """True (holds, healthy), False (finding) or None (no limiter expected, or the run never exercised it)."""
    if state["engaged"]:
        return bool(state["healthy"])
    if untested(state):
        return None
    return False if state.get("expected") else None


def untested(state):
    """The load that reached the target never went above the limit, or the generator fell behind: no verdict."""
    return bool(not state["engaged"] and not overrun(state) and state.get("exercised") is False)


PROBE_WHY = {"model": "rlp_why_model", "limit": "rlp_why_limit", "cap": "rlp_why_cap", "endpoints": "rlp_why_endpoints"}


def probe_line(data, state):
    """Verdict of the rate limiter phase with its measured values."""
    p = state["probe"]
    line = tx("rlp_head", level=level_text(data, p["level"]), mult=num(p["multiplier"]), limit=num(p["limit_rps"]),
              s=num(p["seconds"]), sent=num(p["sent_rps"]), lim=f"{p['limited_rate'] * 100:.1f}",
              err=f"{p['error_rate'] * 100:.1f}")
    if state["engaged"]:
        verdict = tx("rlp_held" if state["healthy"] else "rlp_unhealthy")
    elif overrun(state):
        verdict = tx("rlp_overrun")
    elif untested(state):
        verdict = tx("rlp_untested")
    else:
        verdict = tx("rlp_none_expected" if state.get("expected") else "rlp_none")
    line += " " + verdict
    cap = state.get("capacity_rps")
    if cap and not state["healthy"] and p["limit_rps"] > cap:
        line += " " + tx("rlp_above", limit=num(p["limit_rps"]), cap=num(cap))
    return line


def limiter_line(data, run):
    state = limiter_state(run)
    if state.get("phase") == "probe":
        return probe_line(data, state)
    first = state.get("first_limited")
    err = f"{state['max_error_rate'] * 100:.1f}"
    stages = run.get("stages") or []
    top = level_text(data, stages[-1]["level"]) if stages else "-"
    if state["engaged"]:
        n = first["request"] if first else "?"
        level = level_text(data, first["level"]) if first else top
        line = tx("rl_ok" if state["healthy"] else "rl_unhealthy", n=n, level=level, err=err)
    elif overrun(state):
        line = tx("rl_overrun", n=first["request"], level=level_text(data, first["level"]), err=err)
    elif untested(state):
        sent = num(state.get("peak_sent_rps") or 0)
        line = (tx("rl_untested_client", sent=sent) if state.get("generator_bound") else
                tx("rl_untested", sent=sent, limit=num(state.get("limit_rps") or 0)))
    else:
        line = tx("rl_absent_expected" if state.get("expected") else "rl_absent", level=top)
    if state.get("expected_requests"):
        line += " " + tx("rl_expected", n=state["expected_requests"], w=num(state.get("window_seconds") or 1))
    if state.get("probe_skipped"):
        why = PROBE_WHY.get(state["probe_skipped"])
        line += " " + tx("rlp_skipped", why=tx(why) if why else state["probe_skipped"])
    return line


def probe_table(data):
    """Measured values of the rate limiter phase (rows of label and value), empty when it did not run."""
    run = runs_of(data).get("without-allowlist")
    state = limiter_state(run) if run else {}
    if state.get("phase") != "probe":
        return []
    p = state["probe"]
    first = p.get("first_limited")
    classes = p.get("classes") or {}
    mix = ", ".join(f"{k} {v}" for k, v in classes.items() if v) or "-"
    cap = state.get("capacity_rps")
    return [
        (tx("rlp_eps"), ", ".join(p.get("endpoint_names") or [])),
        (tx("rlp_offered"), f"{level_text(data, p['level'])} ({num(p['multiplier'])} x {num(p['limit_rps'])})"),
        (tx("rlp_sent"), f"{num(p['sent_rps'])} RPS"),
        (tx("rlp_done"), f"{num(p['rps'])} RPS ({p['requests']} request, {num(p['seconds'])} s)"),
        (tx("rlp_429"), f"{p['limited_rate'] * 100:.1f}%"),
        (tx("rlp_err"), f"{p['error_rate'] * 100:.1f}%"),
        (tx("rlp_p95"), f"{num(p['p50'])} / {num(p['p95'])} ms"),
        (tx("rlp_classes"), mix),
        (tx("rlp_first"), tx("first429", n=first["request"], level=level_text(data, first["level"])) if first
         else tx("rlp_none_429")),
        (tx("rlp_limit"), f"{num(p['limit_rps'])} RPS / " + (f"{num(cap)} RPS" if cap else tx("c_unmeasured"))),
    ]


def overrun(state):
    """The limiter answered some HTTP 429, but the service failed before limiting became dominant."""
    return bool(not state["engaged"] and state.get("first_limited") and not state.get("healthy", True))


def limiter_short(run):
    state = limiter_state(run)
    if state["engaged"] and not state["healthy"] and state.get("phase") == "probe":
        # Triggered, yet the service failed: say so with the values instead of "holds, unhealthy".
        p, cap = state["probe"], state.get("capacity_rps")
        values = {"lim": f"{p['limited_rate'] * 100:.1f}", "err": f"{p['error_rate'] * 100:.1f}"}
        if cap and p["limit_rps"] > cap:
            return tx("v_triggered_above", limit=num(p["limit_rps"]), cap=num(cap), **values)
        return tx("v_triggered_unhealthy", **values)
    if state["engaged"]:
        return tx("v_held") if state["healthy"] else tx("v_unhealthy")
    if overrun(state):
        return tx("v_overrun")
    if untested(state):
        return tx("v_untested")
    return tx("v_absent") if state.get("expected") else tx("v_not_triggered")


# ── charts ──────────────────────────────────────────────────────────────────
def build_charts(data):
    """SVG charts keyed like CHART_FILES; optional phases only when they ran."""
    stages, cap = data["stages"], data["capacity"]
    params = cap["parameters"]
    labels = [num(s["level"]) for s in stages]
    best = None if unconfirmed(cap) else cap.get("best")
    best_index = next((i for i, s in enumerate(stages) if best and s["level"] == best["level"]), None)
    markers = []
    if best_index is not None:
        markers.append({"index": best_index, "label": tx("l_max"), "color": CH.PALETTE["green"]})
    if cap["stop_reason"] != "cap" and len(stages) > 1 and best_index != len(stages) - 1:
        markers.append({"index": len(stages) - 1, "label": tx("l_stop"), "color": CH.PALETTE["red"]})
    x = tx("x_rps") if is_open(data) else tx("x_users")
    out = {}
    series = [{"name": tx("l_done"), "values": [s["rps"] for s in stages], "color": CH.PALETTE["blue"]}]
    if is_open(data):
        series.insert(0, {"name": tx("l_offered"), "values": [s["offered_rps"] or 0 for s in stages],
                          "color": CH.PALETTE["grey"]})
    out["rps"] = CH.line_chart(tx("c_rps"), tx("c_rps_d"), labels, series, x, tx("y_rps"), markers=markers)
    out["lat"] = CH.line_chart(
        tx("c_lat"), tx("c_lat_d"), labels,
        [{"name": "p50", "values": [s["p50"] for s in stages], "color": CH.PALETTE["green"]},
         {"name": "p95", "values": [s["p95"] for s in stages], "color": CH.PALETTE["orange"]},
         {"name": "p99", "values": [s["p99"] for s in stages], "color": CH.PALETTE["red"]}],
        x, tx("y_ms"), hlines=[{"value": params["max_p95_ms"], "label": tx("l_p95limit"), "color": CH.PALETTE["grey"]}],
        markers=markers)
    err = [round(s["error_rate"] * 100, 2) for s in stages]
    lim = [round(s["limited_rate"] * 100, 2) for s in stages]
    out["err"] = CH.stacked_bar_chart(
        tx("c_err"), tx("c_err_d"), labels,
        [{"name": tx("l_error"), "values": err, "color": CH.PALETTE["red"]},
         {"name": tx("l_limited"), "values": lim, "color": CH.PALETTE["orange"]}],
        x, tx("y_pct"), ymax=max(10.0, CH.nice_ceiling(max(err + lim + [params["max_error_rate"] * 100]) * 1.2)),
        hlines=[{"value": params["max_error_rate"] * 100, "label": tx("l_errlimit"), "color": CH.PALETTE["grey"]}])
    total = [max(1, s["requests"]) for s in stages]

    def share(key):
        return [round(100.0 * s["classes"][key] / t, 2) for s, t in zip(stages, total)]

    ok = [round(100.0 * (s["classes"]["2xx"] + s["classes"]["3xx"]) / t, 2) for s, t in zip(stages, total)]
    out["cls"] = CH.stacked_bar_chart(
        tx("c_cls"), tx("c_cls_d"), labels,
        [{"name": tx("l_ok"), "values": ok, "color": CH.PALETTE["green"]},
         {"name": tx("l_4xx"), "values": share("4xx"), "color": CH.PALETTE["sky"]},
         {"name": tx("l_limited"), "values": share("429"), "color": CH.PALETTE["orange"]},
         {"name": "5xx", "values": share("5xx"), "color": CH.PALETTE["red"]},
         {"name": tx("l_timeout"), "values": share("timeout"), "color": CH.PALETTE["purple"]}],
        x, tx("y_pct"), ymax=100.0)
    bands = [{"low": 0.94, "high": 1.0, "color": CH.PALETTE["green"], "label": tx("ap_excellent")},
             {"low": 0.85, "high": 0.94, "color": CH.PALETTE["sky"], "label": tx("ap_good")},
             {"low": 0.70, "high": 0.85, "color": CH.PALETTE["orange"], "label": tx("ap_fair")},
             {"low": 0.50, "high": 0.70, "color": CH.PALETTE["red"], "label": tx("ap_poor")},
             {"low": 0.0, "high": 0.50, "color": CH.PALETTE["grey"], "label": tx("ap_unacceptable")}]
    out["apdex"] = CH.line_chart(
        tx("c_apdex"), tx("c_apdex_d"), labels,
        [{"name": "Apdex", "values": [s["apdex"] for s in stages], "color": CH.PALETTE["blue"]}],
        x, tx("y_apdex"), ymax=1.0, bands=bands, yfmt=lambda v: f"{v:.2f}")
    conf = cap.get("confirmed")
    if conf:
        out["conf"] = CH.bar_chart(tx("c_conf"), tx("c_conf_d"), [str(i) for i in range(1, len(conf["runs"]) + 1)],
                                   [r["rps"] for r in conf["runs"]], tx("x_run"), tx("y_rps"))
    soak = cap.get("soak")
    if soak and soak.get("windows"):
        out["soak"] = CH.line_chart(
            tx("c_soak"), tx("c_soak_d"), [num(w["end"]) for w in soak["windows"]],
            [{"name": "p95", "values": [w["p95"] for w in soak["windows"]], "color": CH.PALETTE["orange"]}],
            tx("x_time"), tx("y_ms"))
    spike = cap.get("spike")
    if spike:
        before, after = spike.get("before", []), spike.get("after", [])
        start_peak = before[-1]["end"] if before else 0.0
        end_peak = start_peak + float(cap["parameters"].get("spike", {}).get("seconds", 0) or 0)
        times = [w["end"] for w in before] + [end_peak] + [end_peak + w["end"] for w in after]
        windows = before + [{"p95": spike["peak"]["p95"]}] + after
        peak_index = len(before)
        out["spike"] = CH.line_chart(
            tx("c_spike"), tx("c_spike_d"), [num(t) for t in times],
            [{"name": "p95", "values": [w["p95"] for w in windows], "color": CH.PALETTE["orange"]}],
            tx("x_time"), tx("y_ms"),
            hlines=[{"value": spike["baseline_p95"], "label": tx("l_baseline"), "color": CH.PALETTE["grey"]}],
            markers=[{"index": peak_index, "label": tx("l_spike"), "color": CH.PALETTE["red"]}])
    keys = resource_keys(stages)
    if keys:
        units = {k: next((s["resources"][k].get("unit", "") for s in stages if k in (s.get("resources") or {})), "")
                 for k in keys}
        res_series = [{"name": f"{k} ({units[k]})" if units[k] else k,
                       "values": [(s.get("resources") or {}).get(k, {}).get("mean", 0) for s in stages],
                       "color": CH.PALETTE[SERIES_COLORS[i % len(SERIES_COLORS)]]} for i, k in enumerate(keys)]
        all_pct = all(units[k] == "%" for k in keys)
        out["res"] = CH.line_chart(tx("c_res"), tx("c_res_d"), labels, res_series, x,
                                   "%" if all_pct else tx("value"), ymax=100.0 if all_pct else None, markers=markers)
    without = runs_of(data).get("without-allowlist")
    if without and primary_condition(data) != "without-allowlist" and without.get("stages"):
        st = without["stages"]
        tot = [max(1, s["requests"]) for s in st]
        out["lim"] = CH.stacked_bar_chart(
            tx("c_lim"), tx("c_lim_d"), [num(s["level"]) for s in st],
            [{"name": tx("l_ok"), "values": [round(100.0 * (s["classes"]["2xx"] + s["classes"]["3xx"] + s["classes"]["4xx"])
                                                   / t, 2) for s, t in zip(st, tot)], "color": CH.PALETTE["green"]},
             {"name": tx("l_limited"), "values": [round(100.0 * s["classes"]["429"] / t, 2) for s, t in zip(st, tot)],
              "color": CH.PALETTE["orange"]},
             {"name": "5xx", "values": [round(100.0 * s["classes"]["5xx"] / t, 2) for s, t in zip(st, tot)],
              "color": CH.PALETTE["red"]},
             {"name": tx("l_timeout"), "values": [round(100.0 * s["classes"]["timeout"] / t, 2)
                                                  for s, t in zip(st, tot)], "color": CH.PALETTE["purple"]}],
            x, tx("y_pct"), ymax=100.0)
    return out


def write_chart_files(d: Path, charts, stem=DEFAULT_CHART_STEM):
    for key, svg in charts.items():
        (Path(d) / chart_file(key, stem)).write_text(svg, encoding="utf-8")


# ── content ─────────────────────────────────────────────────────────────────
def reason_text(reason):
    return tx(f"reason_{reason}") if f"reason_{reason}" in TXT else str(reason)


def stop_stage(data):
    """The ramp stage that ended the ramp: the highest load outside the refinement, or None."""
    ramp = [s for s in data.get("stages") or [] if not s.get("refine")]
    return max(ramp, key=lambda s: s["level"]) if ramp else None


def stop_detail(data):
    """Why the ramp stopped, with the value that crossed the limit and the load it happened at."""
    cap = data["capacity"]
    reason, stage = cap["stop_reason"], stop_stage(data)
    p = cap.get("parameters") or {}
    text = reason_text(reason)
    if not stage:
        return text
    level = level_text(data, stage["level"])
    if reason == "errors":
        return tx("stop_errors", reason=text, v=f"{stage['error_rate'] * 100:.1f}", level=level,
                  limit=num(p.get("max_error_rate", 0.01) * 100))
    if reason == "latency":
        return tx("stop_latency", reason=text, v=num(stage["p95"]), level=level, limit=num(p.get("max_p95_ms", 0)))
    if reason == "behind":
        return tx("stop_behind", reason=text, v=num(stage["rps"]), level=level)
    if reason == "limited":
        return tx("stop_limited", reason=text, v=f"{stage['limited_rate'] * 100:.1f}", level=level)
    if reason in ("cap", "agreed_cap", "plateau"):
        return tx("stop_level", reason=text, level=level)
    return text


def at_capacity(cap, data=None):
    """Latency, errors and Apdex at the maximum capacity, from the same source as the capacity figure: the medians of
    the confirmation runs when they ran, else the best ramp stage. Returns (values, source text) or (None, "");
    None as well when the confirmation broke the limits, since there is no confirmed capacity then."""
    conf, best = cap.get("confirmed"), cap.get("best")
    if unconfirmed(cap):
        return None, ""
    runs = (conf or {}).get("runs") or []
    if runs and all(k in r for r in runs for k in ("p95", "p99", "error_rate", "apdex")):
        med = statistics.median
        values = {"p95": med(r["p95"] for r in runs), "p99": med(r["p99"] for r in runs),
                  "error_rate": med(r["error_rate"] for r in runs), "apdex": med(r["apdex"] for r in runs)}
        stepped = len(conf.get("attempts") or []) > 1 and data is not None and conf.get("level") is not None
        return values, (tx("src_conf_level", n=len(runs), level=level_text(data, conf["level"])) if stepped
                        else tx("src_conf", n=len(runs)))
    if best:
        return {k: best[k] for k in ("p95", "p99", "error_rate", "apdex")}, tx("src_ramp")
    return None, ""


def executive_lines(data):
    cap = data["capacity"]
    best = cap.get("best")
    value = capacity_value(cap)
    conf = cap.get("confirmed")
    if unconfirmed(cap):
        # An older output has no attempts: its only attempt was at the best stage.
        attempts = conf.get("attempts") or [{
            "level": best["level"] if best else None, "median_p95": conf["median_p95"],
            "median_error_rate": statistics.median(r["error_rate"] for r in conf["runs"])}]
        last = attempts[-1]
        levels = ", ".join(level_text(data, a["level"]) for a in attempts if a.get("level") is not None)
        lines = [tx("exec_unconfirmed", levels=levels or "-", err=f"{last['median_error_rate'] * 100:.1f}",
                    p95=num(last["median_p95"]), reason=stop_detail(data))]
    elif best and value is not None:
        at, src = at_capacity(cap, data)
        lines = [tx("exec_cap", cap=num(value), level=level_text(data, best["level"]), p95=num(at["p95"]),
                    err=f"{at['error_rate'] * 100:.1f}", src=src, reason=stop_detail(data))]
    else:
        lines = [tx("exec_none", reason=stop_detail(data))]
    verdict = acceptance_verdict(cap)
    lines.append(tx("exec_info") if verdict is None else tx("exec_partial") if verdict == "partial"
                 else tx("exec_pass") if verdict else tx("exec_fail"))
    without = runs_of(data).get("without-allowlist")
    if without:
        lines.append(limiter_line(data, without))
    return lines


def summary_rows(data):
    cap = data["capacity"]
    best = cap.get("best")
    value = capacity_value(cap)
    conf, soak, spike = cap.get("confirmed"), cap.get("soak"), cap.get("spike")
    verdict = acceptance_verdict(cap)
    p = cap.get("parameters") or {}
    # Every empty cell says why: nothing passed, a limiter answered, the phase was off, or there was no capacity.
    missing = (tx("n_unconfirmed") if unconfirmed(cap) else
               tx("n_limited") if cap.get("stop_reason") == "limited" else tx("n_unmeasured"))

    def skipped(enabled):
        if not enabled:
            return tx("n_off")
        return tx("n_no_cap") if value is None else tx("not_run")

    one_stage = len(data.get("stages") or []) < 2
    at, src = at_capacity(cap, data)
    gap = missing if unconfirmed(cap) else tx("c_unmeasured")
    rows = [
        (tx("m_cap"), f"{num(value)} RPS" if value is not None else missing),
        (tx("m_level"), level_text(data, best["level"]) if best and value is not None else
         missing if unconfirmed(cap) else tx("c_unmeasured")),
        (tx("m_p95"), f"{num(at['p95'])} / {num(at['p99'])} ms{src}" if at else gap),
        (tx("m_err"), f"{at['error_rate'] * 100:.2f}%{src}" if at else gap),
        (tx("m_apdex"), f"{at['apdex']:.2f} ({apdex_rating(at['apdex'])}){src}" if at else gap),
        (tx("m_stable"), f"{conf['cv'] * 100:.1f}% ({tx('stable') if _stable(cap) else tx('unstable')})"
         if conf else skipped(int(p.get("confirm_runs", 1) or 0) > 0)),
        (tx("m_stop"), stop_detail(data)),
        (tx("m_knee"), level_text(data, cap["knee_level"]) if cap.get("knee_level") else
         tx("n_one_stage") if one_stage else tx("none")),
        (tx("m_rec"), f"{num(cap['recommended_rps'])} RPS" if cap.get("recommended_rps") and not unconfirmed(cap)
         else tx("n_no_rec")),
        (tx("m_acc"), tx("not_set") if verdict is None else tx("partly_met") if verdict == "partial"
         else tx("met") if verdict else tx("not_met")),
        (tx("m_soak"), skipped((p.get("soak") or {}).get("enabled", True)) if not soak else
         tx("stable") if _soak_ok(cap) else tx("degraded")),
        (tx("m_spike"), skipped((p.get("spike") or {}).get("enabled", True)) if not spike else
         tx("not_recovered") if spike["recovery_seconds"] is None
         else tx("recovered_in", s=num(spike["recovery_seconds"]))),
        (tx("m_recov"), recovery_text(cap)),
        (tx("m_limiter"), limiter_short(runs_of(data)["without-allowlist"])
         if "without-allowlist" in runs_of(data) else tx("not_run")),
    ]
    return rows


def scope_rows(data):
    cap = data["capacity"]
    plan = cap.get("plan") or {}
    p = cap["parameters"]
    probe_ran = any((r["capacity"].get("rate_limit") or {}).get("phase") == "probe" for r in runs_of(data).values())
    extra = ((tx("s_type_confirm") if cap.get("confirmed") else "") + (tx("s_type_soak") if cap.get("soak") else "")
             + (tx("s_type_spike") if cap.get("spike") else "") + (tx("s_type_probe") if probe_ran else ""))
    auth = " ; ".join(str(plan[k]) for k in ("approval", "window") if plan.get(k)) or tx("s_auth_missing")
    scope_in = plan.get("scope") or ", ".join(f"{e['method']} {e['path']}" for e in p["endpoints"])
    unit_text = tx("u_rps") if is_open(data) else tx("u_users")
    configured = p["max_rps"] if is_open(data) else p["max_concurrency"]
    ceiling = (f"{num(cap['agreed_max_load'])} {unit_text}" if cap.get("agreed_max_load") is not None
               else tx("ceiling_none", cap=f"{num(configured)} {unit_text}"))
    return [
        (tx("s_obj"), plan.get("objective") or tx("s_obj_default")),
        (tx("s_engagement"), tx("eng_verification") if cap.get("engagement") == "verification" else tx("eng_baseline")),
        (tx("s_type"), tx("s_type_base", extra=extra)),
        (tx("s_in"), scope_in),
        (tx("s_out"), plan.get("out_of_scope") or tx("s_out_default")),
        (tx("s_ceiling"), ceiling),
        (tx("s_topology"), topology_text(cap)),
        (tx("s_ratelimit"), ratelimit_scope(data)),
        (tx("s_auth"), auth),
    ]


def ratelimit_scope(data):
    runs = runs_of(data)
    text = tx("s_rl_runs", runs=", ".join(condition_text(c) for c in ("with-allowlist", "without-allowlist") if c in runs),
              primary=condition_text(primary_condition(data)))
    note = ((runs.get("with-allowlist") or {}).get("capacity", {}).get("rate_limit") or {}).get("note")
    return f"{text}. {tx('rl_note', note=note)}" if note else text


def approach_lines(data):
    p = data["capacity"]["parameters"]
    first = tx("ap_open") if is_open(data) else tx("ap_closed", think=num(p.get("think_time_ms", 0)))
    steps = tx("ap_steps", warm=num(p.get("warmup_seconds", 0)), step=num(p["step_seconds"]),
               settle=num(p.get("settle_seconds", 0)), growth=num(p["growth"]), err=num(p["max_error_rate"] * 100),
               p95=num(p["max_p95_ms"]))
    runs = int(p.get("confirm_runs", 0) or 0)
    steps += (tx("ap_confirm", runs=runs, conf=num(p.get("confirm_seconds", 0))) if runs > 0 else tx("ap_no_confirm"))
    return [first, steps]


def probe_parameter(rl):
    """Configured rate limiter phase: multiplier, limit and duration, or why it is off."""
    probe = rl.get("probe") or {}
    if not probe.get("enabled"):
        return tx("p_probe_off")
    window = float(rl.get("window_seconds") or 1)
    limit = float(rl["expected_requests"]) / window if rl.get("expected_requests") else None
    if limit is None:
        return tx("rlp_why_limit")
    return tx("p_probe_on", mult=num(probe.get("multiplier", 1.5)), limit=num(limit), s=num(probe.get("seconds", 30)))


def parameter_rows(data):
    cap = data["capacity"]
    p, env, plan = cap["parameters"], cap["environment"], cap.get("plan") or {}
    mix = ", ".join(f"{e['method']} {e['path']} (x{e['weight']})" for e in p["endpoints"])
    if is_open(data):
        start, top = f"{num(p['start_rps'])} {tx('u_rps')}", f"{num(p['max_rps'])} {tx('u_rps')}"
    else:
        start, top = f"{p['start_concurrency']} {tx('u_users')}", f"{p['max_concurrency']} {tx('u_users')}"
    monitors = ", ".join(f"{m['name']}: {', '.join(m['metrics'])}" for m in cap.get("monitor_sources") or []) or "-"
    return [
        (tx("e_target"), env["target"]), (tx("e_system"), plan.get("system") or tx("unrecorded")),
        (tx("e_location"), plan.get("generator_location") or tx("unrecorded")),
        (tx("e_cpu"), env["client_cpu_count"]), (tx("e_platform"), env["client_platform"]),
        (tx("e_python"), env["python"]), (tx("e_time"), f"{env['started']} - {env['finished']}"),
        (tx("e_duration"), env["duration_seconds"]),
        (tx("p_model"), tx("p_open") if is_open(data) else tx("p_closed")),
        (tx("p_engine"), tx("p_engine_async") if p.get("engine") == "async" and is_open(data) else
         tx("p_engine_threads")),
        (tx("p_workers"), p.get("max_workers") if is_open(data) else "-"),
        (tx("p_start"), start), (tx("p_cap"), top), (tx("p_growth"), p["growth"]),
        (tx("p_refine"), p.get("refine_steps", 0)),
        (tx("p_step"), f"{num(p['step_seconds'])} / {num(p.get('settle_seconds', 0))}"),
        (tx("p_warm"), num(p.get("warmup_seconds", 0))), (tx("p_err"), f"{p['max_error_rate'] * 100:g}%"),
        (tx("p_p95"), p["max_p95_ms"]), (tx("p_plateau"), f"{p['plateau_gain'] * 100:g}%"),
        (tx("p_apdex"), p["apdex_t_ms"]), (tx("p_timeout"), p["request_timeout"]),
        (tx("p_confirm"), f"{p.get('confirm_runs', 0)} x {num(p.get('confirm_seconds', 0))}"),
        *([(tx("p_probe"), probe_parameter(p["rate_limit"]))] if p.get("rate_limit") else []),
        (tx("p_mix"), mix), (tx("p_monitor"), monitors),
    ]


def acceptance_table(data):
    names = {"capacity": "c_capacity", "p95": "c_p95", "error": "c_error"}
    header = [tx("h_crit"), tx("h_limit"), tx("h_measured"), tx("h_verdict")]
    rows = []
    for a in data["capacity"].get("acceptance") or []:
        pct = a["criterion"] == "error"
        fmt = (lambda v: f"{v * 100:.2f}%") if pct else num
        verdict = tx("not_measurable") if a["ok"] is None else tx("met") if a["ok"] else tx("not_met")
        rows.append([tx(names[a["criterion"]]), fmt(a["limit"]), "-" if a["value"] is None else fmt(a["value"]), verdict])
    return header, rows


def acceptance_notes(data):
    cap = data["capacity"]
    target = next((a["limit"] for a in cap.get("acceptance") or [] if a["criterion"] == "capacity"), None)
    notes = []
    acc = (cap.get("parameters") or {}).get("acceptance") or {}
    if acc.get("derived") and target is not None:
        notes.append(tx("acc_derived", users=num(acc["concurrent_users"]), interval=num(acc["request_interval_seconds"]),
                        headroom=num(acc["headroom"]), target=num(target)))
    if cap.get("headroom") is not None and target is not None:
        notes.append(tx("acc_headroom", ratio=num(cap["headroom"]), target=num(target)))
    return notes


def proposed_table(data):
    cap = data["capacity"]
    prop = cap.get("proposed_acceptance")
    header = [tx("h_crit"), tx("h_proposed"), tx("h_basis")]
    if not prop:
        return header, []
    return header, [
        [tx("c_capacity"), num(prop["target_rps"]), tx("b_target", share=round(cap.get("safe_load_share", 0.7) * 100))],
        [tx("c_p95"), num(prop["p95_ms"]), tx("b_p95")],
        [tx("c_error"), f"{prop['error_rate'] * 100:.0f}%", tx("b_error")],
    ]


def stage_table(data):
    """(header, rows) of the per stage table; the best stage is marked with an asterisk."""
    cap = data["capacity"]
    best = None if unconfirmed(cap) else cap.get("best")
    header = [tx("h_stage"), tx("h_load"), tx("h_req"), "RPS", "mean", "p50", "p90", "p95", "p99", "max",
              tx("h_err"), tx("h_lim"), "Apdex"]
    rows = []
    for i, s in enumerate(data["stages"], 1):
        mark = ("+" if s.get("refine") else "") + ("*" if best and s["level"] == best["level"] else "")
        rows.append([f"{i}{mark}", num(s["level"]), s["requests"], s["rps"], num(s["mean"]), num(s["p50"]),
                     num(s["p90"]), num(s["p95"]), num(s["p99"]), num(s["max"]),
                     f"{s['error_rate'] * 100:.1f}", f"{s['limited_rate'] * 100:.1f}", f"{s['apdex']:.2f}"])
    return header, rows


def stage_notes(data):
    """Legend under the stage table; the refinement mark is explained only when such a stage exists."""
    cap = data.get("capacity") or {}
    best = None if unconfirmed(cap) else cap.get("best")
    notes = tx("stage_note" if best or data.get("capacity") is None else "stage_note_plain")
    if any(s.get("refine") for s in data["stages"]):
        notes += " " + tx("stage_refine_note")
    return notes


def confirm_table(data):
    conf = data["capacity"].get("confirmed")
    header = [tx("h_run"), "RPS", "p50", "p95", "p99", tx("h_err")]
    rows = [[i, r["rps"], num(r["p50"]), num(r["p95"]), num(r["p99"]), f"{r['error_rate'] * 100:.2f}"]
            for i, r in enumerate(conf["runs"] if conf else [], 1)]
    return header, rows


def confirm_lines(data):
    cap = data["capacity"]
    conf = cap.get("confirmed")
    if not conf:
        p = cap.get("parameters")
        if p is None:
            return [tx("conf_none")]   # older output without parameters
        if int(p.get("confirm_runs", 1) or 0) <= 0:
            return [tx("conf_off")]
        return [tx("conf_no_cap") if capacity_value(cap) is None else tx("conf_none")]
    attempts = conf.get("attempts") or []
    values = dict(runs=len(conf["runs"]), median=num(conf["median_rps"]), low=num(conf["min_rps"]),
                  high=num(conf["max_rps"]), cv=f"{conf['cv'] * 100:.1f}",
                  verdict=tx("stable") if _stable(cap) else tx("unstable"),
                  limit=num(cap["parameters"].get("stable_cv", 0.10) * 100))
    # After a step down the repeats shown are those of the last attempt, not of the best ramp stage.
    lines = [tx("conf_text_level", level=level_text(data, conf["level"]), **values)
             if len(attempts) > 1 and conf.get("level") is not None else tx("conf_text", **values)]
    if attempts:
        lines.append(tx("conf_stepdown", n=int(cap["parameters"].get("confirm_retries", 2))))
        lines += [tx("conf_attempt", i=i, level=level_text(data, a["level"]), rps=num(a["median_rps"]),
                     p95=num(a["median_p95"]), err=f"{a['median_error_rate'] * 100:.1f}",
                     verdict=tx("conf_pass") if a["ok"] else tx("conf_fail")) for i, a in enumerate(attempts, 1)]
    if unconfirmed(cap):
        lines.append(tx("conf_unconfirmed"))
    return lines


def endurance_lines(data):
    cap = data["capacity"]
    soak, spike = cap.get("soak"), cap.get("spike")
    lines = []
    if soak:
        lines.append(tx("soak_text", level=level_text(data, soak["level"]), seconds=num(soak["seconds"]),
                        drift=f"{soak['drift'] * 100:+.0f}", limit=num(soak["max_drift"] * 100),
                        err=f"{soak['error_rate'] * 100:.1f}",
                        verdict=tx("stable") if _soak_ok(cap) else tx("degraded")))
    else:
        lines.append(_phase_skipped(cap, "soak"))
    if spike:
        rec = spike["recovery_seconds"]
        lines.append(tx("spike_text", base=num(spike["baseline_level"]), bp95=num(spike["baseline_p95"]),
                        peak=num(spike["peak_level"]), pp95=num(spike["peak"]["p95"]),
                        perr=f"{spike['peak']['error_rate'] * 100:.1f}",
                        verdict=tx("not_recovered") if rec is None else tx("recovered_in", s=num(rec))))
    else:
        lines.append(_phase_skipped(cap, "spike"))
    return lines


def _phase_skipped(cap, phase):
    """Why the soak or spike phase did not run: disabled, closed model, or no capacity to derive its load from."""
    p = cap.get("parameters")
    if p is None:
        return tx(f"{phase}_none")   # older output without parameters
    if not (p.get(phase) or {}).get("enabled", True):
        return tx(f"{phase}_off")
    if phase == "spike" and cap.get("model") not in (None, "open"):
        return tx("spike_closed")
    return tx(f"{phase}_no_cap") if capacity_value(cap) is None else tx(f"{phase}_none")


def resource_table(data):
    stages = data["stages"]
    keys = resource_keys(stages)
    if not keys:
        return None, []
    header = [tx("h_stage"), tx("h_load")] + [f"{k} mean / max" for k in keys]
    rows = []
    for i, s in enumerate(stages, 1):
        res = s.get("resources") or {}
        cells = [f"{num(res[k]['mean'])} / {num(res[k]['max'])} {res[k].get('unit', '')}".strip() if k in res else "-"
                 for k in keys]
        rows.append([i, num(s["level"])] + cells)
    return header, rows


def endpoint_stage(data):
    """The stage the endpoint table shows: the maximum capacity, else the highest load measured."""
    best = data["capacity"].get("best")
    if best:
        return best
    stages = data.get("stages") or []
    return max(stages, key=lambda s: s["level"]) if stages else None


def endpoint_note(data):
    """Why the endpoint table does not show the maximum capacity, or None when it does."""
    if data["capacity"].get("best"):
        return None
    stage = endpoint_stage(data)
    return tx("ep_none") if stage is None else tx("ep_highest", level=level_text(data, stage["level"]))


def endpoint_table(data):
    stage = endpoint_stage(data)
    header = [tx("h_endpoint"), tx("h_req"), "RPS", "p50", "p95", tx("h_err")]
    rows = [[e["name"], e["requests"], e["rps"], num(e["p50"]), num(e["p95"]), f"{e['error_rate'] * 100:.1f}"]
            for e in ((stage or {}).get("endpoints") or [])]
    return header, rows


def ratelimit_lines(data):
    runs = runs_of(data)
    lines = [tx("rl_intro", primary=condition_text(primary_condition(data)))]
    if "without-allowlist" in runs:
        lines.append(limiter_line(data, runs["without-allowlist"]))
    else:
        lines.append(tx("rl_without_none"))
    if "with-allowlist" not in runs:
        lines.append(tx("rl_with_none"))
    elif runs["with-allowlist"].get("stop_reason") == "limited":
        lines.append(tx("rl_with_limited"))
    return lines


def ratelimit_table(data):
    header = [tx("h_condition"), tx("h_stop"), tx("h_cap"), tx("h_sent"), tx("h_first429"), tx("h_maxerr"),
              tx("h_recovery")]
    rows = []
    for condition in ("with-allowlist", "without-allowlist"):
        run = runs_of(data).get(condition)
        if not run:
            continue
        cap, state = run["capacity"], limiter_state(run)
        value = capacity_value(cap)
        first = state.get("first_limited")
        peak = state.get("peak_sent_rps")
        if peak is None:
            peak = max((s.get("sent_rps") for s in run.get("stages") or [] if s.get("sent_rps") is not None),
                       default=None)
        rows.append([condition_text(condition), reason_text(cap.get("stop_reason") or run.get("stop_reason")),
                     num(value) if value is not None else tx("c_unmeasured"),
                     f"{num(peak)} RPS" if peak is not None else tx("c_unrecorded"),
                     tx("first429", n=first["request"], level=level_text(data, first["level"])) if first
                     else tx("c_none429"),
                     f"{state['max_error_rate'] * 100:.1f}%", recovery_text(cap)])
    return header, rows


# The system stopped scaling (not a limiter, cap or abort) while no host resource reached this share: the limit is
# per service (container CPU quota, workers, pools), invisible in host metrics.
SATURATION_REASONS = ("errors", "latency", "behind", "plateau")
HOST_SATURATED_PERCENT = 80.0

STOP_ANALYSIS = {"errors": "a_errors", "latency": "a_latency", "behind": "a_behind", "plateau": "a_plateau",
                 "limited": "a_limited", "cap": "a_cap_reached", "agreed_cap": "a_agreed_cap", "aborted": "a_aborted"}


def analysis_lines(data):
    cap = data["capacity"]
    best = cap.get("best")
    lines = [tx(STOP_ANALYSIS.get(cap["stop_reason"], "a_errors"))]
    if cap.get("knee_level"):
        lines.append(tx("a_knee", knee=level_text(data, cap["knee_level"])))
    if best:
        lines.append(tx("a_apdex", rating=apdex_rating(best["apdex"]), score=f"{best['apdex']:.2f}"))
    last = (data["stages"][-1].get("resources") or {}) if data["stages"] else {}
    if last:
        name, r = max(last.items(), key=lambda kv: kv[1]["mean"] if kv[1].get("unit") == "%" else -1)
        lines.append(tx("a_bottleneck", name=name, mean=num(r["mean"]), max=num(r["max"]), unit=r.get("unit", "")))
        percent = [(k, v) for k, v in last.items() if v.get("unit") == "%"]
        if cap.get("stop_reason") in SATURATION_REASONS and percent:
            top, peak = max(percent, key=lambda kv: kv[1]["max"])
            if peak["max"] < HOST_SATURATED_PERCENT:
                lines.append(tx("a_hidden_limit", name=top, max=num(peak["max"]), unit="%"))
    if cap.get("recovered", True) is not None:
        lines.append(tx("a_recover_ok") if cap.get("recovered", True) else tx("a_recover_bad"))
    return lines


STOP_RECOMMENDATION = {"errors": "r_errors", "latency": "r_latency", "behind": "r_saturation",
                       "plateau": "r_saturation", "limited": "r_limited", "cap": "r_cap", "agreed_cap": "r_agreed",
                       "aborted": "r_aborted"}


def recommendation_lines(data):
    cap = data["capacity"]
    lines = []
    if cap.get("recommended_rps") and not unconfirmed(cap):
        lines.append(tx("r_ceiling", rec=num(cap["recommended_rps"]), share=round(cap["safe_load_share"] * 100)))
    lines.append(tx(STOP_RECOMMENDATION.get(cap["stop_reason"], "r_saturation")))
    if cap.get("engagement") == "baseline":
        lines.append(tx("r_baseline" if cap.get("proposed_acceptance") else "r_baseline_none"))
    if cap.get("topology") in ("same-host", "remote-vpn", "remote-internet", "unrecorded"):
        lines.append(tx("r_topology"))
    if cap.get("client_bound"):
        lines.append(tx("r_client"))
    if unconfirmed(cap):
        lines.append(tx("r_unconfirmed"))
    if cap.get("confirmed") and not _stable(cap):
        lines.append(tx("r_unstable"))
    if cap.get("soak") and not _soak_ok(cap):
        lines.append(tx("r_soak"))
    if cap.get("spike") and cap["spike"]["recovery_seconds"] is None:
        lines.append(tx("r_spike"))
    if cap.get("recovered", True) is False:
        lines.append(tx("r_recover"))
    if not resource_keys(data["stages"]):
        lines.append(tx("r_monitor"))
    runs = runs_of(data)
    if "without-allowlist" in runs and limiter_ok(limiter_state(runs["without-allowlist"])) is False:
        lines.append(tx("r_nolimit"))
    if "with-allowlist" in runs:
        lines.append(tx("r_allowlist_clear"))
        if "without-allowlist" not in runs:
            lines.append(tx("r_run_without"))
    lines.append(tx("r_regress"))
    return lines


def limitation_lines(data):
    cap = data["capacity"]
    lines = [tx("lim_env"), tx("lim_network_local" if cap.get("topology") == "same-host" else "lim_network")]
    if cap.get("topology") == "same-host":
        lines.append(tx("lim_same_host"))
    elif cap.get("topology") in ("remote-vpn", "remote-internet"):
        lines.append(tx("lim_remote", topo=topology_text(cap)))
    if cap.get("client_bound"):
        lines.append(tx("lim_client"))
    if not is_open(data):
        lines.append(tx("lim_closed"))
    lines += [tx("lim_sample"), tx("lim_mix")]
    if not resource_keys(data["stages"]):
        lines.append(tx("lim_monitor"))
    return lines


def reference_lines():
    return list(TXT["ref_list"][LANG_INDEX.get(i18n.language(), 0)])


def glossary_table():
    i = LANG_INDEX.get(i18n.language(), 0)
    return [tx("h_term"), tx("h_definition")], [[g[i], g[3 + i]] for g in GLOSSARY]


def signoff_table(data):
    plan = data["capacity"].get("plan") or {}
    header = [tx("h_role"), tx("h_name"), tx("h_sign"), tx("h_date")]
    rows = [[tx(f"role_{role}"), plan.get(role) or "", "", ""] for role in ("tester", "reviewer", "approver")]
    return header, rows


def chart_keys(charts):
    return [k for k in CHART_FILES if k in charts]


# ── rendering ───────────────────────────────────────────────────────────────
def _md_table(header, rows):
    out = ["| " + " | ".join(str(h) for h in header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c).replace("|", "/").replace("\n", " ") for c in r) + " |" for r in rows]
    return out


def _md_fig(n, key, stem=DEFAULT_CHART_STEM):
    title, desc = CHART_TEXT[key]
    return [f"**{tx('fig')} {n}. {tx(title)}.** {tx(desc)}", "", f"![{tx(title)}]({chart_file(key, stem)})", ""]


def capacity_md(data, number, charts=None, chart_stem=DEFAULT_CHART_STEM):
    """Markdown lines of the section; `number` is the section number in the report and `chart_stem`
    the file name stem of the chart files the figures link to."""
    charts = charts if charts is not None else build_charts(data)
    fig = iter(range(1, 100))
    n = number
    L = [f"## {n}. {tx('title')}", "", tx("intro"), ""]
    L += [f"### {n}.1 {tx('exec')}", ""]
    for line in executive_lines(data):
        L += [line, ""]
    L += _md_table([tx("metric"), tx("value")], summary_rows(data)) + [""]
    L += [f"### {n}.2 {tx('scope')}", ""] + _md_table([tx("param"), tx("value")], scope_rows(data))
    L += ["", f"**{tx('approach')}.** " + " ".join(approach_lines(data)), ""]
    L += [f"### {n}.3 {tx('params')}", ""] + _md_table([tx("param"), tx("value")], parameter_rows(data)) + [""]
    header, rows = acceptance_table(data)
    L += [f"### {n}.4 {tx('acc')}", ""] + (_md_table(header, rows) if rows else [tx("acc_none")]) + [""]
    for line in acceptance_notes(data):
        L += [line, ""]
    header, rows = proposed_table(data)
    if rows:
        L += [tx("acc_proposed"), ""] + _md_table(header, rows) + [""]
    L += [f"### {n}.5 {tx('results')}", ""]
    for key in ("rps", "lat", "err", "cls", "apdex"):
        if key in charts:
            L += _md_fig(next(fig), key, chart_stem)
    header, rows = stage_table(data)
    L += [f"**{tx('stages')}**", ""] + _md_table(header, rows) + ["", stage_notes(data), ""]
    L += [f"### {n}.6 {tx('confirm')}", ""] + confirm_lines(data) + [""]
    header, rows = confirm_table(data)
    if rows:
        L += _md_table(header, rows) + [""]
    if "conf" in charts:
        L += _md_fig(next(fig), "conf", chart_stem)
    L += [f"### {n}.7 {tx('endurance')}", ""] + [f"- {x}" for x in endurance_lines(data)] + [""]
    for key in ("soak", "spike"):
        if key in charts:
            L += _md_fig(next(fig), key, chart_stem)
    L += [f"### {n}.8 {tx('ratelimit')}", ""]
    for line in ratelimit_lines(data):
        L += [line, ""]
    header, rows = ratelimit_table(data)
    if rows:
        L += _md_table(header, rows) + ["", tx("sent_note"), ""]
    probe = probe_table(data)
    if probe:
        L += [f"**{tx('rlp_title')}**", ""] + _md_table([tx("metric"), tx("value")], [list(r) for r in probe]) + [""]
    if "lim" in charts:
        L += _md_fig(next(fig), "lim", chart_stem)
    L += [f"### {n}.9 {tx('resources')}", ""]
    header, rows = resource_table(data)
    if rows:
        L += _md_table(header, rows) + ["", tx("res_note"), ""]
        if "res" in charts:
            L += _md_fig(next(fig), "res", chart_stem)
    else:
        L += [tx("res_none"), ""]
    header, rows = endpoint_table(data)
    note = endpoint_note(data)
    L += [f"### {n}.10 {tx('endpoints')}", ""] + ([note, ""] if note else []) + _md_table(header, rows) + [""]
    L += [f"### {n}.11 {tx('analysis')}", ""] + [f"- {x}" for x in analysis_lines(data)] + [""]
    L += [f"### {n}.12 {tx('recs')}", ""] + [f"{i}. {x}" for i, x in enumerate(recommendation_lines(data), 1)] + [""]
    L += [f"### {n}.13 {tx('limits')}", ""] + [f"- {x}" for x in limitation_lines(data)] + [""]
    L += [f"### {n}.14 {tx('refs')}", ""] + [f"- {x}" for x in reference_lines()] + [""]
    header, rows = glossary_table()
    L += [f"### {n}.15 {tx('glossary')}", "", tx("glossary_intro"), ""] + _md_table(header, rows) + [""]
    header, rows = signoff_table(data)
    L += [f"### {n}.16 {tx('signoff')}", ""] + _md_table(header, rows) + [""]
    return L


CSS = ("<style>.cap-fig{margin:18px 0}.cap-fig figcaption{font-size:13px;color:#444;margin-bottom:6px}"
       ".cap-fig svg{max-width:100%;height:auto;border:1px solid #e3e3e3;border-radius:6px}"
       ".cap-wide{overflow-x:auto}.cap-table td,.cap-table th{white-space:nowrap}"
       ".cap-sign td{height:42px;min-width:120px}</style>")


def _html_table(header, rows, css_class=""):
    e = html.escape
    head = "".join(f"<th>{e(str(h))}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return (f"<div class='cap-wide'><table class='{css_class}'><thead><tr>{head}</tr></thead>"
            f"<tbody>{body}</tbody></table></div>")


def _html_list(items, ordered=False):
    tag = "ol" if ordered else "ul"
    return f"<{tag}>" + "".join(f"<li>{html.escape(x)}</li>" for x in items) + f"</{tag}>"


def capacity_html(data, number, charts):
    """HTML of the section with the charts inlined."""
    e = html.escape
    fig = iter(range(1, 100))
    n = number

    def figure(key):
        title, desc = CHART_TEXT[key]
        return (f"<figure class='cap-fig'><figcaption><b>{e(tx('fig'))} {next(fig)}. {e(tx(title))}.</b> "
                f"{e(tx(desc))}</figcaption>{charts[key]}</figure>")

    parts = [CSS, f"<h2>{n}. {e(tx('title'))}</h2>", f"<div class='note'><p>{e(tx('intro'))}</p></div>",
             f"<h3>{n}.1 {e(tx('exec'))}</h3>"] + [f"<p>{e(x)}</p>" for x in executive_lines(data)]
    parts.append(_html_table([tx("metric"), tx("value")], summary_rows(data)))
    parts += [f"<h3>{n}.2 {e(tx('scope'))}</h3>", _html_table([tx("param"), tx("value")], scope_rows(data)),
              f"<p><b>{e(tx('approach'))}.</b> {e(' '.join(approach_lines(data)))}</p>"]
    parts += [f"<h3>{n}.3 {e(tx('params'))}</h3>", _html_table([tx("param"), tx("value")], parameter_rows(data))]
    header, rows = acceptance_table(data)
    parts += [f"<h3>{n}.4 {e(tx('acc'))}</h3>", _html_table(header, rows) if rows else f"<p>{e(tx('acc_none'))}</p>"]
    parts += [f"<p>{e(x)}</p>" for x in acceptance_notes(data)]
    header, rows = proposed_table(data)
    if rows:
        parts += [f"<p>{e(tx('acc_proposed'))}</p>", _html_table(header, rows)]
    parts.append(f"<h3>{n}.5 {e(tx('results'))}</h3>")
    parts += [figure(k) for k in ("rps", "lat", "err", "cls", "apdex") if k in charts]
    header, rows = stage_table(data)
    parts += [f"<p><b>{e(tx('stages'))}</b></p>", _html_table(header, rows, "cap-table"),
              f"<p><small>{e(stage_notes(data))}</small></p>"]
    parts += [f"<h3>{n}.6 {e(tx('confirm'))}</h3>"] + [f"<p>{e(x)}</p>" for x in confirm_lines(data)]
    header, rows = confirm_table(data)
    if rows:
        parts.append(_html_table(header, rows))
    if "conf" in charts:
        parts.append(figure("conf"))
    parts += [f"<h3>{n}.7 {e(tx('endurance'))}</h3>", _html_list(endurance_lines(data))]
    parts += [figure(k) for k in ("soak", "spike") if k in charts]
    parts += [f"<h3>{n}.8 {e(tx('ratelimit'))}</h3>"] + [f"<p>{e(x)}</p>" for x in ratelimit_lines(data)]
    header, rows = ratelimit_table(data)
    if rows:
        parts += [_html_table(header, rows), f"<p><small>{e(tx('sent_note'))}</small></p>"]
    probe = probe_table(data)
    if probe:
        parts += [f"<p><b>{e(tx('rlp_title'))}</b></p>",
                  _html_table([tx("metric"), tx("value")], [list(r) for r in probe])]
    if "lim" in charts:
        parts.append(figure("lim"))
    parts.append(f"<h3>{n}.9 {e(tx('resources'))}</h3>")
    header, rows = resource_table(data)
    if rows:
        parts += [_html_table(header, rows, "cap-table"), f"<p><small>{e(tx('res_note'))}</small></p>"]
        if "res" in charts:
            parts.append(figure("res"))
    else:
        parts.append(f"<p>{e(tx('res_none'))}</p>")
    header, rows = endpoint_table(data)
    note = endpoint_note(data)
    parts += [f"<h3>{n}.10 {e(tx('endpoints'))}</h3>"] + ([f"<p>{e(note)}</p>"] if note else []) \
        + [_html_table(header, rows)]
    parts += [f"<h3>{n}.11 {e(tx('analysis'))}</h3>", _html_list(analysis_lines(data)),
              f"<h3>{n}.12 {e(tx('recs'))}</h3>", _html_list(recommendation_lines(data), ordered=True),
              f"<h3>{n}.13 {e(tx('limits'))}</h3>", _html_list(limitation_lines(data)),
              f"<h3>{n}.14 {e(tx('refs'))}</h3>", _html_list(reference_lines())]
    header, rows = glossary_table()
    parts += [f"<h3>{n}.15 {e(tx('glossary'))}</h3>", f"<p>{e(tx('glossary_intro'))}</p>", _html_table(header, rows)]
    header, rows = signoff_table(data)
    parts += [f"<h3>{n}.16 {e(tx('signoff'))}</h3>", _html_table(header, rows, "cap-sign")]
    return "\n".join(parts)
