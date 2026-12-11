# Laporan Uji Kapasitas

**Klasifikasi:** RAHASIA / CONFIDENTIAL

| | |
|---|---|
| Dibuat pada | 2026-11-19 (contoh) |
| Operator | Budi Santoso — PT Contoh Aman (audit@contoh.example) |
| Alat | Ronda Sentinel |
| Target | Contoh Aplikasi (demo) (https://dev.contoh.example) |
| Versi dokumen | 1 |

## 1. Laporan Uji Kapasitas

Bagian ini adalah laporan penyelesaian uji kapasitas. Beban dinaikkan bertahap sampai sistem mencapai batasnya, kapasitas maksimum dikonfirmasi dengan pengulangan, lalu hasilnya dibandingkan dengan kriteria penerimaan bila kriteria itu ditetapkan.

### 1.1 Ringkasan Eksekutif

Sistem yang diuji melayani kapasitas maksimum 118.2 RPS pada beban 120 request/detik dengan latency p95 190 ms dan tingkat error 0.0% (median 3 pengulangan konfirmasi). Ramp beban berhenti karena sistem tidak lagi menyelesaikan laju yang ditawarkan: 139 RPS selesai dari 200 request/detik.

Kesimpulan: sebagian kriteria penerimaan tidak terpenuhi; lihat bagian kriteria penerimaan.

Tidak ada HTTP 429 dominan sampai beban 200 request/detik; rate limiter tidak terdeteksi pada jalur yang diuji.

| Indikator | Nilai |
|---|---|
| Kapasitas maksimum (throughput terkonfirmasi) | 118.2 RPS |
| Beban pada kapasitas maksimum | 120 request/detik |
| Latency p95 / p99 pada kapasitas maksimum | 190 / 266 ms (median 3 pengulangan konfirmasi) |
| Tingkat error pada kapasitas maksimum | 0.00% (median 3 pengulangan konfirmasi) |
| Apdex pada kapasitas maksimum | 0.97 (Sangat baik) (median 3 pengulangan konfirmasi) |
| Kestabilan hasil (koefisien variasi) | 0.9% (stabil) |
| Penyebab ramp beban berhenti | sistem tidak lagi menyelesaikan laju yang ditawarkan: 139 RPS selesai dari 200 request/detik |
| Titik tekuk latency (p95 melewati 2 kali nilai dasar) | 80 request/detik |
| Batas beban operasional yang disarankan | 82.7 RPS |
| Kriteria penerimaan | tidak terpenuhi |
| Ketahanan beban berkelanjutan (soak) | stabil |
| Pemulihan setelah lonjakan | pulih dalam 15 detik |
| Pemulihan setelah beban maksimum | pulih normal |
| Rate limiter (allowlist tidak aktif) | tidak menahan |

### 1.2 Tujuan, Ruang Lingkup, dan Pendekatan

| Parameter | Nilai |
|---|---|
| Tujuan | Menentukan kapasitas maksimum portal publik pada staging |
| Jenis keterlibatan | Verifikasi terhadap kriteria penerimaan yang disepakati |
| Jenis pengujian | Uji kapasitas (load ramp sampai batas), konfirmasi kapasitas, uji ketahanan (soak), uji lonjakan (spike) |
| Dalam ruang lingkup | GET /, GET /api/produk, GET /api/produk/1 |
| Di luar ruang lingkup | Endpoint yang tidak tercantum pada campuran endpoint, alur yang membutuhkan interaksi pengguna, dan komponen pihak ketiga di luar kendali pemilik sistem. |
| Batas beban maksimum yang disepakati | 200 request/detik |
| Topologi generator beban | mesin terpisah di jaringan atau data center yang sama (direkomendasikan) |
| Kondisi rate limiter | Dijalankan: allowlist tidak aktif; analisis utama: allowlist tidak aktif |
| Otorisasi dan jendela waktu | SPK/2026/114 (contoh) ; 2026-11-19 22:00-23:00 WIB (contoh) |

**Pendekatan.** Model beban terbuka (open model): request datang pada laju tetap yang tidak bergantung pada kecepatan server, seperti pengguna nyata di internet. Latency diukur dari waktu mulai yang dijadwalkan, sehingga antrean di sisi server tetap terlihat (bebas coordinated omission). Pemanasan 10 detik (tidak diukur); tiap tahap berlangsung 30 detik dengan 5 detik pertama tidak diukur; beban naik 1.5 kali per tahap. Ramp beban berhenti pada batas pertama yang tercapai: error di atas 1%, p95 di atas 3000 ms, sistem tertinggal dari laju yang ditawarkan, throughput mendatar, HTTP 429, atau batas atas beban. Tahap terbaik diulang 3 kali selama 30 detik untuk konfirmasi.

### 1.3 Lingkungan dan Parameter Uji

| Parameter | Nilai |
|---|---|
| Target | https://dev.contoh.example |
| Spesifikasi sistem yang diuji | 2 vCPU, 4 GB RAM, 1 replika aplikasi, database terpisah |
| Lokasi mesin penguji | VM generator di jaringan yang sama, host terpisah |
| CPU mesin penguji | 4 |
| Platform mesin penguji | Linux (contoh) |
| Versi Python | 3.12 |
| Waktu pengujian (UTC) | 2026-11-19T22:05:00+00:00 - 2026-11-19T22:39:00+00:00 |
| Durasi total (detik) | 2040 |
| Model beban | terbuka (laju kedatangan tetap) |
| Beban awal | 5 request/detik |
| Batas atas beban | 500 request/detik |
| Faktor kenaikan per tahap | 1.5 |
| Durasi tahap / tidak diukur di awal (detik) | 30 / 5 |
| Pemanasan (detik) | 10 |
| Batas tingkat error | 1% |
| Batas latency p95 (ms) | 3000 |
| Kenaikan minimum agar tidak dianggap jenuh | 5% |
| Ambang puas Apdex T (ms) | 500 |
| Timeout request (detik) | 15 |
| Pengulangan konfirmasi x durasi (detik) | 3 x 30 |
| Campuran endpoint | GET / (x5), GET /api/produk (x3), GET /api/produk/1 (x2) |
| Metrik server yang dipantau | app-server: cpu, memory |

### 1.4 Kriteria Penerimaan

| Kriteria | Batas | Terukur | Penilaian |
|---|---|---|---|
| Kapasitas minimum (RPS) | 150 | 118.2 | tidak terpenuhi |
| Latency p95 pada beban target (ms) | 500 | 780 | tidak terpenuhi |
| Tingkat error pada beban target | 1.00% | 0.40% | terpenuhi |

Headroom terhadap target: kapasitas terukur 0.8 kali target 150 RPS.

### 1.5 Hasil Ramp Beban

**Gambar 1. Throughput terhadap beban.** Kurva yang mendatar atau menjauh dari laju yang ditawarkan menandai jenuh; titik tertinggi yang masih lolos batas adalah kapasitas maksimum.

![Throughput terhadap beban](kapasitas-throughput.svg)

**Gambar 2. Persentil latency terhadap beban.** Jarak antara p50 dan p99 menunjukkan ketidakmerataan layanan; kenaikan tajam menandai antrean.

![Persentil latency terhadap beban](kapasitas-latency.svg)

**Gambar 3. Tingkat error dan pembatasan 429 per tahap.** Garis putus-putus adalah batas error yang menghentikan pengujian.

![Tingkat error dan pembatasan 429 per tahap](kapasitas-error.svg)

**Gambar 4. Komposisi response per tahap.** Persentase response menurut kelas status HTTP; timeout berarti koneksi gagal atau tidak dijawab.

![Komposisi response per tahap](kapasitas-respons.svg)

**Gambar 5. Indeks Apdex per tahap.** Skor kepuasan pengguna 0 sampai 1; pita menunjukkan peringkat standar Apdex.

![Indeks Apdex per tahap](kapasitas-apdex.svg)

**Tabel hasil per tahap**

| Tahap | Beban | Request | RPS | mean | p50 | p90 | p95 | p99 | max | Error % | 429 % | Apdex |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 10 | 280 | 10.0 | 16.8 | 14.7 | 33.6 | 42 | 58.8 | 92.4 | 0.0 | 0.0 | 0.97 |
| 2 | 20 | 560 | 20.0 | 18 | 15.7 | 36 | 45 | 63 | 99 | 0.0 | 0.0 | 0.97 |
| 3 | 40 | 1114 | 39.8 | 20.8 | 18.2 | 41.6 | 52 | 72.8 | 114.4 | 0.0 | 0.0 | 0.97 |
| 4 | 80 | 2226 | 79.5 | 35.2 | 30.8 | 70.4 | 88 | 123.2 | 193.6 | 0.0 | 0.0 | 0.97 |
| 5* | 120 | 3309 | 118.2 | 76 | 66.5 | 152 | 190 | 266 | 418 | 0.0 | 0.0 | 0.97 |
| 6 | 160 | 3991 | 142.0 | 312 | 273 | 624 | 780 | 1092 | 1716 | 0.4 | 0.0 | 0.55 |
| 7 | 200 | 4024 | 139.0 | 920 | 805 | 1840 | 2300 | 3220 | 5060 | 3.4 | 0.0 | 0.55 |

Tanda * menandai tahap kapasitas maksimum. RPS adalah request yang selesai per detik pada jendela terukur; latency dalam milidetik.

### 1.6 Konfirmasi Kapasitas Maksimum

Beban tahap terbaik diulang 3 kali. Median throughput 118.2 RPS (rentang 116.9 sampai 119.4), koefisien variasi 0.9%: hasil stabil terhadap batas 10%.

| Pengulangan | RPS | p50 | p95 | p99 | Error % |
|---|---|---|---|---|---|
| 1 | 118.2 | 66.5 | 190 | 266 | 0.00 |
| 2 | 116.9 | 69.3 | 198 | 277.2 | 0.00 |
| 3 | 119.4 | 65.1 | 186 | 260.4 | 0.00 |

**Gambar 6. Throughput pada pengulangan konfirmasi.** Batang yang setinggi menunjukkan hasil yang dapat diulang; selisih besar menandai gangguan lingkungan.

![Throughput pada pengulangan konfirmasi](kapasitas-konfirmasi.svg)

### 1.7 Uji Ketahanan dan Lonjakan

- Beban 84 request/detik dipertahankan selama 600 detik. Latency p95 berubah +4% antara seperempat awal dan akhir (batas 50%), error maksimum 0.0%: stabil.
- Beban dasar 40 request/detik (p95 52 ms) dilonjakkan ke 120 request/detik selama lonjakan; p95 260 ms dan error 0.0% saat lonjakan. Setelah lonjakan: pulih dalam 15 detik.

**Gambar 7. Latency p95 selama uji ketahanan.** Kenaikan bertahap pada beban tetap menandai resource leak (memori, koneksi, atau file).

![Latency p95 selama uji ketahanan](kapasitas-soak.svg)

**Gambar 8. Latency p95 sebelum, selama, dan setelah lonjakan.** Garis putus-putus adalah latency dasar; waktu sampai kurva kembali ke garis itu adalah waktu pemulihan.

![Latency p95 sebelum, selama, dan setelah lonjakan](kapasitas-spike.svg)

### 1.8 Kondisi Rate Limiter dan Allowlist

Pengujian dapat dijalankan dalam dua kondisi. Tanpa allowlist, generator beban melewati rate limiter seperti klien biasa; kondisi ini membuktikan rate limiter menahan banjir request dan layanan tetap sehat. Dengan allowlist, alamat generator dikecualikan dari rate limiter selama jendela uji yang disepakati, sehingga kapasitas aplikasi di baliknya terukur. Analisis utama bab ini memakai kondisi allowlist tidak aktif.

Tidak ada HTTP 429 dominan sampai beban 200 request/detik; rate limiter tidak terdeteksi pada jalur yang diuji.

Kondisi allowlist aktif tidak dijalankan; bila rate limiter menahan, kapasitas aplikasi di baliknya belum terukur.

| Kondisi | Alasan berhenti | Kapasitas (RPS) | HTTP 429 pertama | Error 5xx/timeout maks. | Pemulihan |
|---|---|---|---|---|---|
| allowlist tidak aktif | sistem tidak lagi menyelesaikan laju yang ditawarkan | 118.2 | - | 3.4% | pulih normal |

### 1.9 Pemakaian Sumber Daya Server

| Tahap | Beban | cpu mean / max | memory mean / max |
|---|---|---|---|
| 1 | 10 | 12 / 18 % | 38 / 40 % |
| 2 | 20 | 21 / 27 % | 39 / 41 % |
| 3 | 40 | 38 / 44 % | 41 / 43 % |
| 4 | 80 | 62 / 68 % | 43 / 45 % |
| 5 | 120 | 81 / 87 % | 45 / 47 % |
| 6 | 160 | 96 / 100 % | 47 / 49 % |
| 7 | 200 | 99 / 100 % | 48 / 50 % |

Nilai rata-rata dan maksimum selama jendela terukur tiap tahap.

**Gambar 9. Pemakaian sumber daya server terhadap beban.** Sumber daya yang mendekati 100% saat throughput mendatar adalah bottleneck utama.

![Pemakaian sumber daya server terhadap beban](kapasitas-sumber-daya.svg)

### 1.10 Rincian per Endpoint pada Kapasitas Maksimum

| Endpoint | Request | RPS | p50 | p95 | Error % |
|---|---|---|---|---|---|
| Beranda | 1654 | 59.1 | 66.5 | 218.5 | 0.0 |
| Daftar produk | 992 | 35.5 | 66.5 | 199.5 | 0.0 |
| Detail produk | 661 | 23.6 | 66.5 | 190 | 0.0 |

### 1.11 Analisis dan Interpretasi

- Sistem tidak lagi menyelesaikan laju yang ditawarkan: request menumpuk dalam antrean. Ini batas throughput yang sebenarnya pada model terbuka.
- Latency p95 melewati dua kali nilai dasar pada beban 80 request/detik. Di atas titik ini antrean mulai terbentuk, sehingga pengalaman pengguna memburuk sebelum sistem benar-benar gagal.
- Peringkat Apdex pada kapasitas maksimum: Sangat baik (0.97).
- Sumber daya tertinggi pada tahap terakhir: cpu rata-rata 99% (maksimum 100%).
- Setelah beban dihentikan, layanan kembali menjawab normal; tidak ditemukan kerusakan yang bertahan.

### 1.12 Rekomendasi

1. Rencanakan beban operasional di bawah 82.7 RPS (70% dari kapasitas maksimum) agar tersedia ruang cadangan untuk lonjakan, dan pasang alarm pemantauan pada ambang tersebut.
2. Identifikasi sumber daya yang jenuh dengan data pemantauan server, lalu optimalkan atau tambah kapasitasnya (scale up atau scale out).
3. Jadikan hasil ini garis dasar dan ulangi uji kapasitas setelah setiap perubahan arsitektur, dependency besar, atau perubahan infrastruktur.

### 1.13 Risiko, Keterbatasan, dan Deviasi

- Kapasitas hanya berlaku untuk lingkungan yang diuji. Angka dari lingkungan dengan sumber daya lebih kecil daripada produksi tidak dapat dipakai langsung sebagai kapasitas produksi.
- Latency mencakup jaringan antara mesin penguji dan target. Pengujian dari lokasi lain dapat memberi angka berbeda.
- Hasil dipengaruhi cache, kondisi jaringan, dan beban lain pada lingkungan yang sama. Pengulangan konfirmasi mengurangi, tetapi tidak menghilangkan, pengaruh tersebut.
- Hanya endpoint dan campuran yang dikonfigurasi yang diukur; endpoint lain dapat memiliki batas yang berbeda.

### 1.14 Acuan dan Standar

- ISO/IEC 25010:2011, efisiensi kinerja: perilaku waktu, pemanfaatan sumber daya, dan kapasitas
- ISO/IEC 25023:2016, pengukuran kualitas produk
- ISO/IEC/IEEE 29119-3:2021, dokumentasi pengujian (rencana dan laporan penyelesaian uji)
- ISTQB Certified Tester Performance Testing, model beban terbuka dan tertutup serta profil beban
- OWASP API Security Top 10 2023, API4 Unrestricted Resource Consumption
- CWE-400 Uncontrolled Resource Consumption
- NIST SP 800-53 Rev. 5, kontrol SC-5 Denial-of-Service Protection
- Spesifikasi Apdex untuk indeks kepuasan pengguna
- Hukum Little (L = λW) untuk memeriksa keterbatasan generator beban

### 1.15 Daftar Istilah

Istilah teknis yang dipakai pada laporan ini.

| Istilah | Penjelasan |
|---|---|
| Throughput (RPS) | Jumlah request yang diselesaikan sistem per detik (requests per second). |
| Kapasitas maksimum | Throughput tertinggi yang masih memenuhi batas error dan latency yang ditetapkan. |
| Latency | Waktu sejak request seharusnya dikirim sampai jawaban lengkap diterima, dalam milidetik (ms). |
| Persentil (p50, p90, p95, p99) | Nilai latency yang tidak dilampaui oleh persentase request tertentu. p95 = 500 ms berarti 95% request selesai dalam 500 ms atau kurang; p50 adalah median. Persentil lebih jujur daripada rata-rata karena tidak menyembunyikan request yang lambat. |
| Tingkat error | Persentase request yang dijawab 5xx, timeout, atau koneksinya ditolak. Jawaban 4xx tidak dihitung sebagai error sistem. |
| Timeout | Request yang tidak mendapat jawaban dalam batas waktu yang ditetapkan, atau koneksinya gagal. |
| HTTP 429 / rate limiting | Pembatasan jumlah request per sumber. Jawaban 429 berarti pembatas laju menolak request, sehingga yang terukur adalah batas pembatas itu, bukan kapasitas aplikasi. |
| Allowlist | Daftar alamat sumber yang dikecualikan dari rate limiter. Dalam uji kapasitas hanya berisi alamat generator beban, hanya selama jendela uji yang disepakati, lalu dikosongkan kembali. |
| Apdex | Indeks kepuasan pengguna 0 sampai 1 berdasarkan ambang T: request <= T dianggap puas, <= 4T ditoleransi (dihitung setengah), di atasnya tidak puas. Peringkat: >= 0,94 sangat baik, >= 0,85 baik, >= 0,70 cukup, >= 0,50 buruk, di bawahnya tidak dapat diterima. |
| Model beban terbuka (open model) | Request datang pada laju tetap tanpa menunggu jawaban sebelumnya, seperti pengguna internet yang datang terus-menerus. Model ini menunjukkan antrean saat sistem melambat. |
| Model beban tertutup (closed model) | Sejumlah pengguna tetap yang masing-masing menunggu jawaban (dan jeda berpikir) sebelum mengirim request berikutnya. |
| Coordinated omission | Kesalahan pengukuran ketika alat uji ikut melambat bersama server sehingga request yang seharusnya tertunda tidak tercatat lambat. Modul ini menghindarinya dengan mengukur latency dari waktu mulai yang dijadwalkan. |
| Tahap (stage) dan ramp | Ramp adalah kenaikan beban bertahap; tiap tahap mempertahankan satu tingkat beban selama durasi tertentu. |
| Pemanasan dan jendela terukur | Pemanasan adalah beban awal yang tidak diukur agar cache dan pool koneksi siap. Detik pertama tiap tahap juga tidak diukur; sisanya adalah jendela terukur. |
| Titik tekuk (knee) | Beban saat latency mulai naik tajam (di sini: p95 melewati dua kali nilai tahap pertama). Di atas titik ini antrean terbentuk. |
| Saturasi (jenuh) | Kondisi ketika menambah beban tidak lagi menambah throughput karena satu sumber daya (CPU, koneksi database, I/O) sudah penuh. |
| Bottleneck | Komponen atau sumber daya yang paling dulu jenuh dan membatasi kapasitas seluruh sistem. |
| Headroom | Ruang cadangan antara beban yang direncanakan atau target dan kapasitas maksimum. |
| Batas beban operasional | Beban yang disarankan untuk operasi sehari-hari, umumnya sekitar 70% dari kapasitas maksimum, agar tersisa ruang untuk lonjakan. |
| Koefisien variasi (CV) | Simpangan baku dibagi rata-rata dari hasil pengulangan. Nilai kecil (di sini <= 10%) berarti hasil dapat diulang. |
| Uji ketahanan (soak test) | Beban tetap di bawah kapasitas yang dipertahankan lama untuk menemukan resource leak dan degradasi bertahap. |
| Uji lonjakan (spike test) | Kenaikan beban mendadak di atas kapasitas lalu kembali normal, untuk mengukur dampak dan waktu pemulihan. |
| Pemulihan (recovery) | Kemampuan layanan kembali menjawab normal setelah beban berlebih berhenti, tanpa intervensi manual. |
| Generator beban | Mesin dan perangkat lunak yang mengirim request uji. Generator yang kurang kuat atau terletak jauh dapat menjadi bottleneck sendiri. |
| Topologi pengujian | Letak generator beban terhadap sistem: di host yang sama, mesin terpisah di jaringan yang sama, atau jarak jauh lewat VPN atau internet. |
| Hukum Little | L = λ x W: jumlah request yang sedang berjalan sama dengan throughput dikali latency rata-rata. Dipakai untuk memeriksa apakah generator beban benar-benar memberi beban sebesar yang dikonfigurasi. |
| Kriteria penerimaan | Batas yang disepakati sebelum pengujian (target throughput, batas p95, batas error) untuk menilai lulus atau tidak; biasanya diturunkan dari kebutuhan non-fungsional (NFR) atau SLA/SLO. |
| SLA / SLO / NFR | SLA: perjanjian tingkat layanan dengan pengguna atau pelanggan. SLO: sasaran internal yang terukur, misalnya p95 < 1 detik. NFR: kebutuhan non-fungsional sistem seperti kinerja dan ketersediaan. |
| Uji verifikasi dan garis dasar (baseline) | Uji verifikasi menilai hasil terhadap kriteria yang disepakati. Uji garis dasar mengukur kapasitas tanpa kriteria, sebagai pembanding untuk pengujian berikutnya. |
| Denial of Service (DoS) | Gangguan ketersediaan akibat beban berlebih. Uji kapasitas adalah DoS terkontrol, sehingga wajib memiliki persetujuan tertulis, jendela waktu, dan batas beban yang disepakati. |

### 1.16 Pengesahan

| Role | Nama | Tanda tangan | Tanggal |
|---|---|---|---|
| Penguji | Budi Santoso |  |  |
| Peninjau | Sari Wulandari |  |  |
| Pemberi persetujuan (pemilik sistem) | Agus Prasetyo |  |  |

## 2. Technology and Environment

Detected berarti dibaca langsung dari target oleh modul uji. Declared berarti dinyatakan oleh pemilik sistem dan tidak diverifikasi oleh pengujian. Test tools mencatat versi alat yang menghasilkan data laporan ini, agar hasil dapat ditelusuri dan diulang.

| Category | Value | Target | Origin | Source |
|---|---|---|---|---|
| Web server | nginx/1.24.0 | dev.contoh.example | Detected | load |
| Runtime/framework | PHP/8.2.12 | dev.contoh.example | Detected | load |
| TLS protocol | TLSv1.3 (TLS_AES_256_GCM_SHA384) | dev.contoh.example | Detected | load |
| Database | PostgreSQL 16 | - | Declared | targets.yml |
| *Cache* | Redis 7 | - | Declared | targets.yml |
| System specification | 2 vCPU, 4 GB RAM, 1 replika aplikasi, database terpisah | - | Declared | plan.system |

**Test tools**

| Tool | Version | Source |
|---|---|---|
| Ronda Sentinel | 1.0.0 | CITATION.cff |
| Python | 3.12.3 | runtime |

## 3. Temuan Uji Kapasitas

| ID | Alert | Risk | CVSS v3.1 | Confidence | Instance |
|---|---|---|---|---|---|
| SAK-001 | Hasil uji kapasitas tidak memenuhi kriteria penerimaan | 🔵 LOW | 3.7 | High | 2 |

### SAK-001 — 🔵 Hasil uji kapasitas tidak memenuhi kriteria penerimaan

- **Severity:** LOW &nbsp; **CVSS v3.1 (indicative):** 3.7 — CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L
- **Confidence:** High
- **Status:** Open
- **Source/plugin:** load (`load-below-target`)
- **Description:** Hasil uji kapasitas tidak memenuhi kriteria penerimaan yang ditetapkan untuk sistem: kapasitas di bawah target throughput, atau latency p95 maupun tingkat *error* pada beban target melewati batas.
- **Tested instances (2):**

  | # | Tested endpoint | Context | HTTP | Evidence |
  |---|---|---|---|---|
  | 1 | `https://dev.contoh.example` | beban: kriteria penerimaan, kapasitas | - | Nilai terukur 118.2 terhadap batas 150: tidak memenuhi. |
  | 2 | `https://dev.contoh.example` | beban: kriteria penerimaan, latency p95 | - | Nilai terukur 780 terhadap batas 500: tidak memenuhi. |

- **CVE/CWE:** -
- **Impact:** Sistem tidak sanggup melayani beban yang diharapkan, sehingga kinerja menurun atau layanan terganggu pada jam sibuk.
- **Severity justification:** *Likelihood* sedang (beban puncak diperkirakan terjadi) x *Impact* rendah (penurunan kinerja, bukan exposure data).
- **Recommendation & sample fix:**
  - Profilkan titik jenuh (CPU, query database, I/O, pool koneksi) lalu optimalkan bagian yang paling membatasi, mis. indeks database, *cache*, dan query yang berulang.
  - Tambah kapasitas (scale up atau scale out) bila optimasi belum cukup.
  - Ulangi uji kapasitas pada lingkungan yang setara produksi untuk memastikan target tercapai.
- **References:** OWASP API Security Top 10 2023 API4 Unrestricted Resource Consumption; CWE-400; ISO/IEC 25010:2011 efisiensi kinerja (kapasitas)

### Kontrol yang Lolos (PASS: 13)

Pemeriksaan yang diuji dan berperilaku benar (bukan temuan) — bukti cakupan uji.

| Pemeriksaan | Modul | Tested endpoint | HTTP |
|---|---|---|---|
| beban: tahap 1, 10 request/detik | load | `https://dev.contoh.example` | - |
| beban: tahap 2, 20 request/detik | load | `https://dev.contoh.example` | - |
| beban: tahap 3, 40 request/detik | load | `https://dev.contoh.example` | - |
| beban: tahap 4, 80 request/detik | load | `https://dev.contoh.example` | - |
| beban: tahap 5, 120 request/detik | load | `https://dev.contoh.example` | - |
| beban: tahap 6, 160 request/detik | load | `https://dev.contoh.example` | - |
| beban: tahap 7, 200 request/detik | load | `https://dev.contoh.example` | - |
| beban: kapasitas maksimum | load | `https://dev.contoh.example` | - |
| beban: konfirmasi kapasitas | load | `https://dev.contoh.example` | - |
| beban: kriteria penerimaan, tingkat *error* | load | `https://dev.contoh.example` | - |
| beban: ketahanan beban berkelanjutan (soak) | load | `https://dev.contoh.example` | - |
| beban: pemulihan setelah lonjakan | load | `https://dev.contoh.example` | - |
| beban: pemulihan setelah beban maksimum | load | `https://dev.contoh.example` | - |

## 4. Lampiran

**Catatan CVSS.** Skor CVSS bersifat indikatif (pemetaan kualitatif dari OWASP Risk Rating + vektor v3.1 representatif per jenis temuan); skor+vektor final tetap perlu diverifikasi manual per konteks target.
