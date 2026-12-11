# Panduan Uji Kapasitas (modul `load`)

[English](uji-kapasitas.en.md) · [Deutsch](uji-kapasitas.de.md)

Modul `load` menaikkan beban secara bertahap sampai sistem mencapai batasnya, mengonfirmasi kapasitas maksimum dengan pengulangan, lalu menyusun laporan dengan struktur laporan penyelesaian uji (ISO/IEC/IEEE 29119-3). Panduan ini menjelaskan tata cara pelaksanaan yang lazim dipakai konsultan: aturan keterlibatan, letak generator beban, perlakuan dengan atau tanpa kesepakatan kapasitas, persiapan, pelaksanaan, penghentian, dan cara membaca laporan.

## Kapan modul ini dipakai

- Menentukan kapasitas maksimum sistem dan titik saat kinerja mulai menurun (uji garis dasar).
- Memverifikasi bahwa sistem memenuhi kebutuhan non-fungsional (NFR) atau SLA yang disepakati (uji verifikasi).
- Memeriksa ketahanan pada beban berkelanjutan (soak) dan pemulihan setelah lonjakan (spike).
- Membandingkan kapasitas sebelum dan sesudah perubahan arsitektur, *dependency* besar, atau infrastruktur.

Uji kapasitas adalah serangan *Denial of Service* (DoS) terkontrol. Karena itu modul ini tidak termasuk yang dijalankan oleh `audit.py all` maupun pipeline *runner* bawaan, dinonaktifkan di mode *bounty*, dan menolak target selain *loopback* bila `plan.approval` kosong.

## Aturan keterlibatan (*rules of engagement*)

Sebelum pengujian, sepakati secara tertulis dengan pemilik sistem:

| Butir | Isi | Kunci konfigurasi |
|---|---|---|
| Persetujuan | Nomor surat, tiket, atau email persetujuan pemilik sistem | `plan.approval` |
| Jendela waktu | Tanggal dan jam pelaksanaan, sebaiknya di luar jam sibuk | `plan.window` |
| Batas beban | Beban tertinggi yang diizinkan; tidak ada fase yang melewatinya | `plan.max_load` |
| Ruang lingkup | *Endpoint* yang diuji dan yang dikecualikan; hanya *request* baca | `endpoints`, `plan.scope`, `plan.out_of_scope` |
| Kriteria penerimaan | Target *throughput*, batas p95, dan batas *error*, bila ada | `acceptance` |
| Kriteria penghentian | Batas *error* dan *latency* yang menghentikan uji otomatis | `max_error_rate`, `max_p95_ms` |
| Kontak | Penanggung jawab aplikasi, infrastruktur, dan NOC/SOC selama uji | dicatat di laporan pengesahan |
| Peran | Penguji, peninjau, dan pemberi persetujuan | `plan.tester`, `plan.reviewer`, `plan.approver` |

## Topologi: dari mana uji dijalankan

Letak generator beban menentukan apakah angka yang terukur adalah kapasitas sistem atau keterbatasan jalur pengujian.

| Topologi (`plan.topology`) | Penilaian | Kapan dipakai |
|---|---|---|
| `same-network` | **Direkomendasikan** untuk uji formal | Mesin terpisah (VM) di jaringan atau *data center* yang sama dengan sistem, dengan spesifikasi cukup (mis. 4 vCPU atau lebih), yang memukul *entry point* yang sama dengan pengguna (domain dan *reverse proxy*) |
| `remote-internet` | Pelengkap | Mengukur pengalaman pengguna dari luar, termasuk CDN dan WAF; jalankan dengan batas beban yang lebih rendah dan koordinasikan dengan penyedia CDN atau WAF |
| `remote-vpn` | Terbatas | Bila sistem hanya dapat diakses melalui VPN atau *tunnel*; VPN sering menjadi *bottleneck* terlebih dahulu daripada sistem |
| `same-host` | **Tidak direkomendasikan** | Hanya untuk mencoba modul atau mendiagnosis komponen; generator berebut CPU dan memori dengan aplikasi dan melewati jalur jaringan pengguna, sehingga laporan menandai hasilnya bias |

Pola yang lazim: satu putaran formal dari `same-network` untuk kapasitas aplikasi, lalu bila perlu satu putaran dari `remote-internet` dengan beban lebih rendah untuk jalur *end-to-end*. Laptop penguji yang terhubung melalui Wi-Fi, VPN, atau WARP hanya cocok untuk uji coba kecil, karena *uplink* laptop akan jenuh terlebih dahulu. Laporan memeriksa gejala ini (hukum Little dan jeda penjadwalan) dan memberi peringatan bila generator beban kemungkinan menjadi *bottleneck*. Pemeriksaan dilakukan pada tahap yang menentukan hasil, yaitu tahap lolos terbaik dan tahap pertama di atasnya. *Worker* generator yang habis karena server menjawab lambat (laju yang ditawarkan × waktu layanan melebihi jumlah *worker*) tidak dihitung sebagai kelemahan generator, karena itu antrean server yang merambat ke generator.

## Dengan atau tanpa kesepakatan kapasitas

**Ada kesepakatan (uji verifikasi).** Isi `acceptance` dengan jumlah pengguna aktif bersamaan pada jam sibuk (`concurrent_users`); target *throughput* dihitung otomatis sebagai pengguna ÷ `request_interval_seconds` (bawaan 10 detik) × `headroom` (bawaan 1,5), dengan batas p95 bawaan 1000 ms dan batas *error* bawaan 1%. Setiap nilai dapat diganti, atau isi `target_rps` secara langsung. Isi juga, bila pemilik sistem membatasi beban, `plan.max_load`. Laporan menilai setiap kriteria (terpenuhi atau tidak), menghitung *headroom* (kapasitas dibagi target), dan menjadikan kriteria yang tidak terpenuhi sebagai temuan. Bila `plan.max_load` tercapai sebelum sistem jenuh, pengujian berhenti dengan alasan "batas beban yang disepakati tercapai" dan laporan menyatakan kapasitas sebagai "minimal sebesar angka ini", bukan batas sistem. Untuk mengetahui batas sebenarnya, sepakati batas yang lebih tinggi atau uji di *staging* yang setara produksi.

**Tidak ada kesepakatan (uji garis dasar).** Kosongkan `acceptance`. Persetujuan tertulis dan batas pengaman (`max_rps`, atau `plan.max_load` bila ada) tetap wajib, karena uji tanpa batas sama dengan serangan. Hasilnya bersifat informatif, dan laporan menyertakan usulan kriteria penerimaan dari hasil ukur: target sekitar 70% kapasitas, batas p95 1,5 kali nilai terukur pada beban itu, dan batas *error* 1%. Usulan ini dibahas bersama pemilik sistem, lalu dipakai sebagai `acceptance` pada uji verifikasi berikutnya.

## Kondisi *rate limiter* dan *allowlist*

*Rate limiter* menahan banjir *request* dari satu sumber. Karena generator beban adalah satu sumber, kondisi *rate limiter* menentukan apa yang terukur. Modul ini mendukung tiga skenario (`rate_limit.scenario`):

| Skenario | Kondisi | Yang dibuktikan |
|---|---|---|
| `without-allowlist` (bawaan) | Generator melewati *rate limiter* seperti klien biasa | *Rate limiter* menahan dengan HTTP 429 (dicatat *request* ke berapa) dan layanan tetap sehat tanpa lonjakan 5xx atau *timeout* |
| `with-allowlist` | Alamat generator dikecualikan dari *rate limiter* selama jendela uji | Kapasitas aplikasi yang sebenarnya di balik *rate limiter* |
| `both` | `with-allowlist` dahulu, lalu *allowlist* dimatikan dan `without-allowlist` dijalankan | Keduanya, sekaligus bukti bahwa *rate limiter* sudah aktif kembali setelah uji |

Skenario dapat diganti per putaran melalui *environment variable* `SAK_LOAD_SCENARIO`. Putaran satu kondisi digabung dengan putaran kondisi lain terhadap target yang sama, sehingga laporan tetap membandingkan keduanya walau dijalankan terpisah. Isi `expected: true` bila target memang wajib memakai *rate limiter*: *rate limiter* yang tidak pernah menahan menjadi temuan. Tanpa itu, hasilnya hanya informatif. Bila *rate limiter* sudah membalas sebagian HTTP 429 tetapi layanan gagal lebih dulu (5xx atau *timeout* melewati batas sebelum 429 dominan), laporan menyatakannya terpisah: batas *rate limiter* berada di atas kapasitas layanan sehingga tidak melindunginya.

Vonis *rate limiter* hanya diberikan bila *rate limiter* benar-benar diuji. Modul mencatat laju kirim nyata per tahap, yaitu *request* yang benar-benar keluar dari generator, bukan laju yang ditawarkan. Isi `expected_requests` dan `window_seconds` (bawaan 1) dengan batas yang dikonfigurasi di target. Bila laju kirim tertinggi tidak melewati batas itu, atau generator tertinggal dari laju yang ditawarkan, laporan menyatakan *rate limiter* "tidak teruji" dan tidak membuat temuan. Tanpa `expected_requests` dan tanpa `expected: true`, tidak adanya HTTP 429 dilaporkan sebagai "tidak terpicu", bukan bukti bahwa *rate limiter* tidak ada.

Untuk membuktikan *rate limiter*, laju kirim harus melewati batasnya meskipun *backend* di belakangnya sudah lambat. Mesin generator bawaan (`engine: threads`) memakai satu *thread* per *request* yang berjalan dan cepat kehabisan CPU bila ratusan *request* menunggu. Pakai `engine: async` (model *open*), yaitu satu *event loop* asyncio dengan *pool* koneksi *keep-alive*, dengan `max_workers` sebesar laju kali waktu layanan terburuk, mis. 150 *request*/detik × 5 detik = 750. Mesin async tidak membaca *environment variable* *proxy*.

Kapasitas layanan dan *rate limiter* dapat diuji dalam satu run dengan fase uji *rate limiter* (`rate_limit.probe.enabled: true`). Fase ini berjalan setelah ramp, konfirmasi, *soak*, dan *spike* pada kondisi tanpa *allowlist*: satu tahap pada `multiplier` kali batas (`expected_requests` / `window_seconds`, bawaan 1,5 kali) selama `seconds` detik, tetap dalam `plan.max_load`, pada *endpoint* yang dipilih di `endpoints` (kosong berarti seluruh campuran). Vonis *rate limiter* lalu diambil dari fase ini, dan laporan menampilkan nilai terukurnya: beban, laju kirim, HTTP 429, *error*, *latency*, serta perbandingan batas *rate limiter* dengan kapasitas terukur. Bila batas *rate limiter* berada di atas kapasitas dan layanan tetap gagal, laporan menyatakan bahwa *rate limiter* tidak melindungi layanan.

Pada skenario `both`, `allowlist_on` dan `allowlist_off` dijalankan di mesin generator untuk mengubah *allowlist* di target, misalnya *script* yang mengisi variabel *allowlist* aplikasi lalu me-*restart* layanan. Bila keduanya kosong, modul meminta operator mengubahnya secara manual. *Allowlist* selalu dimatikan di akhir, termasuk saat uji dihentikan dengan Ctrl+C.

```
rate_limit:
  scenario: both
  expected: true
  expected_requests: 300
  allowlist_on: "./allowlist.sh on"
  allowlist_off: "./allowlist.sh off"
```

*Allowlist* hanya berisi alamat generator, hanya berlaku selama jendela uji yang disepakati, dan dicatat di `rate_limit.note` agar tampil di laporan. *Rate limiter* untuk *login* dan anti-spam sebaiknya tidak turut dikecualikan.

## Persiapan

1. Dapatkan persetujuan tertulis dan catat referensinya di `plan.approval`.
2. Pilih lingkungan. Utamakan *staging* yang setara produksi. Uji di produksi hanya dengan persetujuan eksplisit, di luar jam sibuk, dan dengan batas beban yang disepakati.
3. Beri tahu NOC/SOC, penyedia *hosting*, serta pengelola WAF atau CDN agar trafik uji tidak dianggap serangan. Untuk mengukur kapasitas aplikasi di balik *rate limiter*, minta pengecualian alamat IP generator di lingkungan uji. Tanpa pengecualian itu, yang terukur adalah *rate limiter*.
4. **Wajib:** pasang [node_exporter](https://github.com/prometheus/node_exporter) di server target (bawaan port 9100), lalu isi `monitor.sources` dengan URL `/metrics`-nya. Tanpa node_exporter, `load` menolak berjalan, karena titik jenuh tidak dapat dikaitkan dengan CPU dan memori dan bagian sumber daya serta analisis *bottleneck* di laporan tidak terisi. Sebelum beban pertama dikirim, modul memeriksa setiap sumber: harus dapat diakses dari mesin generator, menjawab format metrik Prometheus, dan memuat `node_cpu_seconds_total`, `node_memory_MemAvailable_bytes`, serta `node_memory_MemTotal_bytes`. Sumber tanpa daftar `metrics` otomatis memakai set baku (CPU, memori, `node_load1`); metrik tambahan, mis. dari postgres_exporter, harus benar-benar ada di endpoint-nya. Metrik dipungut tanpa *header* autentikasi target; batasi akses port 9100 hanya untuk mesin generator selama jendela uji.
5. Pilih *endpoint* yang hanya membaca data, dengan bobot yang mencerminkan pola akses nyata.
6. Siapkan mesin generator dengan spesifikasi cukup dan pastikan pemakaian CPU-nya tetap di bawah sekitar 70% selama uji.
7. Mulai dari beban rendah (`start_rps`) sebagai *smoke test* sebelum ramp penuh.

```
python audit.py --project my-app init load
```

Perintah di atas menyalin contoh konfigurasi ke `tests/load/load.yml` pada folder project. Lengkapi blok `plan`, `endpoints`, dan `monitor`, serta `acceptance` bila sudah disepakati.

## Menjalankan uji

```
python audit.py --project my-app load
python audit.py --project my-app report
```

Selama berjalan, setiap tahap mencetak beban, RPS, p95, dan tingkat *error*. Urutan fasenya: pemanasan, ramp sampai batas pertama tercapai, penyempurnaan (bila ramp berhenti karena *error*, latency, atau sistem tertinggal, beban di antara tahap terakhir yang lolos dan tahap yang gagal dibagi dua sebanyak `refine_steps` kali, bawaan 2, agar batas kapasitas lebih presisi), konfirmasi kapasitas, soak dan spike (aktif secara bawaan; matikan dengan `enabled: false`), lalu pemeriksaan pemulihan. Contoh keluaran dengan data fiktif: [contoh-laporan-kapasitas.md](contoh-laporan-kapasitas.md) dan [HTML](contoh-laporan-kapasitas-html.html). Hasilnya ditulis ke laporan terpisah, `reports/<prefix>-capacity-report-v<N>.html` dan `.md`, lengkap dengan grafik SVG bernama `<prefix>-capacity-report-v<N>-*.svg`. Laporan pentest (`<prefix>-pentest-report-v<N>.*` dan `<prefix>-pentest-slides-v<N>.html`) tidak memuat hasil uji kapasitas, sehingga kedua laporan dapat diserahkan secara terpisah.

Pentest dan uji kapasitas dapat dijalankan dalam satu perintah, mis. `python audit.py --project my-app all,load`. Modul dijalankan berurutan sesuai daftar, dan `all` tidak pernah menjalankan `load` dengan sendirinya. Letakkan `load` di akhir agar beban uji tidak memengaruhi hasil pentest.

## Menghentikan uji (*abort*)

- Ramp beban berhenti otomatis pada batas pertama yang tercapai: *error*, *latency* p95, sistem tertinggal dari laju yang ditawarkan, *throughput* mendatar, HTTP 429, atau batas beban.
- Tekan Ctrl+C satu kali untuk menghentikan segera. *Request* yang belum berjalan dibatalkan, tahap yang sudah selesai tetap ditulis ke laporan dengan alasan "dihentikan manual", lalu pemulihan layanan diperiksa. Tekan Ctrl+C sekali lagi untuk melewati pemeriksaan pemulihan.
- Hentikan uji segera bila kontak operasional memintanya atau pemantauan menunjukkan dampak di luar ruang lingkup.

## Membaca laporan

Bab uji kapasitas berisi: ringkasan eksekutif, tujuan dan pendekatan (termasuk jenis keterlibatan, batas beban yang disepakati, dan topologi), lingkungan dan parameter, kriteria penerimaan (atau usulannya), hasil ramp dengan grafik, konfirmasi kapasitas, soak dan spike, kondisi *rate limiter* dan *allowlist*, pemakaian sumber daya server, rincian per *endpoint*, analisis, rekomendasi, risiko dan keterbatasan, acuan standar, daftar istilah, serta lembar pengesahan. Daftar istilah menjelaskan setiap istilah teknis yang dipakai, seperti *throughput*, persentil, Apdex, *open model*, *coordinated omission*, *headroom*, soak, dan spike.

Nilai *latency*, *error*, dan Apdex pada kapasitas maksimum diambil dari sumber yang sama dengan angka kapasitas: median pengulangan konfirmasi, atau tahap ramp terbaik bila konfirmasi tidak dijalankan. Laporan menyebutkan sumbernya di samping nilai. Baris penyebab ramp berhenti memuat nilai yang melewati batas, beban saat hal itu terjadi, dan batasnya. Vonis *rate limiter* "terpicu, tetapi layanan gagal" berarti *rate limiter* membalas HTTP 429, tetapi *request* yang diloloskannya masih melebihi kapasitas layanan.

Pengulangan konfirmasi harus memenuhi batas *error* dan *latency* yang sama dengan tahap ramp (`max_error_rate`, `max_p95_ms`, dinilai dari median). Bila tidak, celah antara beban itu dan tahap lolos di bawahnya dibagi dua dengan tahap tunggal sebanyak `refine_steps` kali, lalu tahap lolos tertinggi di bawah beban yang gagal dikonfirmasi ulang, paling banyak `confirm_retries` kali (bawaan 2). Dengan begitu, kapasitas tidak langsung turun jauh ketika jarak antartahap ramp lebar. Sebelum setiap percobaan dan tahap, modul menunggu layanan kembali menjawab normal (`cooldown_seconds`, `recovery_seconds`) agar beban berlebih dari ramp tidak terbawa ke konfirmasi. Bila tidak ada percobaan yang memenuhi batas, laporan menyatakan kapasitas maksimum "tidak terkonfirmasi" dan tidak menghitung batas beban operasional; kriteria kapasitas dinyatakan tidak dapat dinilai.

## Batasan

- Kapasitas hanya berlaku untuk lingkungan, campuran *endpoint*, dan topologi yang diuji.
- Satu generator berbasis Python cocok untuk ratusan *request* per detik. Untuk beban yang jauh lebih besar, gunakan beberapa mesin generator atau *tool* khusus, lalu bandingkan hasilnya.
- Tanpa metrik server, penyebab jenuh hanya disimpulkan dari perilaku eksternal.
