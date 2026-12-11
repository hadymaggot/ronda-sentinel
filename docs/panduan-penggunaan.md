**<img src="https://flagcdn.com/id.svg" width="18" alt="ID"> Indonesia** · [<img src="https://flagcdn.com/gb.svg" width="18" alt="EN"> English](panduan-penggunaan.en.md) · [<img src="https://flagcdn.com/de.svg" width="18" alt="DE"> Deutsch](panduan-penggunaan.de.md)

# Panduan Penggunaan

Panduan langkah demi langkah menjalankan Ronda Sentinel, dari instalasi sampai membaca laporan.
Semua perintah memakai satu entry point, `python audit.py <modul>`, identik di Windows dan Linux.

> Hanya untuk sistem milik sendiri atau sistem yang Anda miliki izin tertulis untuk diuji.
> Pengujian tanpa izin melanggar hukum.

## 1. Prasyarat

| Kebutuhan | Dipakai untuk | Cek |
|---|---|---|
| Python 3.10+ | Semua modul | `python --version` |
| Docker | `deps`, `zap`, `tls` (modul lain tidak memerlukannya) | `docker --version` |
| make (opsional) | Perintah pendek di Linux/macOS | `make --version` |
| Playwright (opsional) | Verifikasi *cache* browser pada `clientleak` | `python -m playwright --version` |

Playwright dipasang dengan `pip install playwright` lalu `python -m playwright install chromium`.

## 2. Instalasi

```
git clone https://github.com/hadymaggot/ronda-sentinel.git
cd ronda-sentinel
pip install -r requirements.txt
```

## 3. Mulai cepat: scan pertama dalam 5 menit

Langkah ini memakai modul `headers` yang pasif, murni Python, dan tidak memerlukan Docker.

1. Buat project.

   ```
   python audit.py --project my-app init
   ```

   Hasil: folder `projects/my-app/` berisi `config/targets.yml` dan `reports/`.

2. Isi `base_url` pada `projects/my-app/config/targets.yml`.

   ```yaml
   base_url: "http://localhost:8080"
   ```

   Hasil: target mengarah ke aplikasi Anda (gunakan dev/staging, bukan production).

3. Jalankan modul `headers`.

   ```
   python audit.py --project my-app headers
   ```

   Hasil: tiap *header* ditandai `ok`, `MISS` (hilang), atau `LEAK` (membocorkan informasi); hasil disimpan di `reports/headers.json`.

4. Susun laporan.

   ```
   python audit.py --project my-app report
   ```

   Hasil: `projects/my-app/reports/my-app-pentest-report-v1.html`. Buka di browser.

## 4. Konfigurasi

Berkas `*.yml` yang asli sudah masuk `.gitignore`, sehingga kredensial tidak ter-commit.

### targets.yml

Field utama (daftar lengkap ada di [config/targets.example.yml](../config/targets.example.yml)):

| Field | Keterangan |
|---|---|
| `base_url` | URL dasar target, mis. `http://localhost:8080` |
| `openapi` | URL atau path spesifikasi OpenAPI (untuk `zap api`) |
| `tls_host` | Host tanpa skema untuk modul `tls` |
| `header_probe_path` | Path untuk modul `headers` (bawaan `/`) |
| `code_path` | Folder repo untuk modul `deps` |
| `docker_network` | Jaringan Docker untuk ZAP dan testssl, wajib bila target `localhost` |
| `snapshot` | Dump dan pemulihan data di sekitar `zap api` dan `zap full` |
| `report` | Penyusun, perusahaan, bahasa laporan (lihat bagian 8) |

### Konfigurasi per modul

Setiap modul pengujian memiliki berkas config sendiri, `tests/<folder>/<nama>.yml`.
Salin dari contohnya dengan `init`, yang tidak menimpa berkas yang sudah ada:

```
python audit.py --project my-app init authz,upload,cors
```

- Tanpa `--project`, salin manual: `tests/<folder>/<nama>.example.yml` menjadi `tests/<folder>/<nama>.yml`.
- Pada `all`, modul tanpa config dilewati. Menjalankan modul langsung tanpa config menghasilkan *error* "belum ada".

### Kredensial: hanya melalui environment variable

Config merujuk kredensial dengan `${NAMA_VARIABEL}`. Nama variabel tertera pada tiap berkas `.example.yml`.
Variabel yang belum diset diganti string kosong tanpa peringatan.

```
export AUTHZ_ADMIN_USER="admin@example.com"
export AUTHZ_ADMIN_PASS="..."
```

```
$env:AUTHZ_ADMIN_USER = "admin@example.com"
$env:AUTHZ_ADMIN_PASS = "..."
```

Baris pertama untuk Linux/macOS, baris kedua untuk Windows PowerShell.
Untuk ZAP di balik *login*, set `ZAP_AUTH_HEADER` berisi `Authorization: Bearer <token>`.

Agar tidak mengetik ulang, `init` menyalin `config/env.example` menjadi `.env` di folder proyek; isi nilainya tanpa tanda kutip. Sebelum menyalin, `init` mencantumkan `.env` di `.gitignore` folder proyek dan, bila folder itu berada di dalam repo git, memeriksanya dengan `git check-ignore`. Bila `.env` ternyata tidak diabaikan (mis. ada aturan negasi atau berkas sudah ter-commit), `init` menampilkan peringatan; perbaiki dulu sebelum mengisi kredensial. Pemeriksaan `.gitignore` yang sama dijalankan setiap kali `audit.py --project` dipakai dan `.env` sudah ada, sehingga proyek lama ikut terlindungi; `.gitignore` yang sudah ada hanya ditambah satu baris `.env`, dan dibuat baru bila belum ada.
`audit.py` tidak membaca `.env` sendiri, jadi muat berkas itu ke sesi terminal sebelum audit:

```
set -a; . projects/<name>/.env; set +a
```

```
Get-Content projects\<name>\.env | ForEach-Object { if ($_ -match '^\s*([^#=\s]+)\s*=\s*(.*)$') { Set-Item "env:$($Matches[1])" $Matches[2] } }
```

### Autentikasi

| Mode | Isi config |
|---|---|
| Bearer/JWT atau *header* kustom | `auth.header` dan `auth.value`, mis. `value: "${TOKEN}"` dengan `TOKEN="Bearer xxx"` |
| Laravel Sanctum (*session cookie* + CSRF) | `auth.sanctum` (`enabled`, `csrf_path`, `origin`) dan `auth.login` |

- Pada mode Sanctum, runner mengambil *cookie* CSRF, *login*, lalu menyertakan `X-XSRF-TOKEN` dan `Origin` otomatis.
- `origin` wajib cocok dengan `SANCTUM_STATEFUL_DOMAINS` di server.
- Modul `authz` memakai `auth.mode` (`bearer` atau `session_cookie`) dengan daftar *role*; lihat contoh di `tests/authz-matrix/`.

## 5. Menjalankan scan

```
python audit.py authz
python audit.py all
```

| Modul | Yang diperiksa | Memerlukan |
|---|---|---|
| `headers` | Security *header* yang kurang atau membocorkan informasi | Target hidup |
| `tls` | Protokol dan cipher TLS usang | Docker, target hidup |
| `deps` | CVE *dependency* (Trivy), SAST (semgrep), *secret* ter-commit (gitleaks) | Docker |
| `zap baseline` | OWASP ZAP passive scan | Docker, target hidup |
| `zap api` | ZAP active scan dari OpenAPI; destruktif | Docker, target hidup, `openapi` |
| `zap full` | ZAP active scan; destruktif, hanya environment sendiri | Docker, target hidup |
| `authz` | *Access control* per *role*: privilege escalation, IDOR, forged *header*, *bypass* gateway | Target hidup, config |
| `mass-assignment` | Mass assignment (BOPLA); destruktif tetapi reversibel | Target hidup, config |
| `upload` | Penolakan *file upload* berbahaya | Target hidup, config |
| `auth-policy` | Kekuatan *password* dan regenerasi captcha | Target hidup, config |
| `clientleak` | *Cache response* sensitif, *secret* di JS/HTML, *source map*, *file* terekspos | Target hidup, config |
| `cors` | CORS *misconfiguration* | Target hidup, config |
| `open-redirect` | Open *redirect* | Target hidup, config |
| `webstack` | Versi web server dari banner dipetakan ke CVE; non-destruktif | Target hidup, config |
| `injection` | SQL injection (*error*, boolean, time-based opsional); hanya probing baca | Target hidup, config |
| `cookie-flags` | Atribut *cookie* (HttpOnly, Secure, SameSite); pasif | Target hidup, config |
| `response-leak` | Data sensitif, *secret*, dan *stack trace* pada *response* API; pasif | Target hidup, config |
| `openapi-coverage` | Operasi yang dideklarasikan terlindungi tetapi terbuka tanpa *login* | Target hidup, config |
| `ratelimit` | *Rate limit*, *lockout* akun, enumerasi akun; memakai akun uji sekali pakai | Target hidup, config |
| `session-mgmt` | Pencabutan *session* saat *logout* dan ganti *password*; akun uji sekali pakai | Target hidup, config |
| `captcha` | Deteksi jenis captcha, kebocoran jawaban di *response*; opsional uji *solver* otomatis (`solve`; untuk *proof-of-work* juga *replay* dan manipulasi parameter tantangan), batas percobaan (`attempt_limit`), dan penegakan di sisi server (`enforcement`) | Target hidup, config |
| `jwt` | Kelemahan JWT: alg none, exp hilang, *secret* lemah, *token* palsu | Target hidup, config |
| `ssrf` | SSRF melalui listener canary lokal | Target hidup, config |
| `role-escalation` | Pemberian *role* di atas kewenangan aktor melalui pembuatan dan perubahan akun; akun uji dihapus | Target hidup, config |
| `bola` | Akses objek milik *tenant* lain oleh akun *tenant* berbeda | Target hidup, config |
| `llm-injection` | *Prompt injection* pada *endpoint* berbasis LLM atau langsung pada model (*token* canary, penanda *system prompt*, *payload* yang menghindari filter masukan) | Target hidup, config |
| `load` | Uji kapasitas sampai batas maksimum; tidak dijalankan oleh `all`, menolak target non-*loopback* tanpa `plan.approval` (lihat [panduan uji kapasitas](uji-kapasitas.md)) | Target hidup, config, persetujuan tertulis |
| `recon` | OSINT *subdomain*; fase aktif (port scan, nuclei) hanya bila diaktifkan | Tool recon terpasang, config opsional |
| `report` | Merangkai hasil di `reports/` menjadi laporan | Hasil scan |
| `rollback` | Memulihkan aksi destruktif dari jurnal | Jurnal *rollback* |
| `baseline` | Membekukan temuan saat ini sebagai baseline formulir perbaikan | Hasil scan |
| `clean` | Menghapus berkas di `reports/` | - |

- `all` menjalankan `headers`, `deps`, `zap baseline`, semua modul yang config-nya ada, dan `recon` bila `recon.yml` ada. Lalu `all` menyusun laporan dan menjalankan *rollback*.
- Setiap modul pengujian yang dijalankan sendiri juga menyusun laporan otomatis.
- Sub-perintah: `zap baseline|api|full`, `deps gitleaks|semgrep|trivy` (satu tool per jalan, hemat memori).
- `recon` menerima argumen bebas: `python audit.py recon example.com -d osint -m fast --active`.
- Alternatif: `.\audit.ps1 <modul>` di Windows (semua modul), `make <target>` di Linux/macOS (hanya sebagian modul; lihat `make help`).

## 6. Membaca laporan

Setelah `report` atau `all`, hasil ada di `reports/`:

| Berkas | Isi |
|---|---|
| `<prefix>-pentest-report-v<N>.html` | Laporan lengkap: ringkasan risiko, daftar alert, instance sebagai bukti, tingkat keyakinan, dampak, justifikasi severity, rekomendasi, referensi |
| `<prefix>-pentest-report-v<N>.md` | Isi yang sama dalam Markdown |
| `<prefix>-pentest-slides-v<N>.html` | Slide deck mandiri untuk paparan ke stakeholder; navigasi panah kiri/kanan |
| `<prefix>-capacity-report-v<N>.html`, `.md` | Laporan uji kapasitas (modul `load`), terpisah dari laporan pentest; hanya ada bila uji kapasitas dijalankan |
| `<prefix>-remediation-form-v<N>.html`, `.md` | Formulir perbaikan: status tiap temuan setelah uji ulang; hanya ada bila ada temuan (lihat di bawah) |
| `evidence/` | Screenshot bukti (mis. dari `clientleak`); sertakan saat laporan dibagikan |

### Nama *file* laporan

Semua dokumen memakai pola `<prefix>-<dokumen>-v<N>.<ext>`, misalnya `toko-api-pentest-report-v3.html`:

- `<prefix>`: `report.file_prefix` di `targets.yml`, atau `name` target, atau nama folder project (huruf kecil, kata dipisah `-`).
- `<dokumen>`: `pentest-report`, `pentest-slides`, `capacity-report`, atau `remediation-form`. Format HTML, Markdown, dan slide satu dokumen memakai nama yang sama, hanya ekstensinya yang berbeda.
- `<N>`: versi dokumen. Formulir perbaikan memakai versi laporan pentest yang ditindaklanjutinya. Grafik laporan kapasitas memakai nama laporannya, mis. `toko-api-capacity-report-v2-throughput.svg`.

`reports/` hanya memuat versi terkini. Versi lama dan *file* dengan nama rilis sebelumnya (`laporan.*`, `laporan-kapasitas.*`, `formulir-perbaikan.*`) dipindahkan ke `reports/archive/`, tidak dihapus. Nama *file* terkini tercatat di `reports/document-versions.json` (kunci `files`).

Severity: Critical, High, Medium, Low, Info. Bagian Kontrol yang Lolos (PASS) berisi pemeriksaan yang berperilaku benar, sebagai bukti cakupan, bukan temuan.

Cara memakai temuan:

1. Mulai dari Critical dan High pada ringkasan risiko.
2. Verifikasi tiap temuan secara manual; hasil otomatis bukan pengganti pentest.
3. Terapkan rekomendasi, lalu jalankan ulang modul yang sama.
4. Kunci temuan agar tidak muncul kembali (bagian 10).

Contoh keluaran: [contoh-laporan.md](contoh-laporan.md) dan [contoh-laporan.html](contoh-laporan.html).

### Formulir perbaikan

Setiap kali laporan disusun dan ada temuan, kit juga menulis `<prefix>-remediation-form-v<N>.html` dan `.md`: pendahuluan, tabel hasil perbaikan, rincian per temuan (status, uraian perbaikan, hasil verifikasi, bukti perbaikan, bukti uji ulang), dan blok tanda tangan. Bila tidak ada temuan sama sekali, formulir tidak dibuat.

- **Baseline.** Temuan pertama kali dibekukan otomatis di `reports/baseline.json`. Setelah pengujian awal lengkap, jalankan `python audit.py --project <nama> baseline` agar seluruh temuan awal menjadi acuan. `clean` mempertahankan berkas ini.
- **Status dihitung, bukan diketik.** Temuan baseline menjadi *Diperbaiki* hanya bila modulnya sudah dijalankan ulang setelah baseline dan temuan itu tidak muncul lagi. Temuan yang masih muncul atau belum diuji ulang berstatus *Dalam Proses*. Pemilik sistem dapat menandai `status: accepted` (*Risiko Diterima*); status *Diperbaiki* tidak dapat diisi lewat config. Temuan yang muncul setelah baseline ikut dicantumkan.
- **Isian otomatis dari config yang ada.** Nama sistem dan URL dari `targets.yml`; alamat IP bila tertulis di `base_url` atau `tls_host`; *environment* dari `environment` di `targets.yml` atau label dev/staging/prod di nama host; pemilik sistem dari `report.owner`; pelaksana perbaikan dari `report.organization`; penanda tangan dari `plan.approver` pada config uji kapasitas; tanggal pelaksanaan dari waktu hasil uji yang dibekukan di baseline.
- **Isian lain** (nomor dokumen, dasar pelaksanaan, uraian perbaikan, gambar bukti) diambil dari `projects/<nama>/config/remediation-form.yml` (salin dari `config/remediation-form.example.yml`). Yang tidak diisi tampil sebagai kotak kosong untuk dilengkapi. Jangan menyunting berkas formulir secara langsung: berkas itu ditulis ulang setiap kali laporan disusun.

## 7. *Rollback*

Modul destruktif (`mass-assignment`, `ratelimit`, `session-mgmt`, serta `zap api` dan `zap full` dengan `snapshot`) memulihkan target secara otomatis sebagai tahap terakhir, setelah laporan dibuat.

1. Runner mencatat cara pemulihan ke `reports/rollback_journal.json` segera setelah tiap penulisan (aman saat crash).
2. Setelah laporan dibuat, `audit.py` memulihkan seluruh perubahan.
3. Log pemulihan ada di `reports/rollback.json`.

Jika pemulihan otomatis gagal (mis. koneksi putus), ulangi:

```
python audit.py rollback
```

Pada `zap api` dan `zap full`, *backup* yang gagal membatalkan scan. Tanpa blok `snapshot`, perubahan data tidak dapat dipulihkan.

## 8. Opsi lanjutan

Opsi global `--project`, `--color`, dan `--lang` dapat diletakkan di posisi mana pun dan berlaku untuk semua modul.

### Multi-project (paralel)

Tanpa `--project`, kit memakai `config/`, `tests/<modul>/*.yml`, dan `reports/` di folder kit (satu project).
Beri tiap project folder sendiri agar beberapa project dapat diaudit bersamaan dari terminal berbeda:

```
python audit.py --project my-app init authz,upload
python audit.py --project my-app all
python audit.py --project client-b headers
```

- Nama saja (mis. `my-app`) berarti `projects/<nama>/` di dalam kit (sudah di-gitignore). Path absolut atau relatif berarti folder itu.
- `init` menyalin `targets.example.yml` dan config modul yang disebut, serta membuat `reports/`.
- Setara: env `SAK_PROJECT_DIR`, `make <target> PROJECT=<nama|folder>`, `.\audit.ps1 <modul> -Project <nama|folder>`.
- Kredensial tetap melalui environment variable, sehingga tiap terminal dapat memakai nilai berbeda.

Saat berjalan bersamaan:

- Trivy memakai *cache* DB bersama (`~/.cache/sak-trivy`); run paralel diantrekan oleh kunci berkas. Isi `trivy_cache_dir` untuk *cache* terpisah.
- ZAP full, trivy, dan semgrep berat di RAM; jalankan bergiliran bila memori terbatas.
- Jangan menjalankan dua modul destruktif ke target yang sama secara bersamaan.

### Menjalankan dari folder mana pun

`python audit.py` hanya berjalan dari folder kit. Dari folder lain, gunakan path lengkap ke `audit.py`.
Folder project boleh di mana saja karena config dibaca dari folder project.

```
python C:\tools\ronda-sentinel\audit.py --project C:\Users\you\sak-projects\my-app all
& C:\tools\ronda-sentinel\audit.ps1 all -Project C:\Users\you\sak-projects\my-app
python3 /opt/ronda-sentinel/audit.py --project ~/sak-projects/my-app all
make -C /opt/ronda-sentinel all PROJECT=/home/you/sak-projects/my-app
```

Baris 1-2 untuk Windows PowerShell, baris 3-4 untuk Linux/macOS. Pada `make -C`, gunakan path absolut karena `make` berpindah ke folder kit.

Pintasan `sak` agar tidak mengetik path panjang. Pasang sekali:

```
function sak { python C:\tools\ronda-sentinel\audit.py @args }
alias sak='python3 /opt/ronda-sentinel/audit.py'
sak --project C:\Users\you\sak-projects\my-app all
sak --project C:\Users\you\sak-projects\client-b headers
```

Baris 1 ditambahkan ke profil PowerShell (`notepad $PROFILE`), baris 2 ke `~/.bashrc` atau `~/.zshrc`. Baris 3-4: pemakaian dari folder mana pun.

Path project relatif dihitung dari folder tempat perintah dijalankan. Simpan folder project di luar folder kit agar tidak hilang saat folder kit dihapus.

### Mode bug bounty

Untuk program di HackerOne, Bugcrowd, Intigriti, dan sejenisnya. Salin scope dan batas rate dari halaman program, lalu aktifkan blok `bounty:` di `targets.yml` project.

```yaml
bounty:
  enabled: true
  in_scope: ["app.example.com", "*.example.com"]
  out_of_scope: ["admin.example.com"]
  max_rps: 5
  allow_active: []
```

- `in_scope` memakai nama host. `*.example.com` hanya cocok untuk *subdomain*, bukan apex; tulis apex secara terpisah. `out_of_scope` selalu menang.
- Semua modul menolak host di luar scope, termasuk `base_url` pada config modul.
- Modul yang mengirim trafik aktif ditolak: `injection`, `ratelimit`, `session-mgmt`, `mass-assignment`, `upload`, `ssrf`, `auth-policy`, `jwt`, `role-escalation`, `bola`, `llm-injection`, `zap api`/`zap full`, port scan, nuclei, crawl, dan fuzz di `recon`, serta blok `solve`, `attempt_limit`, dan `enforcement` di `captcha` (bagian pasifnya tetap berjalan). Tambahkan namanya ke `allow_active` (`recon-active`, `zap-api`, `zap-full`, `captcha-active` untuk yang bukan modul Python utuh) hanya jika aturan program mengizinkan. Modul `load` selalu ditolak di mode *bounty*, termasuk bila namanya tercantum di `allow_active`.
- `recon` membuang *subdomain* di luar scope sebelum probing dan meneruskan `max_rps` ke httpx (`-rl`).
- Semua modul Python dibatasi otomatis, tanpa konfigurasi per modul: setiap *request* (termasuk tiap *redirect* dan retry) diperiksa terhadap scope dan dijaga agar total lajunya tidak melebihi `max_rps`, dengan jeda merata tanpa lonjakan. *Redirect* ke host di luar scope diblokir sebelum dikirim. Jika scope tidak dapat dimuat, modul tidak dijalankan sama sekali.
- Pengecualian: tool Docker (`zap` baseline dan `tls`) hanya diperiksa scope-nya, karena `max_rps` tidak dapat dipaksakan pada proses di luar Python. Cek *cache* browser di `clientleak` dinonaktifkan di mode bounty karena Chromium tidak dapat dibatasi tanpa mematikan *cache*; screenshot bukti pada `authz` tetap berjalan melalui guard.

Alur yang disarankan:

```
python audit.py --project acme-h1 init recon,clientleak,cors,open-redirect,cookie-flags,response-leak,webstack
python audit.py --project acme-h1 scope https://app.example.com
python audit.py --project acme-h1 recon
python audit.py --project acme-h1 clientleak
```

`scope` tanpa argumen menampilkan scope aktif; dengan host atau URL ia menjawab *in scope* atau *out of scope* (exit code 1). Hasil scanner hanya peta awal: verifikasi manual dan tulis PoC sebelum melapor, karena temuan otomatis sering berstatus duplicate.

### Operator dan perusahaan di laporan

Baris "Operator" pada laporan HTML, Markdown, dan slide berasal dari blok `report:` di `targets.yml`.
Baris "Alat" menampilkan nama Ronda Sentinel.

```yaml
report:
  operator: "Jane Doe"
  organization: "Example Corp"      # "" menyembunyikan perusahaan
  contact: "audit@example.com"      # "" menyembunyikan kontak
  # version: "2.0"                 # opsional, lihat versi dokumen di bawah
```

- Jika field tidak diisi, laporan memakai nilai bawaan kit: operator "Sapto Hadi", perusahaan "PT. Wahana Reka Tekindo", kontak "wahanarekatekindo@gmail.com" (kontak hanya untuk perusahaan bawaan). Isi blok di atas agar laporan memuat identitas Anda.
- Opsi `--operator`, `--org`, dan `--contact` menimpa `targets.yml` dan env untuk satu run, misalnya `python audit.py --operator "Jane Doe" --org "Example Corp" --contact audit@example.com report`. Nilai kosong (`--org ""`) menyembunyikan field.
- Env `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, dan `SAK_REPORT_CONTACT` menimpa `targets.yml`. Nama lama `prepared_by` dan `SAK_REPORT_AUTHOR` tetap berfungsi.
- **Versi dokumen** dinomori otomatis mulai dari 1 dan bertambah satu setiap run mengubah isi laporan, misalnya setelah perbaikan lalu run ulang. Run ulang dengan hasil yang sama tidak menaikkan nomor. Laporan pentest dan laporan kapasitas dinomori masing-masing. Nomor disimpan di `reports/document-versions.json`, dipertahankan oleh `clean`; hapus berkas itu untuk mulai dari 1 lagi. Isi `version` di `targets.yml` untuk menetapkan nomor secara manual.

### Teknologi dan lingkungan di laporan

Laporan pentest dan laporan kapasitas memuat bagian *Technology and Environment*, mengikuti praktik laporan konsultan (PTES, NIST SP 800-115, OWASP WSTG, dan lingkungan uji pada ISO/IEC/IEEE 29119-3). Isinya tiga kelompok yang dibedakan agar jelas mana yang terbukti dan mana yang hanya dinyatakan:

- **Detected**: dibaca langsung dari target, yaitu *banner* `Server`, `X-Powered-By`, dan `Via`, versi TLS yang dinegosiasikan, serta HTTP/2 (ALPN). Sumbernya modul `headers`, `webstack`, dan `load`. Setiap baris mencantumkan *target* (`host:port`) layanan asalnya.
- **Declared**: dinyatakan pemilik sistem, yaitu blok `stack:` di `targets.yml` dan `plan.system` pada uji kapasitas. Bagian ini tidak diverifikasi oleh pengujian.
- **Test tools**: versi alat yang menghasilkan data (OWASP ZAP, Trivy, semgrep, Gitleaks, testssl.sh), versi kit, dan versi Python.

```yaml
stack:
  Database: "PostgreSQL 16"
  Cache: "Redis 7"
  Application: "Laravel 11"
```

**Arsitektur microservice.** Deteksi bersifat per URL yang diuji, sehingga tidak semua layanan terdeteksi otomatis. `headers` hanya membaca `base_url`, dan `load` hanya membaca *endpoint* pertama. Pada arsitektur dengan gateway (misalnya Traefik), yang terlihat hanyalah gateway, kecuali tiap layanan yang terekspos langsung didaftarkan di `extra_targets` pada `webstack.yml`. Komponen internal seperti database, *cache*, antrean, dan versi *framework* tidak terlihat dari luar; nyatakan di blok `stack:`.

**Menyamarkan versi.** Versi stack sangat berguna bagi penyerang. Gunakan `--redact` (atau `SAK_REDACT=1`, atau `report.redact: true` di `targets.yml`) saat laporan akan dibagikan ke pihak di luar tim pengujian:

```bash
python audit.py --project my-app --redact report
```

Nomor versi pada stack *Detected* dan *Test tools* diganti `[x.x.x]`, termasuk kutipan *banner* pada temuan modul `webstack` dan `headers`. Nama komponen, versi TLS, dan dukungan HTTP/2 tetap tampil karena kesimpulan temuan bergantung padanya. Tabel *dependency* dari Trivy, teks alat pihak ketiga, dan nomor CVE tidak disamarkan. Tanpa opsi ini, laporan menampilkan versi secara penuh.

### Warna konsol

Warna hanya muncul di terminal interaktif (`auto`) dan tidak pernah masuk ke berkas JSON atau laporan.

| Cara | Efek |
|---|---|
| `--color always` (atau `--color` saja) | Paksa menyala, juga ke pipe |
| `--no-color` atau `--color never` | Matikan |
| env `NO_COLOR=1` | Matikan |
| env `SAK_COLOR=always\|never\|auto` | Setara `--color`; menimpa `NO_COLOR` dan `FORCE_COLOR` |
| env `FORCE_COLOR=1` atau `CLICOLOR_FORCE=1` | Paksa menyala |

Git Bash sering tidak terdeteksi sebagai terminal; gunakan `--color always`.

### Bahasa dan istilah teknis

Istilah teknis tetap berbahasa Inggris dan dicetak miring pada laporan; daftarnya ada di `glosarium.yml` (id, en, de).

- Pilih bahasa dengan `--lang id|en|de`, env `SAK_LANG`, atau `report.language` di `targets.yml` (bawaan `en`).
- Katalog teks lengkap saat ini hanya tersedia untuk `id`; bahasa lain memakai teks `id` dengan glosarium bahasa terpilih.
- Rincian dan cara menambah istilah: [Glosarium dan bahasa](glosarium.md).

## 9. Integrasi CI

- `deps` aman dijalankan pada setiap PR karena tidak memerlukan target hidup. Hasilnya informatif (exit code 0).
- Pengujian dinamis memerlukan target hidup; jalankan terjadwal ke dev/staging, bukan production.
- Kredensial melalui GitHub *Secrets*. Modul pengujian mengembalikan exit code 1 bila ada kegagalan.

Contoh pipeline: [security-audit.yml](../.github/workflows/security-audit.yml).

## 10. Menerjemahkan temuan menjadi test

Untuk mengunci temuan dari laporan pentest, lihat [temuan-to-test-mapping.md](temuan-to-test-mapping.md): pemetaan kelas temuan ke modul beserta cara menambah kasus uji.

## 11. Troubleshooting

| Gejala | Penyebab dan solusi |
|---|---|
| `can't open file '...\audit.py'` | Dijalankan dari luar folder kit. Pakai path lengkap, `audit.ps1`, atau pintasan `sak` (bagian 8). |
| `config/targets.yml belum ada` atau `<folder>\config\targets.yml belum ada (project: ...)` | Config belum dibuat atau path project salah. Jalankan `python audit.py --project <nama> init`. |
| `<config> belum ada - salin dari contoh .example-nya` | Config modul belum ada. Jalankan `init <modul>` atau salin berkas `.example.yml`. |
| `Docker tidak ditemukan di PATH` atau scanner gagal | Pasang Docker dan pastikan berjalan serta dapat mengunduh image. |
| ZAP atau testssl `Connection refused` pada target `localhost` | Di dalam container, `localhost` menunjuk ke container itu. Isi `docker_network` di `targets.yml`. |
| *Login* Sanctum gagal 500 "*Session* store not set" | `auth.sanctum.origin` tidak cocok dengan `SANCTUM_STATEFUL_DOMAINS` server. |
| *Login* gagal padahal kredensial benar | Environment variable belum diset (nilai kosong). Set di terminal yang sama. |
| Banyak *request login* tertolak 429 | *Rate limit* target. Beri jeda antar-request. |
| *Error* sertifikat pada target dev dengan self-signed certificate | Simpan sertifikat server sebagai berkas PEM lalu set `REQUESTS_CA_BUNDLE=<berkas>.pem`; verifikasi tetap aktif dan berlaku untuk semua runner Python. `SAK_INSECURE_TLS=1` hanya mematikan verifikasi pada `headers` dan sebagian runner. Keduanya tidak berlaku untuk ZAP dan `tls`. |
| `clientleak` melewati pemeriksaan browser | Playwright belum terpasang (opsional). |
| `semgrep` melewati batas waktu | Persempit `semgrep_paths` atau naikkan `semgrep_timeout_minutes`. |
| `trivy` melewati batas waktu | Tambahkan folder besar yang tidak relevan ke `trivy_skip_dirs` atau naikkan `trivy_timeout_minutes`. |
| Teks aneh seperti `^[[32m`, atau tidak ada warna sama sekali | Terminal tidak mendukung ANSI: gunakan `--no-color`. Warna tidak muncul karena keluaran dialihkan atau terminal tidak terdeteksi: gunakan `--color always` dan pastikan `NO_COLOR` tidak diset. |
