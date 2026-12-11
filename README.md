**<img src="https://flagcdn.com/id.svg" width="18" alt="ID"> Indonesia** · [<img src="https://flagcdn.com/gb.svg" width="18" alt="EN"> English](README.en.md) · [<img src="https://flagcdn.com/de.svg" width="18" alt="DE"> Deutsch](README.de.md)

# Ronda Sentinel by WRT

![License](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)
[![CI](https://img.shields.io/github/actions/workflow/status/hadymaggot/ronda-sentinel/ci.yml?branch=main&style=flat&label=CI)](https://github.com/hadymaggot/ronda-sentinel/actions/workflows/ci.yml)
[![Sponsor di GitHub](https://img.shields.io/badge/Sponsor_di-GitHub-ea4aaa?style=flat&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/hadymaggot)
[![Dukung di Saweria](https://img.shields.io/badge/Dukung_di-Saweria-faae2b?style=flat&logo=buymeacoffee&logoColor=black)](https://saweria.co/hadymaggot)

**Pemeriksaan Keamanan Berkala** (sebelumnya bernama Security Audit Kit).

Toolkit security testing berbasis *file* config untuk web app: mengubah temuan pentest menjadi automated test, lalu menyusun hasilnya menjadi report yang dapat dipertanggungjawabkan.

- Menguji lebih dari 20 modul: *header*, TLS, *access control*, *upload*, injection, JWT, CORS, *dependency*, dan lainnya.
- Non-destruktif secara bawaan. Modul yang menulis data (`mass-assignment`, `ratelimit`, `session-mgmt`) dan scan aktif ZAP dengan blok `snapshot` dipulihkan otomatis melalui *rollback*.
- Report setara konsultan dalam HTML, Markdown, dan slide: bukti, alasan severity, rekomendasi dengan contoh perbaikan, dan rujukan OWASP/BSSN.

> Hanya untuk sistem milik sendiri atau yang Anda miliki izin tertulis untuk diuji. Arahkan scan aktif ke dev/staging, bukan production.

## Mulai cepat

```bash
git clone https://github.com/hadymaggot/ronda-sentinel.git
cd ronda-sentinel
pip install -r requirements.txt
python audit.py --project my-app init
# edit projects/my-app/config/targets.yml: base_url: "https://dev.example.com"
python audit.py --project my-app headers
python audit.py --project my-app report
```

Hasil yang diharapkan: tiap *header* dicetak `ok`, `MISS`, atau `LEAK` (kode keluar 1 jika ada temuan), lalu `projects/my-app/reports/my-app-pentest-report-v1.html` terbentuk. Buka *file* itu di browser.

## Modul

Jalankan dengan `python audit.py --project my-app <modul>`. `all` menjalankan semua modul yang config-nya ada, lalu report dan *rollback*.

| Modul | Pemeriksaan | Mode | Dalam `all` | *Credentials* wajib? | Catatan |
|---|---|---|:---:|:---:|---|
| `headers` | Security *header* yang kurang; bocoran `Server`/`X-Powered-By` | Pasif | ✅ | ❌ | — |
| `tls` | Protokol/cipher TLS usang dan kerentanan TLS (testssl.sh) | Pasif | ❌ | ❌ | Docker (testssl.sh) |
| `webstack` | Versi dari banner `Server`/`X-Powered-By` dipetakan ke CVE | Pasif | ✅ | ❌ | — |
| `zap` | OWASP ZAP: `baseline` (passive), `api` dari OpenAPI, `full` (aktif) | Pasif (`baseline`); aktif (`api`, `full`) | ✅ | ❌ | Hanya `baseline` termasuk dalam `all`; Docker; `full` memakai blok `snapshot` bila diisi |
| `deps` | CVE *dependency* (Trivy), SAST (semgrep), *secret* ter-commit (gitleaks) | Pasif (analisis statis, tidak menyentuh target) | ✅ | ❌ | Docker |
| `recon` | OSINT pasif (subfinder, dnsx, httpx); port scan dan nuclei hanya jika diaktifkan di config | Pasif; aktif dengan `--active` | ✅ | ❌ | `--active` menambah naabu dan nuclei |
| `clientleak` | *Cache response* sensitif, secret/source map di JS dan HTML, *file* terekspos (`.env`, `.git/`) | Pasif | ✅ | ❌ | Playwright opsional |
| `cookie-flags` | `HttpOnly`, `Secure`, `SameSite`, dan masa berlaku *cookie* | Pasif | ✅ | ❌ | — |
| `cors` | Reflected origin, wildcard dengan *credentials*, Origin `null` | Aktif, baca saja | ✅ | ❌ | — |
| `open-redirect` | Parameter *redirect* (`next`, `url`, `redirect`) ke host luar | Aktif, baca saja | ✅ | ❌ | *Redirect* tidak diikuti |
| `response-leak` | Key sensitif, *secret*, *stack trace*, dan IP internal di *response* API | Pasif | ✅ | ❌ | Nilai sensitif tidak pernah dicetak ke report |
| `openapi-coverage` | Operasi GET yang dilindungi menurut OpenAPI tetapi terbuka tanpa *login* | Pasif | ✅ | ❌ | Hanya GET anonim; operasi tulis dianalisis statis |
| `captcha` | Deteksi otomatis jenis captcha (slider, soal aritmetika, gambar teks, *proof-of-work* seperti ALTCHA, layanan pihak ketiga) dan jawaban yang bocor di *response* tantangan; opsional: uji *solver* otomatis (untuk *proof-of-work*: biaya per tantangan, *replay*, dan manipulasi parameter), batas percobaan, dan penegakan di sisi server | Pasif; aktif bila blok `solve`, `attempt_limit`, atau `enforcement` diisi | ✅ | ❌ | Pillow + numpy untuk captcha gambar, pytesseract opsional untuk OCR; layanan pihak ketiga tidak pernah diserang; mode *bounty* butuh `captcha-active` |
| `auth-policy` | Kekuatan *password*, captcha harus berganti tiap kali | Aktif, baca saja | ✅ | ❌ | Tanpa brute force; tidak menyimpan data |
| `authz` | *Access control* per *role*: privilege escalation, IDOR, *header* `X-Auth-*` palsu | Aktif | ✅ | ✅ | Metode tulis hanya jika dicantumkan di matrix |
| `upload` | Penolakan *upload* berbahaya: PDF ber-JS, polyglot, double extension | Aktif, dapat menulis | ✅ | ❌ | *File* uji yang diterima dihapus melalui `cleanup` |
| `injection` | SQL injection error-based, boolean-based, dan time-based (opsional) | Aktif, baca saja | ✅ | ❌ | `time_based` nonaktif secara bawaan |
| `jwt` | Algoritma `none`, *secret* lemah, *token* dipalsukan atau tanpa `exp` | Aktif, baca saja | ✅ | ✅ | Hanya untuk API yang memakai JWT |
| `ssrf` | *Endpoint* yang menerima URL, diuji dengan listener canary lokal | Aktif, baca saja | ✅ | ❌ | Listener canary lokal; tanpa scan host internal dan metadata cloud |
| `role-escalation` | Akun admin terbatas tidak boleh memberi *role* di atas kewenangannya (membuat dan mengubah akun); akun uji dihapus | Aktif, dapat menulis | ✅ | ❌ | Akun yang berhasil dibuat dihapus setelahnya |
| `bola` | Akses objek milik *tenant* lain (baca, daftar, unduh, unggah) oleh akun *tenant* berbeda | Aktif, dapat menulis | ✅ | ❌ | *Request* tulis yang diterima dibersihkan melalui `cleanup` |
| `llm-injection` | *Prompt injection* pada *endpoint* berbasis LLM atau langsung pada model (*token* canary, penanda *system prompt*, *payload* yang menghindari filter masukan) | Aktif, baca saja | ✅ | ❌ | — |
| `load` | Uji kapasitas sampai batas maksimum: model beban terbuka, konfirmasi, soak, spike, metrik server, kriteria penerimaan; hanya dijalankan eksplisit dengan persetujuan tertulis ([panduan](docs/uji-kapasitas.md)) | Aktif, beban (DoS terkendali) | ❌ | ❌ | Hanya dijalankan eksplisit; perlu persetujuan tertulis; ditolak dalam mode bounty |
| `mass-assignment` | Field terlarang (`role`, `is_admin`) pada objek sendiri; dipulihkan otomatis | Aktif, menulis data (*rollback* otomatis) | ✅ | ✅ | Jurnal *rollback*; dipulihkan sebagai fase terakhir |
| `ratelimit` | *Rate limit*, *lockout* akun, dan enumerasi akun pada akun uji sekali pakai | Aktif, menulis data (*rollback* otomatis) | ✅ | ✅ | Akun uji sementara; akun asli tidak dikunci |
| `session-mgmt` | Sesi dicabut setelah *logout* dan ganti *password* | Aktif, menulis data (*rollback* otomatis) | ✅ | ✅ | Akun uji sementara |

- Kolom "Dalam `all`": ✅ dijalankan oleh `all`. Selain `headers`, `deps`, dan `zap baseline`, modul hanya berjalan bila `tests/<modul>/<modul>.yml` ada di project (dibuat dengan `init <modul>`). ❌ harus dijalankan eksplisit.
- Kolom "*Credentials* wajib?": ✅ modul tidak berjalan tanpa akun uji. ❌ tidak wajib; pada modul yang dapat menggunakan *login*, *credentials* bersifat opsional dan memperluas cakupan.
- Kolom "Mode": "Pasif" hanya membaca respons biasa (GET, banner, *header*, analisis statis). "Aktif, baca saja" mengirim input uji yang menyerupai serangan tanpa mengubah data target. "Aktif, dapat menulis" dan "Aktif, menulis data" dapat membuat atau mengubah data di target; modul bertanda *rollback* otomatis dipulihkan sebagai fase terakhir, modul lain membersihkan sendiri melalui `cleanup` atau menghapus akun ujinya.

Perintah lain: `init`, `report`, `baseline`, `rollback`, `clean`. Daftar lengkap: `python audit.py --help`. Hasil scanner tetap perlu diverifikasi; celah logika bisnis hanya terdeteksi jika test-nya ditulis untuk kasus itu.

## Perintah dan argumen

Bentuk umum: `python audit.py [opsi global] <perintah> [argumen]`. Opsi global boleh diletakkan di posisi mana pun. Di Windows tersedia `.\audit.ps1 <perintah> -Project <nama>`, di Linux/macOS `make <target> PROJECT=<nama>`; keduanya meneruskan ke `audit.py`.

**Opsi global**

| Opsi | Fungsi |
|---|---|
| `--project <nama\|folder>` | Memakai config dan `reports/` milik project. Nama saja berarti `projects/<nama>`. Tanpa opsi ini, folder kit sendiri yang digunakan. Env: `SAK_PROJECT_DIR`. |
| `--lang id\|en\|de` | Bahasa report dan glosarium; bawaan `id`. Env: `SAK_LANG`. |
| `--color auto\|always\|never`, `--no-color` | Warna konsol; bawaan `auto` (hanya di terminal interaktif). Env: `SAK_COLOR`, `NO_COLOR`. |
| `--operator <nama>`, `--org <nama>`, `--contact <email>` | Mengisi baris Operator di report; menimpa `targets.yml`. Nilai kosong (`--org ""`) menyembunyikan field. Env: `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, `SAK_REPORT_CONTACT`. |
| `--redact` | Menyamarkan nomor versi stack yang terdeteksi dan tool pada report; nama komponen tetap tampil. Env: `SAK_REDACT=1`. |
| `-h`, `--help` | Daftar perintah. |

**Perintah**

| Perintah | Fungsi |
|---|---|
| `init [modul,modul]` | Membuat folder project, `config/targets.yml`, dan config contoh modul yang disebut, mis. `init authz,upload`. Berkas yang sudah ada tidak ditimpa. Wajib dengan `--project`. |
| `all` | Menjalankan semua modul yang config-nya ada, lalu menyusun report dan *rollback*. Tidak pernah menjalankan `load`. |
| `<perintah>,<perintah>` | Beberapa perintah berurutan dalam satu baris, mis. `all,load`. Letakkan `load` paling akhir agar beban uji tidak memengaruhi hasil pentest. |
| `zap [baseline\|api\|full]` | OWASP ZAP; bawaan `baseline` (passive). `api` memakai `openapi` di `targets.yml`. `full` adalah scan aktif, hanya untuk dev/staging sendiri. |
| `deps [gitleaks\|semgrep\|trivy]` | Satu tool saja; tanpa argumen, ketiganya dijalankan. |
| `headers`, `tls`, `webstack`, `clientleak`, `cookie-flags`, `cors`, `open-redirect`, `response-leak`, `openapi-coverage`, `captcha`, `auth-policy`, `authz`, `upload`, `injection`, `jwt`, `ssrf`, `role-escalation`, `bola`, `llm-injection`, `mass-assignment`, `ratelimit`, `session-mgmt` | Satu modul uji (tabel di atas). Setelah selesai, report disusun; modul yang menulis data dipulihkan otomatis. |
| `load` | Uji kapasitas sampai batas maksimum; hanya dijalankan eksplisit dan dengan persetujuan tertulis. Kondisi *rate limiter*: env `SAK_LOAD_SCENARIO=without-allowlist\|with-allowlist\|both`. |
| `recon [target] [-d osint\|infra\|full] [-m fast\|stealth\|full\|owasp] [--active] [--config <berkas>] [--json <berkas>] [--scope-file <berkas>]` | Recon pasif. `--active` mengaktifkan fase intrusif (naabu dan nuclei) untuk run itu. |
| `scope [host\|URL]` | Tanpa argumen: menampilkan scope aktif. Dengan host atau URL: menjawab *in scope* atau *out of scope* (kode keluar 1). |
| `report` | Menyusun report dari semua hasil di `reports/`. |
| `rollback` | Memulihkan target dari jurnal *rollback*. |
| `baseline` | Membekukan temuan laporan saat ini sebagai baseline formulir perbaikan (hasil uji awal), lalu menyusun ulang report. |
| `clean` | Menghapus berkas di `reports/`; `document-versions.json` dan `baseline.json` dipertahankan. |

Perintah `install` hanya ada di wrapper: `.\audit.ps1 install` atau `make install` menjalankan `pip install -r requirements.txt`. Target `make` lain: `audit`, `zap-api`, `zap-full`, `init PROJECT=<nama> MODULES=<a,b>`.

**Hasil report.** `report` menulis dua dokumen terpisah ke `reports/`: pentest (`<prefix>-pentest-report-v<N>.html`/`.md` dan `<prefix>-pentest-slides-v<N>.html`) dan uji kapasitas (`<prefix>-capacity-report-v<N>.html`/`.md`, hanya bila `load` dijalankan). `<prefix>` diambil dari `report.file_prefix` atau `name` di `targets.yml`, `<N>` adalah versi dokumen, dan versi lama dipindahkan ke `reports/archive/`. Versi dokumen dinomori otomatis mulai dari 1 dan bertambah satu setiap run mengubah isi report; nomornya disimpan di `reports/document-versions.json`. Bila ada temuan, `report` juga menulis formulir perbaikan (`<prefix>-remediation-form-v<N>.html`/`.md`): status tiap temuan (Diperbaiki, Dalam Proses, Risiko Diterima) dan hasil verifikasinya dihitung dari uji ulang, sedangkan identitas, uraian perbaikan, dan bukti diambil dari config (`config/remediation-form.example.yml`) atau dibiarkan kosong untuk dilengkapi.

**Environment variable**

| Variabel | Fungsi |
|---|---|
| `SAK_PROJECT_DIR` | Sama dengan `--project`. |
| `SAK_LANG`, `SAK_COLOR`, `NO_COLOR`, `SAK_REDACT` | Sama dengan `--lang`, `--color`, dan `--redact`. |
| `SAK_LOAD_SCENARIO` | Kondisi *rate limiter* untuk `load`. |
| `SAK_INSECURE_TLS=1` | Tidak memverifikasi sertifikat TLS (target dengan sertifikat self-signed). |
| `SAK_REPORT_OPERATOR`, `SAK_REPORT_ORG`, `SAK_REPORT_CONTACT` | Baris Operator di report; menimpa blok `report:` di `targets.yml`. Operator bawaan: Sapto Hadi. |

**Runner otonom** (`python runner.py <perintah>`, [dokumentasi](docs/runner.md))

| Perintah | Fungsi |
|---|---|
| `init [--config <berkas>]` | Membuat kerangka config project baru. |
| `check [--config <berkas>]` | Memvalidasi config. |
| `run --target <nama>` | Menjalankan seluruh alur: scan, uji dinamis, report. Opsi: `--config`, `--repo-root`, `--work-dir`, `--env-file`, `--out`, `--only a,b`, `--skip a,b`, `--roles-limit N`, `--no-up`, `--down-after`, `--rebuild`, `--openapi <lokasi>`, `--lang id\|en\|de`, `--force-active`. |
| `up [--target <nama>] [--rebuild]`, `down [--target <nama>]` | Menyalakan atau mematikan stack target. |

## Prasyarat

- [v] Python 3.10+ dan `pip install -r requirements.txt`
- [v] Docker untuk `zap`, `tls`, dan `deps`
- [v] Opsional: Playwright untuk verifikasi *cache* browser di `clientleak`
- [v] Kredensial melalui environment variable, bukan di *file*

## Dokumentasi

| Dokumen | Isi |
|---|---|
| [Panduan penggunaan](docs/panduan-penggunaan.md) | Instalasi, config, autentikasi, scan, report, *rollback*, troubleshooting |
| [Runner otonom](docs/runner.md) | Menjalankan seluruh audit dari scan sampai report tanpa campur tangan manual dan tanpa AI; dapat dipakai untuk project baru melalui satu config |
| [Glosarium](docs/glosarium.md) | Istilah teknis per bahasa dan opsi `--lang` |
| [Metodologi](docs/metodologi.md) | Tahapan uji dan acuan standar (OWASP, ASVS) |
| [Pemetaan temuan ke test](docs/temuan-to-test-mapping.md) | Mengubah temuan pentest menjadi kasus uji |
| [Contoh report](docs/contoh-laporan.md) | Contoh output dengan data fiktif ([HTML](docs/contoh-laporan.html), [slide](docs/contoh-laporan-slides.html)) |
| [Contoh report uji kapasitas](docs/contoh-laporan-kapasitas.md) | Contoh output uji kapasitas dengan data fiktif ([HTML](docs/contoh-laporan-kapasitas-html.html)) |
| [Contributing](CONTRIBUTING.md) | Alur kontribusi dan cara menambah check |
| [Situs](https://hadymaggot.github.io/ronda-sentinel/id/) | Halaman proyek dan open scanner pasif ([setup Worker](worker/README.md)) |

Opsi lanjutan (di panduan): [multi-project](docs/panduan-penggunaan.md#multi-project-paralel), [menjalankan dari folder mana pun](docs/panduan-penggunaan.md#menjalankan-dari-folder-mana-pun), [warna keluaran](docs/panduan-penggunaan.md#warna-konsol), [bahasa dan istilah](docs/panduan-penggunaan.md#bahasa-dan-istilah-teknis).

## Struktur proyek

```text
audit.py, audit.ps1, Makefile   # entry point lintas-OS dan wrapper pendek
runner.py                       # runner audit otonom: scan sampai report dari satu config
report.py                       # penyusun report gabungan
remediation.py                  # knowledge base remediasi dan justifikasi severity
glossary.py, glosarium.yml      # pemuat dan data glosarium
config/                         # targets.example.yml (targets.yml asli di-gitignore)
tests/<modul>/                  # runner dan contoh config tiap modul
tests/unit/                     # unit test
scanners/                       # skrip pembungkus ZAP, testssl, header, deps
projects/                       # project buatan init (di-gitignore)
docs/                           # panduan dan situs hasil build
site/                           # templat, kamus id/en/de, glosarium situs
worker/                         # Cloudflare Worker untuk open scanner
.github/workflows/              # pipeline CI
```

## Berkontribusi

Lihat [CONTRIBUTING.md](CONTRIBUTING.md) untuk alur, cara menambah check, dan konvensi commit.

## Lisensi

Apache-2.0, lihat [LICENSE](LICENSE).
