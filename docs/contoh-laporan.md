# Laporan Hasil Uji Keamanan

**Klasifikasi:** RAHASIA / CONFIDENTIAL

| | |
|---|---|
| Dibuat pada | 2026-11-19 (contoh) |
| Operator | Budi Santoso — PT Contoh Aman (audit@contoh.example) |
| Alat | Security Audit Kit |
| Target | Contoh Aplikasi (demo) (https://dev.contoh.example) |
| Versi dokumen | 1 |

## 1. Ringkasan Eksekutif

Pengujian menemukan 6 instance temuan (1 Critical, 3 High, 1 Medium, 1 Low) yang tergolong dalam 6 jenis alert. Temuan berisiko tertinggi: Kontrol akses rusak (role rendah membuka area terbatas); SQL Injection (A03); Web server versi rentan (CVE diketahui). Perbaikan disarankan memprioritaskan temuan Critical dan High terlebih dahulu. Rincian teknis, bukti endpoint, dan rekomendasi tersedia pada bagian Rincian Temuan.

| Severity | Instance count |
|---|---|
| 🔴 Critical | 1 |
| 🟠 High | 3 |
| 🟡 Medium | 1 |
| 🔵 Low | 1 |
| ⚪ Info | 0 |
| 🟢 PASS (kontrol lolos) | 2 |

Total alert: **6** · Total CVE: **1**.

## 2. Ruang Lingkup & Metodologi

- **Target:** Contoh Aplikasi (demo) (https://dev.contoh.example).
- **Modul/teknik yang dijalankan:** authz-matrix, cors, headers, injection, recon, webstack.
- **Metodologi:** Pengujian dijalankan secara otomatis dan non-destruktif terhadap target yang berwenang diuji. Acuannya OWASP Top 10 2021, OWASP ASVS, dan OWASP Risk Rating Methodology (severity = Likelihood x Impact). Tooling yang digunakan OWASP ZAP, Trivy, dan testssl.sh, ditambah rangkaian regression test untuk access control, upload, dan password policy.

### Testing approach

**Approach:** Blackbox + Greybox

Pendekatan pengujian dibedakan menurut informasi yang tersedia bagi penguji (NIST SP 800-115, OWASP WSTG). Tabel ini menunjukkan perspektif yang benar-benar dijalankan pada pengujian ini, berdasarkan modul yang menghasilkan temuan.

| Approach | Executed | Modules | Definition |
|---|---|---|---|
| Blackbox | ✅ | cors, headers, injection, recon, webstack | Tanpa informasi internal dan tanpa kredensial; sistem diuji dari luar seperti pihak yang tidak dikenal. |
| Greybox | ✅ | authz-matrix | Dengan informasi parsial, yaitu akun uji per *role* dan atau spesifikasi API, sehingga akses terautentikasi dan otorisasi antar *role* ikut diuji. |
| Whitebox | ❌ | - | Dengan akses ke *source code* dan *dependency*; analisis statis (SAST, SCA, *secret* scan) menemukan kelemahan yang tidak terlihat dari luar. |

### Technology and Environment

*Detected* berarti dibaca langsung dari target oleh modul uji. *Declared* berarti dinyatakan oleh pemilik sistem dan tidak diverifikasi oleh pengujian. *Test tools* mencatat versi alat yang menghasilkan data laporan ini, agar hasil dapat ditelusuri dan diulang.

| Category | Value | Target | Origin | Source |
|---|---|---|---|---|
| Web server | nginx/1.18.0 | dev.contoh.example:443 | Detected | headers, webstack |
| Runtime/framework | PHP/8.1.2 | dev.contoh.example:443 | Detected | webstack |
| TLS protocol | TLSv1.3 (TLS_AES_256_GCM_SHA384) | dev.contoh.example:443 | Detected | headers |
| HTTP/2 | Supported | dev.contoh.example:443 | Detected | webstack |
| Web server | nginx/1.18.0 | dev.contoh.example:8001 | Detected | webstack |
| Database | PostgreSQL 16 | - | Declared | targets.yml |
| Cache | Redis 7 | - | Declared | targets.yml |

**Test tools**

| Tool | Version | Source |
|---|---|---|
| Security Audit Kit | 1.0.0 | CITATION.cff |
| Python | 3.12.3 | runtime |

## 3. Ringkasan Risiko

| ID | Alert | Risk | CVSS v3.1 | Confidence | Instance |
|---|---|---|---|---|---|
| SAK-001 | Kontrol akses rusak (role rendah membuka area terbatas) | 🔴 CRITICAL | 9.1 | High | 1 |
| SAK-002 | SQL Injection (A03) | 🟠 HIGH | 9.8 | High | 1 |
| SAK-003 | Web server versi rentan (CVE diketahui) | 🟠 HIGH | 7.5 | High | 1 |
| SAK-004 | Kredensial/secret bocor di source/aset | 🟠 HIGH | 8.6 | High | 1 |
| SAK-005 | CORS salah konfigurasi | 🟡 MEDIUM | 6.5 | High | 1 |
| SAK-006 | Header keamanan tidak diset | 🔵 LOW | 3.7 | High | 1 |

## 4. Rincian Temuan

### SAK-001 — 🔴 Kontrol akses rusak (role rendah membuka area terbatas)

- **Severity:** CRITICAL &nbsp; **CVSS v3.1 (indicative):** 9.1 — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N
- **Confidence:** High
- **Status:** Open
- **Source/plugin:** authz-matrix (`broken-access`)
- **Description:** Endpoint sensitif dapat diakses oleh role yang tidak berwenang karena otorisasi tidak ditegakkan di sisi server.
- **Tested instances (1):**

  | # | Tested endpoint | Context | HTTP | Evidence |
  |---|---|---|---|---|
  | 1 | `GET https://dev.contoh.example/api/admin/users` | GET /api/admin/users | 200 | Role 'user' menerima HTTP 200 pada endpoint khusus admin — otorisasi tidak ditegakkan di server. ![bukti](contoh-evidence.png) |

- **CVE/CWE:** -
- **Impact:** Peningkatan hak akses (privilege escalation), pembuatan/penghapusan akun, perubahan data kritikal — berpotensi pengambilalihan sistem.
- **Severity justification:** Likelihood tinggi (dapat dipicu oleh pengguna login biasa tanpa alat khusus) x Impact tinggi (kendali penuh fungsi admin).
- **Recommendation & sample fix:**
  - Tegakkan otorisasi di SISI SERVER pada setiap endpoint, bukan hanya menyembunyikan menu di klien.
  - Terapkan authorization middleware/guard sebelum handler, contoh pola:

  ```
      // middleware: tolak jika role tak termasuk daftar yang diizinkan
      if (!user.roles.intersects(endpoint.allowedRoles)) return deny(403);
  ```

  - Gunakan RBAC/ABAC terpusat; jadikan 'default deny' sebagai perilaku bawaan.
- **References:** OWASP A01:2021 Broken Access Control; OWASP ASVS V4 Access Control; BSSN Perban No.4/2021 Pasal 26 huruf c (persyaratan kontrol akses)

### SAK-002 — 🟠 SQL Injection (A03)

- **Severity:** HIGH &nbsp; **CVSS v3.1 (indicative):** 9.8 — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
- **Confidence:** High
- **Status:** Open
- **Source/plugin:** injection (`sql-injection`)
- **Description:** Input pengguna disusun langsung ke query SQL tanpa parameterisasi, sehingga penyerang dapat mengubah logika query (error-based, boolean-based, atau time-based).
- **Tested instances (1):**

  | # | Tested endpoint | Context | HTTP | Evidence |
  |---|---|---|---|---|
  | 1 | `GET https://dev.contoh.example/api/produk?id=1` | Parameter 'id' rentan SQL Injection (boolean-based) | 200 | Respons berbeda antara id=1 AND 1=1 dan id=1 AND 1=2 — indikasi SQLi. |

- **CVE/CWE:** -
- **Impact:** Pembacaan/perubahan data di luar wewenang, bypass autentikasi, hingga potensi RCE tergantung konfigurasi DBMS.
- **Severity justification:** Likelihood sedang–tinggi (vektor klasik, tooling melimpah) x Impact tinggi (kerahasiaan & integritas data). Deteksi otomatis wajib diverifikasi manual sebelum severity final dikunci.
- **Recommendation & sample fix:**
  - Gunakan prepared statement / parameterized query (bind parameter), jangan merangkai string query dari input.

  ```
      // Laravel: Model::where('x', $input) / DB::select('... = ?', [$input])
      // JANGAN DB::raw("... = '$input'").
  ```

  - Terapkan allowlist tipe/format input dan least-privilege pada akun DB.
  - Pakai ORM/query builder dengan benar; hindari raw query berisi input mentah.
- **References:** OWASP A03:2021 Injection; CWE-89 SQL Injection; OWASP Testing Guide WSTG-INPV-05

### SAK-003 — 🟠 Web server versi rentan (CVE diketahui)

- **Severity:** HIGH &nbsp; **CVSS v3.1 (indicative):** 7.5 — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Confidence:** High
- **Status:** Open
- **Source/plugin:** webstack (`server-vuln`)
- **Description:** Versi web server/komponen yang terdeteksi dari banner cocok dengan kerentanan yang telah terdaftar (CVE), mis. Apache mod_http2 atau NGINX HTTP/2.
- **Tested instances (1):**

  | # | Tested endpoint | Context | HTTP | Evidence |
  |---|---|---|---|---|
  | 1 | `GET https://dev.contoh.example/` | Versi rentan: nginx 1.18.0 | 200 | Banner Server mengekspos versi dengan CVE diketahui. |

- **CVE/CWE:** CVE-2026-123633
- **Impact:** Bergantung CVE-nya, berpotensi remote code execution, DoS, atau memory corruption pada server yang terekspos.
- **Severity justification:** Likelihood sedang (eksploit publik untuk CVE yang aktif) x Impact tinggi (RCE/DoS). Deteksi berbasis banner — keyakinan sedang, wajib dikonfirmasi ke advisory vendor.
- **Recommendation & sample fix:**
  - Update ke versi yang sudah diperbaiki sesuai advisory vendor (mis. Apache httpd 2.4.71+, NGINX 1.30.7+/1.31.9+).
  - Batasi exposure komponen yang rentan; terapkan mitigasi sementara (mis. WAF, nonaktifkan modul/fitur terkait bila memungkinkan).
  - Kosongkan banner versi (ServerTokens Prod / server_tokens off) agar tidak memudahkan fingerprint.
- **References:** OWASP A06:2021 Vulnerable and Outdated Components; CISA Known Exploited Vulnerabilities (KEV)

### SAK-004 — 🟠 Kredensial/secret bocor di source/aset

- **Severity:** HIGH &nbsp; **CVSS v3.1 (indicative):** 8.6 — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N
- **Confidence:** High
- **Status:** Open
- **Source/plugin:** recon (`leaked-secret`)
- **Description:** Kredensial/secret (API key, token, password) terdeteksi di source atau aset (trufflehog), berpotensi ter-commit ke repository.
- **Tested instances (1):**

  | # | Tested endpoint | Context | HTTP | Evidence |
  |---|---|---|---|---|
  | 1 | `app/config/prod.py` | secret: AWS Access Key | - | terverifikasi di app/config/prod.py — kredensial ter-commit ke repository. |

- **CVE/CWE:** -
- **Impact:** Secret yang bocor dapat dipakai menyalahgunakan layanan pihak ketiga, mengakses data, atau pivot ke sistem internal.
- **Severity justification:** Likelihood tinggi (mudah ditemukan via scanner otomatis) x Impact tinggi (akses langsung ke layanan/data). Terverifikasi = High.
- **Recommendation & sample fix:**
  - Cabut (revoke) dan rotasi segera secret yang bocor; anggap sudah terkompromi.
  - Hapus secret dari riwayat git (git filter-repo/BFG), bukan hanya commit terbaru.
  - Pindahkan secret ke environment variable / secret manager; jangan commit ke repo.
  - Pasang pre-commit hook (gitleaks/trufflehog) untuk mencegah kebocoran berulang.
- **References:** OWASP A07:2021 Identification and Authentication Failures; CWE-798 Use of Hard-coded Credentials; OWASP ASVS V2.10

### SAK-005 — 🟡 CORS salah konfigurasi

- **Severity:** MEDIUM &nbsp; **CVSS v3.1 (indicative):** 6.5 — CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N
- **Confidence:** High
- **Status:** Open
- **Source/plugin:** cors (`cors-misconfig`)
- **Description:** Konfigurasi CORS terlalu longgar: server memantulkan Origin apa pun ke Access-Control-Allow-Origin, atau memadukan wildcard dengan Access-Control-Allow-Credentials, atau menerima Origin 'null'.
- **Tested instances (1):**

  | # | Tested endpoint | Context | HTTP | Evidence |
  |---|---|---|---|---|
  | 1 | `GET https://dev.contoh.example/api/profil` | ACAO merefleksikan Origin + ACAC: true | 200 | CORS mengizinkan kredensial lintas-origin arbitrer. |

- **CVE/CWE:** -
- **Impact:** Situs jahat yang dibuka korban bisa mengirim request berkredensial ke API dan membaca responsnya — pencurian data terautentikasi lintas-origin.
- **Severity justification:** Likelihood sedang (butuh korban buka situs jahat sambil login) x Impact tinggi (baca data terautentikasi).
- **Recommendation & sample fix:**
  - Jangan pantulkan Origin mentah. Pakai allowlist origin yang tepercaya saja.
  - Contoh (pola backend):

  ```
      if (allowlist.includes(origin)) resp.header('Access-Control-Allow-Origin', origin);
  ```

  - Kalau butuh Access-Control-Allow-Credentials: true, Origin WAJIB spesifik, bukan '*' dan bukan hasil pantulan sembarangan.
  - Tolak Origin 'null'. Batasi method & header yang diizinkan seperlunya.
- **References:** OWASP A05:2021 Security Misconfiguration; OWASP ASVS V14 Configuration; BSSN Perban No.4/2021 huruf h (keamanan komunikasi)

### SAK-006 — 🔵 Header keamanan tidak diset

- **Severity:** LOW &nbsp; **CVSS v3.1 (indicative):** 3.7 — CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N
- **Confidence:** High
- **Status:** Open
- **Source/plugin:** headers (`missing-header`)
- **Description:** Security header respons tidak dikonfigurasi (atau header pembocor info seperti Server/X-Powered-By masih tampil).
- **Tested instances (1):**

  | # | Tested endpoint | Context | HTTP | Evidence |
  |---|---|---|---|---|
  | 1 | `GET https://dev.contoh.example/` | Content-Security-Policy tidak diset | 200 | Header CSP tidak ada — mitigasi XSS berkurang. |

- **CVE/CWE:** -
- **Impact:** Memudahkan clickjacking, MIME sniffing, XSS, dan fingerprinting server.
- **Severity justification:** Likelihood rendah–sedang x Impact rendah (umumnya enabler, bukan celah tunggal).
- **Recommendation & sample fix:**
  - Set header di reverse proxy/framework:

  ```
      Strict-Transport-Security: max-age=31536000; includeSubDomains
      Content-Security-Policy: default-src 'self'
      X-Content-Type-Options: nosniff
      X-Frame-Options: DENY
      Referrer-Policy: strict-origin-when-cross-origin
  ```

  - Kosongkan/hapus header Server dan X-Powered-By.
- **References:** OWASP A05:2021 Security Misconfiguration; OWASP Secure Headers Project

### Kontrol yang Lolos (PASS: 2)

Pemeriksaan yang diuji dan berperilaku benar (bukan temuan) — bukti cakupan uji.

| Pemeriksaan | Modul | Tested endpoint | HTTP |
|---|---|---|---|
| GET /api/admin/users (role admin) | authz-matrix | `GET https://dev.contoh.example/api/admin/users` | 200 |
| Strict-Transport-Security diset | headers | `GET https://dev.contoh.example/` | 200 |

## 5. Daftar CVE

| CVE | Paket/Lokasi | Severity |
|---|---|---|
| CVE-2026-123633 | Versi rentan: nginx 1.18.0 | 🟠 HIGH |

## 6. Lampiran

**Tooling & acuan.** OWASP ZAP (DAST); Trivy (SCA/CVE); semgrep (SAST); gitleaks (secret); testssl.sh (TLS); runner internal Security Audit Kit (authz, mass-assignment, upload, auth-policy, client-leak, cors, open-redirect, webstack, injection). Acuan: OWASP Top 10 2021, OWASP API Security Top 10 2023, OWASP ASVS, OWASP Risk Rating Methodology.

**Catatan CVSS.** Skor CVSS bersifat indikatif (pemetaan kualitatif dari OWASP Risk Rating + vektor v3.1 representatif per jenis temuan); skor+vektor final tetap perlu diverifikasi manual per konteks target.

**Batasan & pertanggungjawaban.** Laporan ini merupakan hasil automation, bukan pengganti pentest manual. Temuan scanner (misalnya ZAP) dapat berupa false positive dan wajib diverifikasi sebelum severity final ditetapkan. Celah logika bisnis hanya terdeteksi apabila test-nya ditulis secara khusus. Cakupan pengujian terbatas pada target dan endpoint yang dikonfigurasi saat dijalankan. Uji destruktif (mis. mass-assignment) menulis ke target lalu DIPULIHKAN otomatis ke keadaan semula sebagai fase terakhir setelah laporan ini dibuat; log pemulihan ada di reports/rollback.json, dan `python audit.py rollback` memulihkan ulang bila perlu.

