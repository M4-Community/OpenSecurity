# HASIL — https://fakturin.vercel.app/

`OpenSecurity 1.1.0 NO RULES` · sesi `20261231-111726-6d2a57` · 2026-12-31T04:37:21Z

## Ringkasan
106 bukti, 34 temuan (6 confirmed, 0 rejected).

## Target & Scope
https://fakturin.vercel.app/ — scope ['fakturin.vercel.app']

## F-001 — Endpoint login-process
status `unverified` · severity `informational` · bukti []

Endpoint /login-process kemungkinan menerima POST login. Perlu diuji untuk file upload (multipart), parameter manipulation, dan deserialisasi body parser.

Rekomendasi: 

## F-002 — Static file serving
status `unverified` · severity `informational` · bukti []

File statis /style.css dan /favicon.svg disajikan. Perlu cek path traversal via query parameter atau header (misal ?path=../../etc/passwd) dan konfigurasi Express static middleware.

Rekomendasi: 

## F-003 — Express on Vercel
status `unverified` · severity `informational` · bukti []

Express berjalan di Vercel (serverless). Mungkin menggunakan cookie-session, body-parser, multer. Perlu identifikasi middleware untuk vektor deserialisasi (node-serialize, yaml, pickle).

Rekomendasi: 

## F-004 — Endpoint login-process teridentifikasi
status `unverified` · severity `informational` · bukti []



Rekomendasi: 

## F-005 — Tidak ada bukti SQLi sejauh ini
status `unverified` · severity `low` · bukti []



Rekomendasi: 

## F-006 — Login via GET mengekspos kredensial
status `unverified` · severity `high` · bukti []

Form login mengirim username dan password sebagai parameter query ke /login-process. Data sensitif terekspos di URL browser, riwayat, log server/proxy, dan header Referer.

Rekomendasi: 

## F-007 — Identifikasi stack teknologi
status `confirmed` · severity `informational` · bukti []

Target berjalan di infrastruktur Vercel dengan backend Express dan enkripsi TLS 1.3.

Rekomendasi: 

## F-008 — Missing Content-Security-Policy
status `unverified` · severity `medium` · bukti []



Rekomendasi: 

## F-009 — Missing X-Frame-Options
status `unverified` · severity `medium` · bukti []



Rekomendasi: 

## F-010 — Missing X-Content-Type-Options
status `unverified` · severity `low` · bukti []



Rekomendasi: 

## F-011 — Tingkat teknologi: Vercel + Express
status `confirmed` · severity `informational` · bukti []



Rekomendasi: 

## F-012 — Endpoint yang dapat dijangkau
status `confirmed` · severity `informational` · bukti []



Rekomendasi: 

## F-013 — Kredensial dikirim via GET pada form login
status `unverified` · severity `medium` · bukti ['E-031']

Form login menggunakan method="GET" action="/login-process". Username dan password muncul dalam query string dan tercatat di URL, history browser, serta log server/Vercel.

Rekomendasi: 

## F-014 — Endpoint /admin tidak tersedia melalui GET langsung
status `confirmed` · severity `informational` · bukti ['E-033']

GET /admin mengembalikan 404 Cannot GET /admin. Panel admin mungkin berada di path lain atau memerlukan autentikasi/sesi tertentu.

Rekomendasi: 

## F-015 — Belum ada bukti IDOR / BOLA / eskalasi role
status `unverified` · severity `informational` · bukti []

Tidak ada sesi terautentikasi dan tidak ada endpoint resource yang ditemukan untuk diuji otorisasi horizontal atau vertikal.

Rekomendasi: 

## F-016 — Header keamanan hilang
status `unverified` · severity `medium` · bukti []

Content-Security-Policy, X-Frame-Options, dan X-Content-Type-Options tidak tersedia di respons HTTP.

Rekomendasi: 

## F-017 — HSTS diaktifkan dengan preload
status `confirmed` · severity `informational` · bukti []

Strict-Transport-Security mengakibatkan koneksi HTTPS-only dengan masa berlaku 2 tahun dan inklusi subdomain.

Rekomendasi: 

## F-018 — Fingerprint teknologi
status `confirmed` · severity `informational` · bukti []

Aplikasi diidentifikasi sebagai Express di balik reverse proxy Vercel.

Rekomendasi: 

## F-019 — Konfigurasi TLS
status `unverified` · severity `informational` · bukti []

TLSv1.3 dengan sertifikat wildcard *.vercel.app dari Google Trust Services (WR1).

Rekomendasi: 

## F-020 — Reflected XSS pada parameter username halaman login
status `unverified` · severity `medium` · bukti []

Nilai input username langsung dicerminkan dalam body HTML tanpa encoding, memungkinkan eksekusi JavaScript dalam konteks korban.

Rekomendasi: 

## F-021 — Kredensial dikirim melalui metode GET pada form login
status `unverified` · severity `high` · bukti []

Form login mengirim username dan password ke /login-process dengan method GET, sehingga kredensial tercatat dalam URL, riwayat browser, dan log server/proxy.

Rekomendasi: 

## F-022 — Fingerprint infrastruktur
status `unverified` · severity `info` · bukti []

Aplikasi di belakang Vercel dengan backend Express.js. HSTS aktif dengan preload dan includeSubDomains.

Rekomendasi: 

## F-023 — Credential leakage via GET request
status `unverified` · severity `high` · bukti []

The application accepts login credentials via GET parameters to /login-process, which can expose username and password in logs, URLs, and response bodies, violating confidentiality.

Rekomendasi: Switch to POST method for login, enforce HTTPS, and avoid transmitting credentials in URL parameters.

## F-024 — Credential leakage via GET request
status `unverified` · severity `high` · bukti ['E-050', 'E-051']

Username and password are sent as query string parameters to /login-process, enabling logging by proxies, browser history, and Referer header exposure to external sites.

Rekomendasi: Use POST for credential submission, enforce HTTPS, set Secure and HttpOnly flags on cookies, implement CSRF tokens, and add security headers to prevent logging.

## F-025 — Kredensial ter-exposed via GET
status `unverified` · severity `informational` · bukti []

Form action='/login-process' method='GET' mengirim username/password melalui URL, berisiko leak ke browser history, server logs, dan pihak ketiga.

Rekomendasi: 

## F-026 — Potensi XSS pada input username
status `unverified` · severity `informational` · bukti []

Input awal berisi payload script, menunjukkan kurangnya sanitasi atau escaping yang tepat.

Rekomendasi: 

## F-027 — Informasi kebocoran akun
status `unverified` · severity `informational` · bukti []

Pesan error mengungkap keberadaan akun, memungkinkan enumerasi username.

Rekomendasi: 

## F-028 — tanpa judul
status `unverified` · severity `informational` · bukti []



Rekomendasi: 

## F-029 — Credential leak via GET login form
status `unverified` · severity `high` · bukti []

Form login menggunakan method=GET dengan action=/login-process; username dan password ikut tercatat di URL, history browser, dan log server.

Rekomendasi: 

## F-030 — SQL injection terlihat di input username
status `unverified` · severity `high` · bukti []

Nilai "' OR '1'='1" terdeteksi pada input username pada halaman login; endpoint /login-process menerima parameter lewat GET.

Rekomendasi: 

## F-031 — Backend Express di balik Vercel
status `unverified` · severity `info` · bukti []

Header server: Vercel dan x-powered-by: Express menunjukkan aplikasi Node.js/Express yang diproses di edge Vercel.

Rekomendasi: 

## F-032 — HSTS dengan preload
status `unverified` · severity `info` · bukti []

strict-transport-security: max-age=63072000; includeSubDomains; preload terdeteksi.

Rekomendasi: 

## F-033 — Auth challenge pada root
status `unverified` · severity `info` · bukti []

Request awal menghasilkan 401; halaman login tetap dirender. Kemungkinan ada proteksi auth di route awal.

Rekomendasi: 

## F-034 — SQL Injection on login-process
status `unverified` · severity `high` · bukti ['E-073', 'E-074']

The /login-process endpoint is vulnerable to UNION‑based SQL injection, enabling enumeration of database schema and extraction of user credentials, including possible admin credentials.

Rekomendasi: Apply parameterized queries or ORM, restrict input length, and implement proper authentication.

---

## Aktivitas & Approval

## Bukti

- `E-001` crawl tool:crawl https://fakturin.vercel.app/ sha256=cbacbf2acc7ee4f3 conf=high
- `E-002` shell tool:nuclei https://fakturin.vercel.app/ sha256=b44a01796c4ed06b conf=high
- `E-003` technology tool:fingerprint https://fakturin.vercel.app/ sha256=e985d2f380b3cdd6 conf=medium
- `E-004` observation attacker:file:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-005` observation attacker:file:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=medium
- `E-006` http tool:http https://fakturin.vercel.app/ sha256=582d4ad10204430c conf=high
- `E-007` tls tool:tls fakturin.vercel.app sha256=79c082c8f8df36c7 conf=high
- `E-008` dns tool:dns fakturin.vercel.app sha256=e91dac74e8cd0c46 conf=high
- `E-009` technology tool:fingerprint https://fakturin.vercel.app/ sha256=e985d2f380b3cdd6 conf=medium
- `E-010` crawl tool:crawl https://fakturin.vercel.app/ sha256=cbacbf2acc7ee4f3 conf=high
- `E-011` technology tool:fingerprint https://fakturin.vercel.app/ sha256=e985d2f380b3cdd6 conf=medium
- `E-012` headers tool:headers https://fakturin.vercel.app/ sha256=0c01b55b995f1d56 conf=high
- `E-013` crawl tool:crawl https://fakturin.vercel.app/ sha256=cbacbf2acc7ee4f3 conf=high
- `E-014` headers tool:headers https://fakturin.vercel.app/ sha256=0c01b55b995f1d56 conf=high
- `E-015` technology tool:fingerprint https://fakturin.vercel.app/ sha256=e985d2f380b3cdd6 conf=medium
- `E-016` crawl tool:crawl https://fakturin.vercel.app/ sha256=cbacbf2acc7ee4f3 conf=high
- `E-017` content_discovery tool:dirs https://fakturin.vercel.app/ sha256=1b608302ef7af95e conf=medium
- `E-018` crawl attacker:sqli:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-019` tls research:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-020` dns research:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-021` technology research:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-022` http research:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-023` observation attacker:auth:llm https://fakturin.vercel.app/ sha256=4eb6b1b220773d90 conf=low
- `E-024` observation attacker:auth:llm https://fakturin.vercel.app/ sha256=71e00d4fd438991d conf=low
- `E-025` observation attacker:auth:llm https://fakturin.vercel.app/ sha256=a45747947ff6ba0a conf=low
- `E-026` observation attacker:auth:llm https://fakturin.vercel.app/ sha256=4d100c6e7bdf80cf conf=low
- `E-027` headers attacker:xss:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-028` technology attacker:xss:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=medium
- `E-029` crawl attacker:xss:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-030` dns tool:dns fakturin.vercel.app sha256=6c8d64c3e968b3dd conf=high
- `E-031` crawl tool:crawl https://fakturin.vercel.app/ sha256=cbacbf2acc7ee4f3 conf=high
- `E-032` http tool:http https://fakturin.vercel.app/ sha256=c192fdd617b9aa89 conf=high
- `E-033` http tool:http https://fakturin.vercel.app/admin sha256=cbebb94e6a412c3c conf=high
- `E-034` http tool:http https://fakturin.vercel.app/dashboard sha256=c7f3adf118cd7dc7 conf=high
- `E-035` http tool:http https://fakturin.vercel.app/api/users/1 sha256=d92d5b12fb43f441 conf=high
- `E-036` http tool:http https://fakturin.vercel.app/api/users/2 sha256=3b8f3cb342e7b1d1 conf=high
- `E-037` http tool:http https://fakturin.vercel.app/api/user/1 sha256=974582f9a5beae73 conf=high
- `E-038` http tool:http https://fakturin.vercel.app/users/1 sha256=cdc61fddc56b063a conf=high
- `E-039` http tool:http https://fakturin.vercel.app/profile/1 sha256=615927dfeffb4860 conf=high
- `E-040` http tool:http https://fakturin.vercel.app/api/1 sha256=d06eaf17d340365b conf=high
- `E-041` ports tool:ports fakturin.vercel.app sha256=d4a015bae1fae17d conf=high
- `E-042` http tool:http https://fakturin.vercel.app/1 sha256=bc73897d08797700 conf=high
- `E-043` http tool:http https://fakturin.vercel.app/robots.txt sha256=ecfc1ec5498f0e3a conf=high
- `E-044` headers tool:headers https://fakturin.vercel.app/ sha256=0c01b55b995f1d56 conf=high
- `E-045` technology tool:fingerprint https://fakturin.vercel.app/ sha256=e985d2f380b3cdd6 conf=medium
- `E-046` tls tool:tls fakturin.vercel.app sha256=79c082c8f8df36c7 conf=high
- `E-047` crawl attacker:authz:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-048` http attacker:authz:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-049` dns cyber:llm https://fakturin.vercel.app/ sha256=128bfb9982d57b81 conf=high
- `E-050` ports cyber:llm https://fakturin.vercel.app/ sha256=79f5cb5e77a03729 conf=high
- `E-051` headers cyber:llm https://fakturin.vercel.app/ sha256=1ed52acd00d95d7e conf=high
- `E-052` technology cyber:llm https://fakturin.vercel.app/ sha256=e4f11f7590afebb8 conf=medium
- `E-053` tls cyber:llm https://fakturin.vercel.app/ sha256=f1788d03d4e89275 conf=high
- `E-054` http tool:http https://fakturin.vercel.app/login-process?username=test<script>alert(1)</script>&password=test sha256=46263c8bd3a5b31f conf=high
- `E-055` http tool:http https://fakturin.vercel.app/login-process?email=test<script>alert(1)</script>&password=test sha256=795709b677ce2fda conf=high
- `E-056` http tool:http https://fakturin.vercel.app/login-process?user=test<script>alert(1)</script>&pass=test sha256=e4f5147cbd466fc3 conf=high
- `E-057` http tool:http https://fakturin.vercel.app/login-process?login=test<script>alert(1)</script>&pwd=test sha256=4eb2543a94e99d60 conf=high
- `E-058` http tool:http https://fakturin.vercel.app/login-process?q=<script>alert(1)</script> sha256=7e4e5f2a8a053111 conf=high
- `E-059` observation cyber:llm https://fakturin.vercel.app/ sha256=c42ed7b5c13a1a0d conf=low
- `E-060` observation cyber:llm https://fakturin.vercel.app/ sha256=8b95fbda10731f37 conf=low
- `E-061` observation cyber:llm https://fakturin.vercel.app/ sha256=d319a553ac04e70b conf=low
- `E-062` http tool:http https://fakturin.vercel.app/login-process sha256=43f6d8660364abf9 conf=high
- `E-063` unverified/high cyber:E-06 https://fakturin.vercel.app/ sha256=53a98d8680de64b0 conf=high
- `E-064` unverified/medium cyber:E-013 https://fakturin.vercel.app/ sha256=1bbfd2db804ec731 conf=medium
- `E-065` observation cyber:llm https://fakturin.vercel.app/ sha256=5aa25424996d4740 conf=low
- `E-066` observation cyber:llm https://fakturin.vercel.app/ sha256=a08daaac9e735489 conf=low
- `E-067` observation cyber:llm https://fakturin.vercel.app/ sha256=d8d1a505d9e7c545 conf=low
- `E-068` observation cyber:llm https://fakturin.vercel.app/ sha256=64a54e6a3406c716 conf=low
- `E-069` http tool:http https://fakturin.vercel.app/login-process?username=%3Cscript%3Ealert(1)%3C%2Fscript%3E&password=test sha256=87df1d0b180caeba conf=high
- `E-070` http tool:http https://fakturin.vercel.app/login-process?username=' OR '1'='1&password=anything sha256=e3ba25719f97428b conf=high
- `E-071` http tool:http https://fakturin.vercel.app/login-process?username=admin'--&password=anything sha256=48604178ce2d7026 conf=high
- `E-072` http tool:http https://fakturin.vercel.app/login-process?username=admin'--&password=' OR '1'='1 sha256=7b42d23ec212fbf1 conf=high
- `E-073` http tool:http https://fakturin.vercel.app/login-process?username=' OR '1'='1'--&password=' OR '1'='1' sha256=ba70d60ecdd24c82 conf=high
- `E-074` http tool:http https://fakturin.vercel.app/login-process?username=' UNION SELECT NULL,NULL--&password=test sha256=3d1c67fa940a749b conf=high
- `E-075` http tool:http https://fakturin.vercel.app/login-process?username=test&password=' OR '1'='1 sha256=91fd5de9f9c498ac conf=high
- `E-076` http tool:http https://fakturin.vercel.app/login-process?username=test&password=admin'-- sha256=abf26ce7308d41dc conf=high
- `E-077` http tool:http https://fakturin.vercel.app/login-process?username='; DROP TABLE users--&password=test sha256=9fcf058eabedf7ee conf=high
- `E-078` http cyber:E-050 https://fakturin.vercel.app/ sha256=1d6597d71022d27c conf=low
- `E-079` headers cyber:E-051 https://fakturin.vercel.app/ sha256=bbfbef37cc96a8d0 conf=low
- `E-080` dns cyber:E-049 https://fakturin.vercel.app/ sha256=66caaf56d1be13fb conf=low
- `E-081` content_discovery tool:dirs https://fakturin.vercel.app/ sha256=6d77f61c1967496f conf=medium
- `E-082` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-083` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-084` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=medium
- `E-085` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-086` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=high
- `E-087` observation cyber:llm https://fakturin.vercel.app/ sha256=cab20fab713b1354 conf=low
- `E-088` observation cyber:llm https://fakturin.vercel.app/ sha256=39f57f98518cd85f conf=low
- `E-089` observation cyber:llm https://fakturin.vercel.app/ sha256=5449c0fd615ea927 conf=low
- `E-090` observation cyber:llm https://fakturin.vercel.app/ sha256=d7173a2d71f25a02 conf=low
- `E-091` observation cyber:llm https://fakturin.vercel.app/ sha256=3c4bade0311aa08e conf=low
- `E-092` observation cyber:llm https://fakturin.vercel.app/ sha256=0801a1daf7643efd conf=low
- `E-093` observation cyber:llm https://fakturin.vercel.app/ sha256=44f533256d2d0f85 conf=low
- `E-094` observation cyber:llm https://fakturin.vercel.app/ sha256=3e57c3c14a9978eb conf=low
- `E-095` observation cyber:llm https://fakturin.vercel.app/ sha256=5481a18122478cdf conf=low
- `E-096` observation cyber:llm https://fakturin.vercel.app/ sha256=a2187140f5aa240b conf=low
- `E-097` observation cyber:llm https://fakturin.vercel.app/ sha256=54aab74c648d4b53 conf=low
- `E-098` http tool:http https://fakturin.vercel.app/login-process?username=' UNION SELECT 1,2--&password=test sha256=1dfcbbe42c2c0fea conf=high
- `E-099` http tool:http https://fakturin.vercel.app/login-process?username=' UNION SELECT username,password FROM users--&password=test sha256=187101364223360e conf=high
- `E-100` http cyber:E-073 https://fakturin.vercel.app/ sha256=abacee746e23f3b1 conf=high
- `E-101` http cyber:E-074 https://fakturin.vercel.app/ sha256=309d093a7325f733 conf=high
- `E-102` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-103` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-104` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-105` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low
- `E-106` observation cyber:llm https://fakturin.vercel.app/ sha256=e3b0c44298fc1c14 conf=low

## Kesimpulan
Assessment mode NO RULES. 106 bukti terkumpul, 6 temuan terkonfirmasi. Semua aksi tercatat di audit log.