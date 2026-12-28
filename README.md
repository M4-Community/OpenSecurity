# OpenSecurity

**Platform assessment keamanan ofensif berbasis multi-agen dengan jejak bukti yang dapat diaudit.**

Versi 1.0.0 · Status: stabil · Lisensi: MIT · Python 3.9+

---

## Pemberitahuan Hukum

OpenSecurity melakukan pengujian aktif terhadap aset yang ditunjuk pengguna: resolusi DNS,
permintaan HTTP, pemindaian port, pengujian parameter, hingga eksekusi perintah shell lokal.
Seluruh aktivitas dijalankan dari stasiun kerja operator dan hanya menyentuh target yang
dideklarasikan pada konfigurasi sesi.

Pengujian aktif terhadap sistem pihak ketiga mensyaratkan otorisasi tertulis. Pastikan
surat tugas, kontrak, atau persetujuan pemilik aset tersedia sebelum eksekusi. Untuk aset
publik, rujuk kebijakan *bug bounty* atau *responsible disclosure* yang berlaku.

Perangkat lunak disediakan apa adanya tanpa jaminan, termasuk jaminan kelayakan untuk
tujuan tertentu maupun tidak adanya gangguan layanan.

---

## Ringkasan

OpenSecurity mengotomasi siklus assessment keamanan mulai dari perencanaan, pemetaan
permukaan serangan, analisis infrastruktur, pengujian kerentanan, verifikasi independen,
hingga penyusunan laporan. Setiap observasi direkam sebagai bukti ber-hash dan setiap
keputusan agen tercatat pada log audit.

Alat ini dirancang untuk pekerjaan profesional: konsultan keamanan, tim *red team* internal,
audit kepatuhan, dan pengujian pra-rilis. Fokusnya bukan sekadar menemukan anomali, tetapi
menghasilkan artefak yang dapat dipertanggungjawabkan secara prosedural.

## Prinsip Desain

1. **Otorisasi lebih dulu.** Target dan lingkup dideklarasikan sebelum eksekusi.
2. **Setiap aksi dapat dilacak.** Tidak ada operasi yang berjalan tanpa entri audit.
3. **Bukti berintegritas.** Observasi disegel dengan SHA-256 dan disimpan lokal.
4. **Klaim harus terbukti.** Temuan tanpa bukti pendukung ditandai `unverified`, bukan dilaporkan sebagai fakta.
5. **Verifikasi terpisah.** Agen investigator menilai ulang temuan secara independen dari agen penemu.
6. **Keandalan operasional.** Rantai fallback model menjaga sesi panjang tetap berjalan saat satu penyedia bermasalah.

## Fitur

- Orkestrasi multi-agen dengan pemisahan tugas: perencana, tim permukaan, tim infrastruktur, tim penyerang spesialis, investigator, dan pelapor.
- Tujuh spesialisasi pengujian: XSS, SQLi, autentikasi, otorisasi, CSRF, penanganan berkas, dan salah konfigurasi.
- Tool eksekusi nyata: HTTP client, DNS, inspeksi TLS, pemindaian header, pemetaan port, penemuan konten, fingerprint teknologi, crawling, uji kredensial terbatas, shell lokal, serta pembungkus `nmap` dan `nuclei`.
- Ledger bukti dengan hash SHA-256 dan berkas artefak terpisah.
- Log audit append-only berisi aktor, aksi, dan hasil evaluasi izin.
- Rantai fallback lintas penyedia model dengan cooldown dan rotasi otomatis.
- Redaksi kredensial otomatis pada log dan keluaran.
- Tiga tingkat penegakan lingkup, termasuk mode operasi tanpa gesekan.
- Laporan akhir `HASIL.md` dengan pemisahan tegas antara temuan terkonfirmasi, belum terverifikasi, dan ditolak.

## Arsitektur

```text
                 +---------------------------+
                 |     Operator / CLI        |
                 +-------------+-------------+
                               |
                 +-------------v-------------+
                 |     Permission Engine     |  evaluasi izin + audit
                 +-------------+-------------+
                               |
                 +-------------v-------------+
                 |        Orchestrator       |  antrean, prioritas, batas
                 +--+--------+--------+---+-+
                    |        |        |   |
              Planner   Main Team  Feedback |
                    |        |        |     |
        +-----------+--------+--------+-----+-----------+
        |           |        |        |                 |
   Research      Cyber   Attacker(s)  Investigator   Reporter
        |           |        |        |                 |
        +-----------+--------+--------+-----------------+
                               |
                 +-------------v-------------+
                 |  Shared Context + Ledger  |
                 |  evidence | findings | KB |
                 +-------------+-------------+
                               |
                    sessions/<id>/ (lokal)
