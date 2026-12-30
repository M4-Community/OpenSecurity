# Changelog

Semua perubahan penting pada proyek ini didokumentasikan di file ini.
Format mengikuti Keep a Changelog, versi mengikuti Semantic Versioning.

## [Unreleased]

## [1.1.0] - YYYY-MM-DD

### Added
- Dukungan distribusi dan eksekusi lewat `uv`: `pyproject.toml`, `uv.lock`, entry point `opensecurity`.
- Mode UI `auto | plain | rich | live`, termasuk dashboard sesi untuk mode `live`.
- Registry provider multi-preset dengan preset `Custom (OpenAI-compatible)`.
- Perintah `--version`, `--provider-list`, `--provider-add`, `--provider-remove`, `--provider-test`.
- `PROVIDERS.md`, `SECURITY.md`, `.env.example`, `tools/migrate_env.py`, dan test suite.

### Changed
- Nomor versi disatukan ke satu konstanta; `3.0.0` di kode dan `1.0.0` di README tidak dipakai lagi.
- Label provider "OpenAI" diganti "Custom (OpenAI-compatible)" untuk endpoint non-OpenAI.
- Bagian instalasi README memakai `uv` sebagai jalur utama.
- `Endpoint` dipindah ke `providers.py` agar bisa diuji terpisah.

### Fixed
- `CUSTOM_*` tidak lagi disimpan sebagai `kind="openai"`, jadi bisa dibedakan dari OpenAI resmi.
- Key provider didaftarkan di `REDACT_KEYS` sehingga tidak bocor ke log dan laporan.

### Migration
- Jalankan `uv sync`. `.env` lama tetap terbaca. Migrasi manual opsional:
  `uv run python tools/migrate_env.py --dry-run` lalu tanpa `--dry-run`.
  Lihat `PROVIDERS.md`.

## [1.0.0] - sebelumnya
- Rilis awal.
