```markdown
# UPDATE.md — OpenSecurity v1.1.0

Brief kerja untuk Claude Code. Baca seluruh dokumen sampai habis sebelum menyentuh file
apa pun. Kerjakan berurutan, satu fase per commit. Jangan gabung fase, jangan loncat fase,
jangan lanjut kalau gate sebuah fase belum hijau.

- Repo: `M4-Community/OpenSecurity` (branch `main`)
- Baseline commit: `73c1c83`
- Isi repo saat ini: `opensecurity.py` (73 KB, single-file), `requirements.txt`,
  `README.md`, `LICENSE.txt`. Tidak ada `pyproject.toml`, `tests/`, `.gitignore`.
- Target rilis: **v1.1.0**
- Lisensi: MIT (tetap)

---

# 1. Konteks

v1.0.0 stabil dan sudah dipakai. Tiga masalah nyata yang harus diselesaikan rilis ini.

## 1.1 Distribusi

Pengguna berulang kali meminta jalur install berbasis `uv` supaya tidak perlu mengurus venv
manual. Paketnya juga belum layak dipasang: tidak ada `pyproject.toml`, tidak ada entry
point, `requirements.txt` adalah satu-satunya sumber dependensi, dan program hanya bisa
dijalankan lewat `python opensecurity.py`.

## 1.2 Versi tidak konsisten

Dua nomor versi saling bertabrakan:

| Lokasi | Nilai sekarang |
|---|---|
| `README.md` baris versi | `1.0.0` |
| `requirements.txt` header | `3.0.0` |
| `opensecurity.py` → `VERSION` | `3.0.0` |
| `opensecurity.py` → `UA` | `OpenSecurity/3.0.0` |
| `opensecurity.py` docstring modul | `OpenSecurity 3.0.0 - "NO RULES" Edition` |

Tidak ada sumber kebenaran. Rilis 1.1.0 menyatukan semuanya ke satu konstanta.

## 1.3 Provider sempit dan menyesatkan

`Config._load_chain()` hanya mengenal empat jalur: `GEMINI_*`, `ANTHROPIC_*`, `OPENAI_*`,
`CUSTOM_*`. Yang terakhir disimpan sebagai `kind="openai"`, jadi "custom" tidak bisa
dibedakan dari OpenAI resmi. Di UI opsinya hanya berlabel **"OpenAI"**, sehingga pengguna
menyimpulkan endpoint OpenAI-compatible (OpenRouter, Groq, DeepSeek, Ollama, LM Studio,
vLLM, LiteLLM, proxy internal) tidak didukung. Padahal `HttpClient` sudah siap untuk apa pun
yang bicara `POST /chat/completions`.

Tujuan v1.1.0: distribusi lewat `uv`, UI terminal yang terbaca saat sesi panjang berjalan,
dan dukungan multi-provider eksplisit dengan label **`Custom (OpenAI-compatible)`**.

# 2. Non-goals

Jangan ubah kecuali disebut eksplisit di bawah:

- Logika agen, prompt sistem, orkestrasi, urutan fase, isi `SPECIALISTS`.
- `Evidence`, `Finding`, ledger SHA-256, `AuditLog`, `PermissionEngine`, `ScopeValidator`.
- `RefusalGuard`, rotasi rantai, mekanisme cooldown (hanya tampilan dan registry yang berubah).
- Data `SQLI_PAYLOADS`, `DIR_WORDLIST`, `CREDS`, `DEFAULT_PORTS`, `XSS_MARK`.
- Format `HASIL.md`, struktur `sessions/<id>/`, nama `context.json`.
- Perilaku `--target`, `--auto`, `--yes`, `--strict`.

Kalau refactor memaksa menyentuh salah satu poin di atas, tulis alasannya di commit body.

# 3. Aturan kerja

1. String yang dilihat pengguna → **Inggris**. Komentar kode, docstring internal, CHANGELOG,
   dan dokumen ini → **Indonesia**, ikut gaya `opensecurity.py` yang ada.
2. Tidak ada dependensi runtime baru. Dev dependency hanya `pytest` dan `ruff`.
3. Satu fase = satu commit. Conventional Commits, bahasa Inggris. Commit list lengkap ada di
   Lampiran C.
4. Setiap fase ditutup dengan menjalankan gate-nya. Gate merah = perbaiki dulu.
5. Jangan hapus `requirements.txt`. Jangan hapus kompatibilitas `.env` 1.0.0.
6. `python opensecurity.py` tanpa argumen tetap membuka menu interaktif.
7. Kalau dokumen ini bertabrakan dengan kode nyata, ikuti kode nyata dan catat penyimpangan
   di commit body.
8. Setelah setiap fase, jalankan `uv run ruff check .` dan pastikan tidak ada error baru.

---

# FASE 1 — Satu sumber kebenaran versi

**Tujuan:** semua nomor versi berasal dari satu konstanta; `--version` tersedia.

## 1.1 `version.py` (baru)

```python
# OpenSecurity - satu sumber kebenaran versi.
# Semua modul mengimpor dari sini; jangan tulis literal versi di tempat lain.

__version__ = "1.1.0"
```

## 1.2 `opensecurity.py`

1. Hapus literal `"3.0.0"` di `VERSION`, `UA`, dan docstring modul.
2. Tambah impor setelah blok stdlib: `from version import __version__`
3. Ubah definisi:
   ```python
   VERSION = __version__
   UA = f"{APP}/{VERSION} (+assessment)"
   ```
   `APP = "OpenSecurity"` tetap.
4. Docstring modul baris pertama → `OpenSecurity 1.1.0 - "NO RULES" Edition`.
   Baris `Jalankan: python opensecurity.py` diganti (bukan diduplikasi) menjadi:
   ```
   Jalankan (uv): uv run opensecurity.py
   Headless: uv run opensecurity.py --target https://x.tld --auto --yes
   ```
5. Di parser argparse:
   ```python
   p.add_argument("--version", action="version", version=f"{APP} {VERSION}")
   ```
6. `--version` diproses sebelum validasi target apa pun dan keluar dengan kode 0.

## 1.3 `README.md`

1. Baris `Version 1.0.0 · Status: stable · License: MIT · Python 3.9+` →
   `Version 1.1.0 · Status: stable · License: MIT · Python 3.9+`
2. Tambah bagian `## Compatibility` tepat setelah Legal Notice:

   | Dari | Status |
   |---|---|
   | `.env` 1.0.0 (`OPENAI_*`, `CUSTOM_*`, `PROVIDER_CHAIN`) | terbaca, termigrasi otomatis saat rantai disimpan ulang |
   | `sessions/` 1.0.0 | terbaca apa adanya |
   | `requirements.txt` + pip | masih didukung, lihat "Tanpa uv" |

3. Jangan menyebut nomor versi lain di badan README.

## 1.4 `requirements.txt`

1. Header → `# OpenSecurity 1.1.0 - runtime dependencies`
2. Tepat di bawahnya: `# Shim kompatibilitas. Sumber kebenaran: pyproject.toml`
3. Paket dan pin tidak berubah di fase ini.

## 1.5 `CHANGELOG.md` (baru)

```markdown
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
```

Tanggal diisi di Fase 6.

## 1.6 Gate Fase 1

```bash
uv run --with . python opensecurity.py --version      # -> OpenSecurity 1.1.0, exit 0
grep -rn "3\.0\.0" --include=*.py --include=*.md --include=*.txt .   # hanya CHANGELOG
grep -n "1\.0\.0" README.md                            # hanya baris Compatibility
```

Commit: `feat(version): single source of truth for version, add --version`

---

# FASE 2 — Paket & jalur `uv`

**Tujuan:** proyek bisa di-`uv sync`, di-`uv run`, dan dipasang sebagai console script.

## 2.1 `pyproject.toml` (baru, isi lengkap)

```toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "opensecurity"
dynamic = ["version"]
description = "Multi-agent offensive security assessment platform with an auditable evidence trail"
readme = "README.md"
requires-python = ">=3.9"
license = { file = "LICENSE.txt" }
authors = [{ name = "M4-Community" }]
keywords = ["security", "pentest", "vulnerability-scanner", "ai-agents", "cli", "recon"]
classifiers = [
  "Development Status :: 4 - Beta",
  "Environment :: Console",
  "Intended Audience :: Information Technology",
  "License :: OSI Approved :: MIT License",
  "Operating System :: OS Independent",
  "Programming Language :: Python :: 3",
  "Programming Language :: Python :: 3.9",
  "Programming Language :: Python :: 3.10",
  "Programming Language :: Python :: 3.11",
  "Programming Language :: Python :: 3.12",
  "Programming Language :: Python :: 3.13",
  "Topic :: Security",
]

dependencies = [
  "httpx>=0.27,<1",
  "dnspython>=2.6,<3",
  "python-dotenv>=1.0,<2",
  "rich>=13,<15",
]

[project.scripts]
opensecurity = "opensecurity:main"

[project.optional-dependencies]
http2 = ["httpx[http2]>=0.27,<1"]

[dependency-groups]
dev = ["pytest>=8", "ruff>=0.6"]

[tool.setuptools]
py-modules = ["opensecurity", "version", "providers", "ui"]

[tool.setuptools.dynamic]
version = { attr = "version.__version__" }

[tool.ruff]
line-length = 100
target-version = "py39"

[tool.ruff.lint]
select = ["E", "F", "W", "I"]

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-q"
```

`providers` dan `ui` didaftarkan walau filenya baru ada di Fase 3–4. Buat stub kosong
berisi docstring sekarang agar `uv build` tidak gagal.

## 2.2 `main()` sebagai entry point

1. Signature: `def main(argv: list[str] | None = None) -> int:`
2. Di dalam: `args = parser.parse_args(argv)`
3. Semua jalur keluar mengembalikan `int`. Blok bawah: `raise SystemExit(main())`
4. Tanpa argumen → menu interaktif, exit 0 setelah selesai.

## 2.3 File pendukung

`.python-version` → `3.12`

`.gitignore`:
```
.venv/
__pycache__/
*.pyc
.env
.pytest_cache/
.ruff_cache/
dist/
build/
*.egg-info/
sessions/
HASIL.md
docs/*.gif
```

`Makefile`:
```make
.PHONY: install run lint fmt test
install: ; uv sync
run: ; uv run opensecurity.py
lint: ; uv run ruff check .
fmt: ; uv run ruff format .
test: ; uv run pytest
```

## 2.4 `.env.example` (isi lengkap)

```dotenv
# OpenSecurity 1.1.0 - contoh konfigurasi
# Salin: cp .env.example .env  lalu isi. JANGAN commit .env.
#
# Format rantai: OS_PROVIDER_<N>_* — N = urutan fallback (1 = prioritas tertinggi).
# Preset: openai | anthropic | gemini | openrouter | groq | deepseek | mistral
#         | xai | together | ollama | lmstudio | custom
# BASE_URL hanya wajib untuk preset "custom".

# --- Endpoint 1: contoh OpenAI-compatible (OpenRouter) ---
OS_PROVIDER_1_PRESET=openrouter
OS_PROVIDER_1_MODEL=anthropic/claude-sonnet-4.5
OS_PROVIDER_1_API_KEY=sk-or-...

# --- Endpoint 2: contoh lokal, tanpa key (Ollama) ---
OS_PROVIDER_2_PRESET=ollama
OS_PROVIDER_2_MODEL=qwen2.5-coder:14b

# --- Endpoint 3: endpoint sendiri / proxy internal / vLLM / LiteLLM ---
# OS_PROVIDER_3_PRESET=custom
# OS_PROVIDER_3_BASE_URL=https://llm.internal/v1
# OS_PROVIDER_3_MODEL=my-model
# OS_PROVIDER_3_API_KEY=...

# --- Knob perilaku (opsional, default di kode) ---
# OS_TEMPERATURE=0.35
# OS_MAX_TOKENS=4096
# OS_TIMEOUT=25
# OS_CONCURRENCY=4
# OS_RPS=3
# OS_MAX_ROUNDS=4
# OS_MAX_REQUESTS=800
# OS_MAX_SHELL=120
# OS_STRICT=0
# OS_AUTO_APPROVE=1
# OS_RAW=1
```

## 2.5 `README.md` — bagian instalasi diganti total

````markdown
## Install

Prasyarat: [uv](https://docs.astral.sh/uv/) dan Python 3.9+.

```bash
git clone https://github.com/M4-Community/OpenSecurity.git
cd OpenSecurity
uv sync
uv run opensecurity.py
```

Sekali jalan tanpa clone:

```bash
uvx --from git+https://github.com/M4-Community/OpenSecurity opensecurity
```

Pasang sebagai perintah global:

```bash
uv tool install git+https://github.com/M4-Community/OpenSecurity
opensecurity --version
```

### Tanpa uv

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python opensecurity.py
```

### Biner sistem (opsional)

`nmap` dan `nuclei` dipanggil bila ada di `PATH`; tanpa keduanya aplikasi tetap jalan.

- Debian/Ubuntu: `sudo apt install nmap && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`
- macOS: `brew install nmap nuclei`
````

## 2.6 `requirements.txt`

Samakan isi dengan `dependencies` di `pyproject.toml`, tambah komentar
`# disamakan dengan pyproject.toml — jangan edit manual`.

## 2.7 Gate Fase 2

```bash
uv lock                                    # uv.lock terbentuk, ikut di-commit
uv sync
uv run opensecurity.py --version           # OpenSecurity 1.1.0
uv build                                   # wheel + sdist jadi
uv run --isolated --with dist/*.whl opensecurity --version
```

Commit: `build: add pyproject.toml, uv workflow, and console entry point`

---

# FASE 3 — UI

**Tujuan:** UI terbaca untuk sesi panjang, tanpa gimmick, tanpa merusak mode headless.
Dashboard hanya menampilkan state; log verbose tetap mengalir di luar region dashboard.

## 3.1 Pindahkan `UI` ke `ui.py`

1. Pindahkan seluruh class `UI`, global `UIX`, dan flag `_RICH` ke `ui.py`.
2. Pertahankan fallback non-rich persis seperti sekarang.
3. `opensecurity.py`: `from ui import UI, UIX`
4. Setelah langkah ini tidak ada modul selain `ui.py` yang mengimpor `rich`.

## 3.2 Mode UI

```python
p.add_argument("--ui", choices=["auto", "plain", "rich", "live"], default="auto")
p.add_argument("--no-color", action="store_true")
p.add_argument("--quiet", action="store_true", help="hanya warning dan error")
```

- `auto` memilih `live` hanya bila: `sys.stdout.isatty()`, `NO_COLOR` tidak diset,
  `TERM != "dumb"`, lebar terminal ≥ 80. Selain itu → `plain`.
- `--no-color` memaksa `plain`.
- `--ui live|rich` yang dipaksa di non-TTY: `Live` dibuat dengan `auto_refresh=False`,
  render tunggal saat `stop()`.
- `--quiet` menyembunyikan `UIX.info` dan `UIX.ok`, tidak menyembunyikan `warn`/`err`.

## 3.3 `Dashboard` di `ui.py` (implementasi lengkap)

```python
class Dashboard:
    """Dashboard sesi mode live. Semua mutasi dilindungi satu Lock (OS_CONCURRENCY > 1)."""

    MAX_FINDINGS = 8

    def __init__(self, console: "Console", meta: dict) -> None:
        self._lock = threading.RLock()
        self._console = console
        self._meta = dict(meta)
        self._agents: dict[str, dict] = {}
        self._findings: list[tuple[str, str, str, str]] = []
        self._counters = {"requests": 0, "shell": 0, "rounds": 0}
        self._chain = (0, 0, [])
        self._layout = Layout()
        self._layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body"),
            Layout(name="footer", size=3),
        )
        self._layout["body"].split_row(
            Layout(name="agents", ratio=2),
            Layout(name="findings", ratio=3),
        )
        self._live = Live(self._layout, console=console, refresh_per_second=4)
        self._render()

    # --- siklus hidup ---
    def start(self) -> None:
        self._live.start()

    def stop(self) -> None:
        with self._lock:
            self._live.stop()
            self._console.print(self._summary())

    # --- mutasi ---
    def set_agent(self, agent_id: str, *, role: str, status: str,
                  model: str = "-", retries: int = 0) -> None:
        with self._lock:
            self._agents[agent_id] = {
                "role": role, "status": status, "model": model, "retries": retries,
            }
            self._render()

    def drop_agent(self, agent_id: str) -> None:
        with self._lock:
            self._agents.pop(agent_id, None)
            self._render()

    def add_finding(self, severity: str, title: str, status: str, evidence_id: str) -> None:
        with self._lock:
            self._findings.append((severity, title, status, evidence_id))
            self._render()

    def bump(self, counter: str, n: int = 1) -> None:
        with self._lock:
            self._counters[counter] = self._counters.get(counter, 0) + n
            self._render()

    def set_chain(self, healthy: int, total: int, cooldown: list[str]) -> None:
        with self._lock:
            self._chain = (healthy, total, list(cooldown))
            self._render()

    # --- render ---
    def _render(self) -> None:
        self._layout["header"].update(self._header())
        self._layout["agents"].update(self._agents_panel())
        self._layout["findings"].update(self._findings_panel())
        self._layout["footer"].update(self._footer())
        if not self._live.is_started:
            self._live.update(self._layout)

    def _header(self) -> Panel:
        m = self._meta
        left = Text.from_markup(
            f"[bold]{m.get('app', 'OpenSecurity')}[/] [dim]{m.get('version', '')}[/]  "
            f"[bold cyan]{m.get('target', '-')}[/]"
        )
        right = Text.from_markup(
            f"[dim]session {m.get('session', '-')} · scope {m.get('scope', '-')} · "
            f"{m.get('mode', '-')} · {m.get('elapsed', '0s')}[/]"
        )
        grid = Table.grid(expand=True)
        grid.add_column(justify="left", ratio=1)
        grid.add_column(justify="right")
        grid.add_row(left, right)
        return Panel(grid, box=box.ROUNDED, title="SESSION")

    def _agents_panel(self) -> Panel:
        table = Table(box=box.SIMPLE, expand=True, pad_edge=False)
        for col in ("AGENT", "ROLE", "STATUS", "MODEL", "RETRY"):
            table.add_column(col, overflow="ellipsis")
        for aid, a in self._agents.items():
            style = {"running": "green", "waiting": "yellow", "failed": "red"}.get(a["status"], "")
            table.add_row(aid, a["role"], f"[{style}]{a['status']}[/]", a["model"], str(a["retries"]))
        if not self._agents:
            table.add_row("[dim]idle[/]", "", "", "", "")
        return Panel(table, box=box.ROUNDED, title=f"AGENTS ({len(self._agents)})")

    def _findings_panel(self) -> Panel:
        table = Table(box=box.SIMPLE, expand=True, pad_edge=False)
        for col in ("SEV", "TITLE", "STATUS", "EVID"):
            table.add_column(col, overflow="ellipsis")
        color = {"critical": "bold red", "high": "red", "medium": "yellow",
                 "low": "cyan", "info": "dim"}
        for sev, title, status, ev in self._findings[-self.MAX_FINDINGS:]:
            table.add_row(f"[{color.get(sev, '')}]{sev}[/]", title, status, ev)
        hidden = len(self._findings) - self.MAX_FINDINGS
        if hidden > 0:
            table.add_row("", f"[dim]+{hidden} more[/]", "", "")
        if not self._findings:
            table.add_row("", "[dim]no findings yet[/]", "", "")
        return Panel(table, box=box.ROUNDED, title=f"FINDINGS ({len(self._findings)})")

    def _footer(self) -> Panel:
        c = self._counters
        healthy, total, cooldown = self._chain
        line = Text.from_markup(
            f"req {c['requests']}/{self._meta.get('max_requests', '?')} · "
            f"shell {c['shell']}/{self._meta.get('max_shell', '?')} · "
            f"rounds {c['rounds']}/{self._meta.get('max_rounds', '?')} · "
            f"chain [bold]{healthy}/{total}[/] healthy"
        )
        if cooldown:
            line.append(f" · cooldown: {', '.join(cooldown)}", style="yellow")
        line.append("   Ctrl-C abort · q quit after current task", style="dim")
        return Panel(line, box=box.ROUNDED)

    def _summary(self) -> Panel:
        counts: dict[str, int] = {}
        for sev, *_ in self._findings:
            counts[sev] = counts.get(sev, 0) + 1
        body = ", ".join(f"{k}={v}" for k, v in counts.items()) or "none"
        return Panel(
            f"findings by severity: {body}\nreport: {self._meta.get('report', 'HASIL.md')}",
            box=box.ROUNDED, title="SESSION CLOSED",
        )
```

Aturan tambahan:

- `KeyboardInterrupt`: panggil `stop()`, lalu jalur shutdown yang ada. Terminal tidak boleh
  tertinggal di alternate screen.
- `stop()` idempoten.
- Lebar < 80 saat runtime → turun ke `plain` (tutup `Live`, lanjut print polos).

## 3.4 Mode `plain`

Nol escape sequence. Pengganti dashboard: satu baris status tiap 15 detik,
`[status] agents=3 findings=2 req=41/800 chain=4/4`, dimatikan oleh `--quiet`.

## 3.5 Dokumentasi

`README.md` bagian `## UI modes`:

| Mode | Kapan dipakai |
|---|---|
| `auto` (default) | deteksi otomatis TTY |
| `live` | dashboard sesi penuh |
| `rich` | panel statis, terminal sempit |
| `plain` | CI, `--yes --auto`, pipe, `NO_COLOR=1` |

Sertakan `docs/ui-live.gif` bila bisa direkam; kalau tidak, satu blok ASCII layout.

## 3.6 Gate Fase 3

```bash
uv run opensecurity.py --ui plain --help | cat -v        # tanpa ESC
NO_COLOR=1 uv run opensecurity.py --help | cat -v        # auto -> plain
uv run opensecurity.py --ui live --target https://example.com --auto --yes   # Ctrl-C bersih
stty sane
```

Commit: `feat(ui): add plain/rich/live modes with live session dashboard`

---

# FASE 4 — Provider

**Tujuan:** dukungan nyata banyak provider, label `Custom (OpenAI-compatible)` selalu
terlihat, `.env` 1.0.0 termigrasi tanpa kehilangan data. Fase paling berisiko — kerjakan
sub-langkah berurutan.

## 4.1 `providers.py` (baru, isi lengkap)

`Endpoint` pindah ke sini; `opensecurity.py` mengimpornya ulang
(`from providers import Endpoint`) supaya tidak ada import melingkar.

```python
"""Registry provider, preset, masking, dan probe endpoint.

Provider OpenAI-compatible memakai satu adapter HTTP yang sudah ada
(kind openai_compat). Anthropic dan Gemini memakai adapter native.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from enum import Enum

import httpx


class ProviderKind(str, Enum):
    """Nilai diserialisasi ke .env; jangan diganti tanpa migrasi."""

    OPENAI_COMPAT = "openai_compat"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"

    @classmethod
    def parse(cls, raw: str) -> "ProviderKind":
        raw = (raw or "").strip().lower()
        if raw == "openai":          # nilai legacy 1.0.0
            return cls.OPENAI_COMPAT
        return cls(raw)


@dataclass(frozen=True)
class ProviderPreset:
    id: str
    label: str
    kind: ProviderKind
    base_url: str
    default_model: str
    needs_key: bool
    notes: str = ""


CUSTOM_NOTE = (
    "Any endpoint that speaks POST /chat/completions — OpenRouter, vLLM, "
    "LiteLLM, LocalAI, internal proxy, etc."
)

PRESETS: tuple[ProviderPreset, ...] = (
    ProviderPreset("openai", "OpenAI", ProviderKind.OPENAI_COMPAT,
                   "https://api.openai.com/v1", "gpt-4.1", True),
    ProviderPreset("anthropic", "Anthropic", ProviderKind.ANTHROPIC,
                   "https://api.anthropic.com", "claude-sonnet-4-5", True),
    ProviderPreset("gemini", "Google Gemini", ProviderKind.GEMINI,
                   "https://generativelanguage.googleapis.com", "gemini-2.5-pro", True),
    ProviderPreset("openrouter", "OpenRouter", ProviderKind.OPENAI_COMPAT,
                   "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4.5", True),
    ProviderPreset("groq", "Groq", ProviderKind.OPENAI_COMPAT,
                   "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile", True),
    ProviderPreset("deepseek", "DeepSeek", ProviderKind.OPENAI_COMPAT,
                   "https://api.deepseek.com/v1", "deepseek-chat", True),
    ProviderPreset("mistral", "Mistral", ProviderKind.OPENAI_COMPAT,
                   "https://api.mistral.ai/v1", "mistral-large-latest", True),
    ProviderPreset("xai", "xAI", ProviderKind.OPENAI_COMPAT,
                   "https://api.x.ai/v1", "grok-4", True),
    ProviderPreset("together", "Together", ProviderKind.OPENAI_COMPAT,
                   "https://api.together.xyz/v1", "qwen2.5-72b-instruct", True),
    ProviderPreset("ollama", "Ollama (local)", ProviderKind.OPENAI_COMPAT,
                   "http://localhost:11434/v1", "qwen2.5-coder:14b", False),
    ProviderPreset("lmstudio", "LM Studio (local)", ProviderKind.OPENAI_COMPAT,
                   "http://localhost:1234/v1", "local-model", False),
    ProviderPreset("custom", "Custom (OpenAI-compatible)", ProviderKind.OPENAI_COMPAT,
                   "", "", False, CUSTOM_NOTE),
)

PRESETS_BY_ID = {p.id: p for p in PRESETS}


@dataclass
class Endpoint:
    kind: str
    model: str
    api_key: str = ""
    base_url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    label: str = ""

    def __post_init__(self) -> None:
        self.kind = ProviderKind.parse(self.kind).value
        if not self.label:
            preset = next((p for p in PRESETS
                           if p.kind.value == self.kind and p.base_url == self.base_url), None)
            self.label = preset.label if preset else self.kind

    def masked(self) -> str:
        return f"{self.label}:{self.model} key={mask_key(self.api_key)}"


def mask_key(key: str) -> str:
    if not key:
        return "-"
    if len(key) < 12:
        return "****"
    return f"{key[:4]}…{key[-4:]}"


def resolve_preset(preset_id: str) -> ProviderPreset:
    try:
        return PRESETS_BY_ID[preset_id]
    except KeyError:
        raise KeyError(
            f"unknown preset {preset_id!r}; available: {', '.join(PRESETS_BY_ID)}"
        ) from None


def build_endpoint(preset_id: str, base_url: str = "", model: str = "",
                   api_key: str = "") -> Endpoint:
    preset = resolve_preset(preset_id)
    base = (base_url or preset.base_url).strip().rstrip("/")
    if preset_id == "custom" and not base:
        raise ValueError("custom preset requires a base URL")
    if not base.startswith(("http://", "https://")):
        raise ValueError(f"base URL must start with http:// or https://, got {base!r}")
    if not model.strip():
        raise ValueError("model is required")
    if preset.needs_key and not api_key.strip():
        raise ValueError(f"preset {preset_id!r} requires an API key")
    return Endpoint(kind=preset.kind.value, model=model.strip(), api_key=api_key.strip(),
                    base_url=base, label=preset.label)


def probe(endpoint: Endpoint, timeout: float = 10.0,
          transport: httpx.BaseTransport | None = None) -> tuple[bool, float, str]:
    """Uji endpoint. Tidak pernah melempar. -> (ok, latency_ms, message)."""
    base = (endpoint.base_url or "").rstrip("/")
    headers = {"Authorization": f"Bearer {endpoint.api_key}"} if endpoint.api_key else {}
    headers.update(endpoint.headers or {})
    t0 = time.monotonic()
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, transport=transport) as c:
            if endpoint.kind == ProviderKind.OPENAI_COMPAT.value:
                r = c.get(f"{base}/models", headers=headers)
                if r.status_code < 500 and r.status_code != 404:
                    return True, (time.monotonic() - t0) * 1000, f"HTTP {r.status_code}"
                r = c.post(f"{base}/chat/completions", headers=headers, json={
                    "model": endpoint.model, "max_tokens": 1,
                    "messages": [{"role": "user", "content": "ping"}],
                })
                return r.status_code < 400, (time.monotonic() - t0) * 1000, f"HTTP {r.status_code}"
            if endpoint.kind == ProviderKind.ANTHROPIC.value:
                r = c.post(f"{base}/v1/messages", headers={
                    **headers, "x-api-key": endpoint.api_key,
                    "anthropic-version": "2023-06-01",
                }, json={"model": endpoint.model, "max_tokens": 1,
                         "messages": [{"role": "user", "content": "ping"}]})
                return r.status_code < 400, (time.monotonic() - t0) * 1000, f"HTTP {r.status_code}"
            r = c.get(f"{base}/v1beta/models", params={"key": endpoint.api_key})
            return r.status_code < 400, (time.monotonic() - t0) * 1000, f"HTTP {r.status_code}"
    except Exception as exc:                                    # noqa: BLE001
        return False, (time.monotonic() - t0) * 1000, f"{type(exc).__name__}: {exc}"


def chain_from_env(env: dict[str, str]) -> list[Endpoint]:
    """Baca OS_PROVIDER_<N>_* berurutan."""
    indexes = sorted({
        int(k.split("_")[2]) for k in env
        if k.startswith("OS_PROVIDER_") and k.split("_")[2].isdigit()
    })
    out: list[Endpoint] = []
    for i in indexes:
        preset_id = env.get(f"OS_PROVIDER_{i}_PRESET", "").strip()
        if not preset_id:
            continue
        try:
            out.append(build_endpoint(
                preset_id,
                base_url=env.get(f"OS_PROVIDER_{i}_BASE_URL", ""),
                model=env.get(f"OS_PROVIDER_{i}_MODEL", ""),
                api_key=env.get(f"OS_PROVIDER_{i}_API_KEY", ""),
            ))
        except (KeyError, ValueError):
            continue
    return out


def chain_to_env(endpoints: list[Endpoint]) -> str:
    """Serialisasi ke blok .env format baru."""
    lines = ["# migrated by OpenSecurity 1.1.0"]
    for i, ep in enumerate(endpoints, start=1):
        preset = next((p for p in PRESETS if p.label == ep.label), None)
        lines.append(f"OS_PROVIDER_{i}_PRESET={preset.id if preset else 'custom'}")
        if not preset or preset.id == "custom":
            lines.append(f"OS_PROVIDER_{i}_BASE_URL={ep.base_url}")
        lines.append(f"OS_PROVIDER_{i}_MODEL={ep.model}")
        if ep.api_key:
            lines.append(f"OS_PROVIDER_{i}_API_KEY={ep.api_key}")
    return "\n".join(lines) + "\n"


def presets_from_legacy_env(env: dict[str, str]) -> list[Endpoint]:
    """Petakan env per-provider 1.0.0 ke Endpoint (CUSTOM_* -> preset custom)."""
    mapping = (
        ("GEMINI", "gemini"),
        ("ANTHROPIC", "anthropic"),
        ("OPENAI", "openai"),
        ("CUSTOM", "custom"),
    )
    out: list[Endpoint] = []
    for prefix, preset_id in mapping:
        key = env.get(f"{prefix}_API_KEY", "")
        model = env.get(f"{prefix}_MODEL", "")
        if not (key or model):
            continue
        try:
            out.append(build_endpoint(preset_id, base_url=env.get(f"{prefix}_BASE_URL", ""),
                                      model=model, api_key=key))
        except (KeyError, ValueError):
            continue
    return out
```

## 4.2 Integrasi ke `Config`

1. `opensecurity.py`: hapus definisi `Endpoint`, impor dari `providers`.
2. `Endpoint.kind` tetap `str`, dinormalisasi lewat `ProviderKind.parse()`.
3. `Config._load_chain()` urutan baca:
   1. `chain_from_env(os.environ)` — menang bila tidak kosong.
   2. `PROVIDER_CHAIN` JSON legacy, dengan `kind: "openai"` dipetakan ke `openai_compat`.
   3. `presets_from_legacy_env(os.environ)`.
4. `save_chain()` menulis `chain_to_env(...)`, menyisipkan `# migrated by OpenSecurity 1.1.0`
   di atas blok yang diubah, **tidak** menghapus blok legacy.
5. Daftarkan key provider di `REDACT_KEYS` agar `redact()` ikut menyamarkannya.

## 4.3 Wizard setup

Urutan wajib:

1. Tabel preset (id, label, kind, catatan; tanpa key).
2. Pilih preset — `custom` selalu paling bawah, bukan di submenu.
3. `custom` → tanya `Base URL` (validasi skema).
4. Tanya `Model` (default = `default_model`).
5. Tanya `API Key` via `getpass.getpass`; boleh kosong bila `needs_key=False`.
6. `probe()` otomatis, tampilkan ok/latency/pesan. Boleh simpan walau gagal (konfirmasi).
7. `Add another endpoint?` → ulangi.
8. Tabel rantai ter-mask + urutan fallback, konfirmasi sebelum simpan.

Menu juga punya: hapus endpoint, ubah urutan (naik/turun), uji semua.

## 4.4 CLI

```python
p.add_argument("--provider-list", action="store_true")
p.add_argument("--provider-add", action="store_true")
p.add_argument("--provider-remove", type=int, metavar="INDEX")
p.add_argument("--provider-test", action="store_true")
```

- `--provider-list`: tabel `# | label | kind | model | base_url | key(masked) | status`, exit 0.
- `--provider-test`: probe berurutan (bukan paralel), tabel hasil, exit 1 bila semua gagal,
  exit 0 bila minimal satu hidup.
- Ketiganya tidak butuh `--target` dan keluar sebelum orkestrasi.

## 4.5 `tools/migrate_env.py` (baru)

```python
"""Migrasi .env 1.0.0 ke format OS_PROVIDER_<N>_* (1.1.0).

Pakai: uv run python tools/migrate_env.py [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from providers import (  # noqa: E402
    Endpoint, ProviderKind, chain_from_env, chain_to_env, presets_from_legacy_env,
)

ENV_PATH = Path(".env")
MARKER = "# migrated by OpenSecurity 1.1.0"


def load() -> dict[str, str]:
    out: dict[str, str] = {}
    if not ENV_PATH.exists():
        return out
    for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def from_json_chain(raw: str) -> list[Endpoint]:
    out: list[Endpoint] = []
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return out
    for item in items if isinstance(items, list) else []:
        try:
            out.append(Endpoint(
                kind=ProviderKind.parse(item.get("kind", "openai")).value,
                model=item.get("model", ""), api_key=item.get("api_key", ""),
                base_url=item.get("base_url", ""), headers=item.get("headers", {}),
                label=item.get("label", ""),
            ))
        except ValueError:
            continue
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    env = load()
    endpoints = chain_from_env(env) or from_json_chain(env.get("PROVIDER_CHAIN", "")) \
        or presets_from_legacy_env(env)
    if not endpoints:
        print("no providers found; nothing to migrate")
        return 0

    print(f"{len(endpoints)} endpoint ditemukan:")
    for ep in endpoints:
        print(f"  - {ep.masked()}")

    block = chain_to_env(endpoints)
    if args.dry_run:
        print("\n--- hasil (dry-run) ---")
        print(block)
        return 0

    original = ENV_PATH.read_text(encoding="utf-8") if ENV_PATH.exists() else ""
    if MARKER in original:
        original = original.split(MARKER)[0].rstrip() + "\n"
    ENV_PATH.write_text(original.rstrip() + "\n\n" + block, encoding="utf-8")
    print(f"\n.env ditulis ulang. Blok legacy dipertahankan di atas penanda {MARKER!r}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 4.6 `PROVIDERS.md` (baru)

Wajib memuat: tabel preset + contoh `curl` per provider, penjelasan bahwa `custom` menerima
endpoint OpenAI-compatible apa pun, contoh `.env` untuk OpenRouter dan Ollama, cara pakai
`--provider-test` dan `tools/migrate_env.py`, catatan bahwa model default hanya saran dan
harus diverifikasi ke dokumentasi provider.

## 4.7 `README.md`

Bagian konfigurasi provider diganti: tekankan `Custom (OpenAI-compatible)`, tautkan
`PROVIDERS.md`, cantumkan `--provider-test` sebagai langkah verifikasi.

## 4.8 Gate Fase 4

```bash
uv run python tools/migrate_env.py --dry-run            # daftar endpoint, tanpa tulis
uv run opensecurity.py --provider-list                  # key ter-mask
uv run opensecurity.py --provider-test                  # exit 0/1 sesuai hasil
grep -rn "OpenAI" README.md PROVIDERS.md                # hanya nama preset/provider
uv run pytest tests/test_providers.py
```

Commit: `feat(providers): multi-provider registry with custom openai-compatible preset`

---

# FASE 5 — Test & dokumentasi

Tidak ada test yang menembak jaringan eksternal. Gunakan `httpx.MockTransport` atau server
lokal di thread.

## 5.1 `tests/conftest.py`

```python
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest


@pytest.fixture
def tmp_env(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    monkeypatch.setenv("OS_ENV", str(path))
    return path


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/v1/models"):
            body = json.dumps({"data": [{"id": "mock-model"}]}).encode()
            self.send_response(200)
        else:
            body = b"{}"
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = json.dumps({"choices": [{"message": {"content": "pong"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def mock_llm():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()
```

## 5.2 `tests/test_version.py`

```python
import subprocess
import sys
from pathlib import Path

import version

ROOT = Path(__file__).resolve().parent.parent


def test_version_matches_module():
    import opensecurity
    assert opensecurity.VERSION == version.__version__
    assert version.__version__ in opensecurity.UA


def test_version_matches_pyproject():
    assert f'attr = "version.__version__"' in (ROOT / "pyproject.toml").read_text()


def test_version_in_readme():
    assert f"Version {version.__version__}" in (ROOT / "README.md").read_text()


def test_version_flag():
    r = subprocess.run([sys.executable, "opensecurity.py", "--version"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0
    assert version.__version__ in r.stdout
```

## 5.3 `tests/test_providers.py`

```python
import pytest

from providers import (
    PRESETS, ProviderKind, build_endpoint, chain_from_env, chain_to_env,
    mask_key, presets_from_legacy_env, probe, resolve_preset,
)


def test_legacy_kind_parsed_as_openai_compat():
    assert ProviderKind.parse("openai") is ProviderKind.OPENAI_COMPAT
    assert ProviderKind.parse("openai_compat") is ProviderKind.OPENAI_COMPAT


def test_custom_preset_exists_and_labelled():
    preset = resolve_preset("custom")
    assert preset.label == "Custom (OpenAI-compatible)"
    assert preset.id == PRESETS[-1].id
    assert "chat/completions" in preset.notes


def test_mask_key():
    assert mask_key("") == "-"
    assert mask_key("short") == "****"
    assert mask_key("sk-abcdefghijklmnop") == "sk-a…mnop"


def test_custom_requires_base_url():
    with pytest.raises(ValueError):
        build_endpoint("custom", model="m")


def test_missing_key_rejected_for_hosted_preset():
    with pytest.raises(ValueError):
        build_endpoint("openai", model="gpt-4.1")


def test_env_chain_roundtrip():
    ep = build_endpoint("custom", base_url="http://127.0.0.1:9/v1", model="m", api_key="k")
    block = chain_to_env([ep])
    env = dict(line.split("=", 1) for line in block.splitlines()
               if "=" in line and not line.startswith("#"))
    assert chain_from_env(env)[0].base_url == "http://127.0.0.1:9/v1"


def test_legacy_custom_env_maps_to_custom_preset():
    eps = presets_from_legacy_env({
        "CUSTOM_API_KEY": "k", "CUSTOM_MODEL": "m", "CUSTOM_BASE_URL": "http://x/v1",
    })
    assert eps[0].label == "Custom (OpenAI-compatible)"


def test_probe_hits_mock(mock_llm):
    ep = build_endpoint("custom", base_url=mock_llm, model="m", api_key="k")
    ok, latency, _ = probe(ep, timeout=5)
    assert ok and latency >= 0


def test_probe_dead_endpoint():
    ep = build_endpoint("custom", base_url="http://127.0.0.1:9/v1", model="m", api_key="k")
    ok, _, msg = probe(ep, timeout=2)
    assert not ok and msg
```

## 5.4 `tests/test_ui.py`

```python
import io

from rich.console import Console

import ui


def test_plain_mode_has_no_ansi(monkeypatch):
    buf = io.StringIO()
    monkeypatch.setattr(ui, "UIX", ui.UI(console=Console(file=buf, no_color=True)))
    ui.UIX.info("hello")
    assert "\x1b[" not in buf.getvalue()


def test_auto_falls_back_to_plain(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert ui.pick_mode("auto") == "plain"


def test_dashboard_bump_is_thread_safe():
    from rich.console import Console
    dash = ui.Dashboard(Console(file=io.StringIO()), {"target": "t"})
    import threading
    threads = [threading.Thread(target=lambda: [dash.bump("requests") for _ in range(50)])
               for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert dash._counters["requests"] == 200
```

## 5.5 `tests/test_cli.py`

```python
import opensecurity


def test_provider_list_without_target(tmp_env, monkeypatch, capsys):
    monkeypatch.setenv("OS_PROVIDER_1_PRESET", "ollama")
    monkeypatch.setenv("OS_PROVIDER_1_MODEL", "m")
    assert opensecurity.main(["--provider-list"]) == 0
    assert "Ollama" in capsys.readouterr().out


def test_provider_test_all_dead_returns_1(tmp_env, monkeypatch):
    monkeypatch.setenv("OS_PROVIDER_1_PRESET", "custom")
    monkeypatch.setenv("OS_PROVIDER_1_MODEL", "m")
    monkeypatch.setenv("OS_PROVIDER_1_BASE_URL", "http://127.0.0.1:9/v1")
    assert opensecurity.main(["--provider-test"]) == 1
```

## 5.6 Dokumentasi

- `README.md`: bagian `## What's new in 1.1.0` di atas `## Overview`, tiga poin: distribusi
  `uv`, mode UI, multi-provider + `Custom (OpenAI-compatible)`.
- `## Features`: tambah instalasi berbasis `uv`, mode UI, daftar provider.
- `SECURITY.md` (baru): cara lapor celah, kebijakan key (`.env` di `.gitignore`, key
  di-redact, hanya dikirim ke endpoint terkonfigurasi), batas aktivitas jaringan.

## 5.7 Gate Fase 5

```bash
uv run ruff check .        # bersih
uv run pytest              # hijau, tanpa network eksternal
```

Commit: `test: cover version, providers, ui modes, and provider cli`

---

# FASE 6 — Rilis

1. Isi tanggal `## [1.1.0]` di `CHANGELOG.md`.
2. Audit akhir:
   ```bash
   grep -rn "3\.0\.0" . --include=*.py --include=*.md --include=*.txt   # kosong
   grep -rn "OpenAI" README.md PROVIDERS.md                             # hanya nama preset
   grep -rn "OPENAI_API_KEY\|CUSTOM_API_KEY" --include=*.md .           # hanya bagian migrasi
   ```
3. `uv sync --locked && uv run ruff check . && uv run pytest && uv run opensecurity.py --version`
4. `uv build`; simpan artefak `dist/`.
5. Commit `chore(release): v1.1.0`, tag anotasi `v1.1.0`, draft GitHub Release dengan
   catatan diambil dari entri CHANGELOG 1.1.0.
6. Opsional: publikasi PyPI bila nama `opensecurity` tersedia.

---

# Kriteria penerimaan

- [ ] `uv sync && uv run opensecurity.py --version` → `OpenSecurity 1.1.0`, exit 0.
- [ ] `grep -rn "3\.0\.0" .` bersih di luar CHANGELOG.
- [ ] `uv build` sukses; wheel terpasang di env bersih dan `opensecurity --version` jalan.
- [ ] `uv run opensecurity.py --ui plain --target <url> --auto --yes` bebas escape sequence.
- [ ] `--ui live` menampilkan header/agents/findings/footer; `Ctrl-C` menutup rapi.
- [ ] Menu provider menampilkan `Custom (OpenAI-compatible)` di daftar utama.
- [ ] `.env` 1.0.0 (`OPENAI_*`, `CUSTOM_*`, `PROVIDER_CHAIN` kind `openai`) termigrasi utuh.
- [ ] `--provider-test` membedakan endpoint hidup dan mati dengan exit 0/1.
- [ ] API key tidak pernah utuh di output mana pun.
- [ ] `uv run pytest` hijau; `uv run ruff check .` bersih.
- [ ] README memakai `uv` sebagai jalur utama; `PROVIDERS.md`, `SECURITY.md`, `.env.example`, `CHANGELOG.md` ada.
- [ ] Tidak ada perubahan pada ledger, `AuditLog`, `PermissionEngine`, `HASIL.md`.

# Definition of done

Rilis siap bila seluruh kotak tercentang, `uv.lock` ter-commit, CHANGELOG lengkap dan
bertanggal, tag `v1.1.0` ada, dan diff tidak menyentuh non-goals di bagian 2.

---

# Lampiran A — Peta migrasi

| Sebelum (1.0.0) | Sesudah (1.1.0) |
|---|---|
| `kind="openai"` + `CUSTOM_*` | `kind="openai_compat"`, preset `custom`, `label="Custom (OpenAI-compatible)"` |
| `PROVIDER_CHAIN` JSON | tetap dibaca; ditulis ulang ke `OS_PROVIDER_<N>_*` saat rantai disimpan |
| `OPENAI_API_KEY` | dipetakan ke preset `openai` |
| `CUSTOM_API_KEY/MODEL/BASE_URL` | dipetakan ke preset `custom` |
| `VERSION="3.0.0"`, README `1.0.0` | `VERSION=__version__="1.1.0"` |
| `python opensecurity.py` | `uv run opensecurity.py` (jalur lama tetap jalan) |

# Lampiran B — Troubleshooting

| Gejala | Sebab | Solusi |
|---|---|---|
| `unknown preset` | preset di `.env` salah ketik | `--provider-list`, perbaiki id, atau pakai `custom` |
| `custom preset requires a base URL` | preset `custom` tanpa `BASE_URL` | isi `OS_PROVIDER_<N>_BASE_URL` |
| `--provider-test` exit 1 semua | key salah / host mati / path bukan `/v1` | cek base URL dan key, uji `curl {base}/models` |
| Dashboard berantakan | terminal < 80 kolom atau non-TTY | `--ui plain` atau `--ui rich` |
| Log penuh kode warna | `TERM`/`NO_COLOR` salah | `NO_COLOR=1 --ui plain` |
| `.env` dobel setelah migrasi | blok legacy dipertahankan | hapus manual blok di atas penanda migrasi |

# Lampiran C — Commit list

```
feat(version): single source of truth for version, add --version
build: add pyproject.toml, uv workflow, and console entry point
feat(ui): add plain/rich/live modes with live session dashboard
feat(providers): multi-provider registry with custom openai-compatible preset
test: cover version, providers, ui modes, and provider cli
chore(release): v1.1.0
```
```
