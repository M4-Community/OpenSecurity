"""Antarmuka terminal: class UI, global UIX, mode UI, dan Dashboard live.

Dipindahkan dari opensecurity.py sesuai FASE 3 UPDATE.md. Hanya modul ini
yang mengimpor `rich`; modul lain memakai UI/UIX dari sini.
Fallback non-rich dipertahankan persis: tanpa rich, semua pesan polos.

Mode:
- auto  : live hanya bila stdout TTY, NO_COLOR tidak diset, TERM != "dumb",
          lebar terminal >= 80. Selain itu plain.
- plain : nol escape sequence.
- rich  : panel statis.
- live  : dashboard sesi penuh (Dashboard).
"""

from __future__ import annotations

import os
import shutil
import sys
import threading
from typing import Any, List

try:
    from rich.box import ROUNDED, SIMPLE
    from rich.console import Console
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.table import Table
    from rich.text import Text
    _RICH = True
except Exception:  # rich tidak tersedia -> fallback polos
    _RICH = False
    Console = None  # type: ignore[assignment]


class UI:
    """Antarmuka pengguna. Mode plain bila rich tidak ada / diminta polos."""

    def __init__(self, console: "Console | None" = None, quiet: bool = False) -> None:
        self.c = console if console is not None else (Console() if _RICH else None)
        self.quiet = quiet

    def configure(self, *, mode: str = "auto", quiet: bool = False,
                  no_color: bool = False) -> "UI":
        """Atur ulang mode pada singleton UIX tanpa mengganti objeknya."""
        self.quiet = quiet
        if not _RICH or mode == "plain" or no_color:
            self.c = None
        else:
            self.c = Console()
        return self

    def _p(self, msg: str) -> None:
        if self.c is not None:
            self.c.print(msg, markup=False, highlight=False)
        else:
            print(msg)

    def title(self, text: str) -> None:
        if self.c:
            self.c.print(Panel(text, style="bold cyan", expand=False))
        else:
            self._p("=" * 62); self._p(text); self._p("=" * 62)

    def ok(self, m: str) -> None:
        if not self.quiet:
            self._p(f"[+] {m}")

    def warn(self, m: str) -> None:
        self._p(f"[!] {m}")

    def err(self, m: str) -> None:
        self._p(f"[x] {m}")

    def info(self, m: str) -> None:
        if not self.quiet:
            self._p(f"[*] {m}")

    def rule(self) -> None:
        self._p("-" * 62)

    def table(self, headers: List[str], rows: List[List[str]]) -> None:
        if not rows:
            self._p("(empty)"); return
        if self.c:
            t = Table(show_header=True, header_style="bold magenta")
            for h in headers:
                t.add_column(h, overflow="fold")
            for r in rows:
                t.add_row(*[str(x) for x in r])
            self.c.print(t)
        else:
            self._p(" | ".join(headers)); self.rule()
            for r in rows:
                self._p(" | ".join(str(x) for x in r))

    def ask(self, prompt: str, default: str = "") -> str:
        try:
            if self.c:
                return Prompt.ask(f"[bold]{prompt}[/]", default=default).strip()
            v = input(f"{prompt} [{default}]: ").strip()
            return v or default
        except (EOFError, KeyboardInterrupt):
            return default

    def confirm(self, prompt: str, default: bool = True) -> bool:
        try:
            if self.c:
                return Confirm.ask(prompt, default=default)
            a = input(f"{prompt} (y/n) [{'y' if default else 'n'}]: ").strip().lower()
            return default if not a else a.startswith("y")
        except (EOFError, KeyboardInterrupt):
            return default


UIX = UI()


def pick_mode(requested: str = "auto", *, stream: Any = None) -> str:
    """Tentukan mode efektif dari permintaan pengguna dan kondisi terminal."""
    requested = (requested or "auto").strip().lower()
    if requested in ("plain", "rich", "live"):
        return requested
    if os.environ.get("NO_COLOR"):
        return "plain"
    if (os.environ.get("TERM") or "") == "dumb":
        return "plain"
    out = stream if stream is not None else sys.stdout
    try:
        if not out.isatty():
            return "plain"
    except Exception:
        return "plain"
    try:
        if shutil.get_terminal_size().columns < 80:
            return "plain"
    except Exception:
        return "plain"
    return "live"


class Dashboard:
    """Dashboard sesi mode live. Semua mutasi dilindungi satu Lock (OS_CONCURRENCY > 1)."""

    MAX_FINDINGS = 8

    def __init__(self, console: "Console", meta: dict,
                 auto_refresh: bool = True) -> None:
        self._lock = threading.RLock()
        self._console = console
        self._meta = dict(meta)
        self._agents: dict[str, dict] = {}
        self._findings: list[tuple[str, str, str, str]] = []
        self._counters = {"requests": 0, "shell": 0, "rounds": 0}
        self._chain: tuple[int, int, list[str]] = (0, 0, [])
        self._stopped = False
        self._auto_refresh = auto_refresh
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
        self._live = Live(self._layout, console=console, refresh_per_second=4,
                          auto_refresh=auto_refresh)
        self._render()

    # --- siklus hidup ---
    def start(self) -> None:
        if not self._stopped:
            self._live.start(refresh=self._auto_refresh)

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            if self._live.is_started:
                if not self._auto_refresh:
                    self._live.update(self._layout)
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

    def set_chain(self, healthy: int, total: int, cooldown: list[str] | None = None) -> None:
        with self._lock:
            self._chain = (healthy, total, list(cooldown or []))
            self._render()

    # --- render ---
    def _render(self) -> None:
        self._layout["header"].update(self._header())
        self._layout["agents"].update(self._agents_panel())
        self._layout["findings"].update(self._findings_panel())
        self._layout["footer"].update(self._footer())
        if not self._live.is_started:
            self._live.update(self._layout)

    def _header(self) -> "Panel":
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
        return Panel(grid, box=ROUNDED, title="SESSION")

    def _agents_panel(self) -> "Panel":
        table = Table(box=SIMPLE, expand=True, pad_edge=False)
        for col in ("AGENT", "ROLE", "STATUS", "MODEL", "RETRY"):
            table.add_column(col, overflow="ellipsis")
        for aid, a in self._agents.items():
            style = {"running": "green", "waiting": "yellow", "failed": "red"}.get(a["status"], "")
            table.add_row(
                aid, a["role"], f"[{style}]{a['status']}[/]", a["model"], str(a["retries"]),
            )
        if not self._agents:
            table.add_row("[dim]idle[/]", "", "", "", "")
        return Panel(table, box=ROUNDED, title=f"AGENTS ({len(self._agents)})")

    def _findings_panel(self) -> "Panel":
        table = Table(box=SIMPLE, expand=True, pad_edge=False)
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
        return Panel(table, box=ROUNDED, title=f"FINDINGS ({len(self._findings)})")

    def _footer(self) -> "Panel":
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
        return Panel(line, box=ROUNDED)

    def _summary(self) -> "Panel":
        counts: dict[str, int] = {}
        for sev, *_ in self._findings:
            counts[sev] = counts.get(sev, 0) + 1
        body = ", ".join(f"{k}={v}" for k, v in counts.items()) or "none"
        return Panel(
            f"findings by severity: {body}\nreport: {self._meta.get('report', 'HASIL.md')}",
            box=ROUNDED, title="SESSION CLOSED",
        )
