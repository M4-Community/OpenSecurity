# Summary Report

## 1. Method App.header() (around line 1372)

```python
    def header(self) -> None:
        st = self.ctx.stats()
        chain = ", ".join(e.masked() for e in self.cfg.chain) or "BELUM DIATUR"
        UIX.title(f"{APP} {VERSION} — NO RULES")
        UIX.info(f"sesi {self.ctx.session_id} | target {self.ctx.target or '-'}")
        UIX.info(f"chain: {chain} | strict={self.cfg.strict_scope} auto={self.cfg.auto_approve}")
        UIX.info(f"bukti {st['evidence']} | temuan {st['findings']} | task {st['tasks']}")
        UIX.rule()
```

- Line 1375: `UIX.title(f"{APP} {VERSION} — NO RULES")` — prints the app title with version and "NO RULES" label, using `UIX.title()` which renders a Panel (rich mode) or underlined text (plain mode).

## 2. Method App.run() (around line 1661)

```python
    def run(self) -> None:
        print(BANNER)
        if not (self.cfg.env.exists()):
            self._bootstrap_env()
        while True:
            self.header()
            print("[1] Config  [2] Check  [3] Start  [0] Exit")
            c = UIX.ask("pilih", "0")
            if c == "0":
                self.ctx._save(); UIX.ok("sesi disimpan"); return
            if c == "1":
                while True:
                    self.header()
                    print("[1] Provider  [2] Approval  [3] Raw  [0] Kembali")
                    sc = UIX.ask("pilih", "0")
                    if sc == "0":
                        break
                    fn = {"1": self.m_provider, "2": self.m_approval,
                          "3": self.m_raw}.get(sc)
                    if fn:
                        try:
                            fn()
                        except Exception as exc:
                            UIX.err(f"{type(exc).__name__}: {exc}")
            elif c == "2":
                try:
                    self.m_findings(quiet=True)
                    self.m_evidence(quiet=True)
                    self.m_activity(quiet=True)
                    self.m_raw(quiet=True)
                except Exception as exc:
                    UIX.err(f"{type(exc).__name__}: {exc}")
            elif c == "3":
                try:
                    self.m_target()
                    self.m_scope()
                    self.m_plan()
                    self.m_teams()
                    self.m_start()
                    self.m_export()
                except Exception as exc:
                    UIX.err(f"{type(exc).__name__}: {exc}")
```

- The loop continuously shows the header menu and processes user choices:
  - `0` → saves session and exits
  - `1` → enters nested provider/approval/raw configuration sub-menu
  - `2` → shows findings/evidence/activity/raw info
  - `3` → configures target, scope, plan, teams, starts, and exports

## 3. Konstanta BANNER (baris 69-76)

The `BANNER` constant spans **8 lines** (lines 69-77, the raw string literal includes the opening `"""` and closing `"""` on separate lines, but the actual banner text is 8 lines of ASCII art):

```
Line 69:  BANNER = r"""{`
Line 70:  ██████╗ ██████╗ ███████╗███╗   ██╗███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗
Line 71:  ██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝
Line 72:  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝
Line 73:  ██║   ██║██╔═══╝ ██╔══╝  ██║╚██╗██║╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝
Line 74:  ╚██████╔╝██║     ███████╗██║ ╚████║███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║
Line 75:   ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═══╝╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝
```
- The banner is printed at line 1662: `print(BANNER)`

## 4. Fungsi pick_session() (baris 1344)

```python
def pick_session(cfg: Config) -> Tuple[SharedContext, Orchestrator]:
    sessions = list_sessions()
    if not sessions:
        return new_session(cfg)
    print(f"\nSesi tersedia ({len(sessions)}):")
    for i, (d, data) in enumerate(sessions, 1):
        mtime = dt.datetime.fromtimestamp(d.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        print(f"  {i}) {d.name} | {data.get('target') or '-'} | {mtime}")
    print("  0/n) Sesi baru")
    while True:
        c = UIX.ask("pilih sesi", "0").strip().lower()
        if c in {"0", "n"}:
            return new_session(cfg)
        if c.isdigit() and 1 <= int(c) <= len(sessions):
            return resume_session(sessions[int(c) - 1][0], cfg)
        UIX.err("pilihan tidak valid")
```

- Lists all saved sessions with their index, name, target, and last modified timestamp
- Allows user to select a session by number, type `0` or `n` for new session, or `n` for new session
- Invalid choices are rejected with `UIX.err("pilihan tidak valid")`

*Note: There is a second `pick_session` definition at line 1813 with a shorter shortcut format, but the one at line 1344 is the full implementation shown above.*

## 5. main() baris 1813 - di mana pick_session dipanggil

```python
def main(argv: list[str] | None = None) -> int:
    ...
    if args.auto or not sys.stdin.isatty():
        app = App(cfg)
    else:
        ctx, orch = pick_session(cfg)   # <-- line 1889 calls pick_session(cfg)
        app = App(cfg, ctx, orch)
    ...
```

- `pick_session(cfg)` is called at **line 1889** (inside `main()`) when the script is run interactively (stdin is a terminal) and `--auto` is not set.
- If `--auto` is set or stdin is not a TTY, a new `App(cfg)` is created directly without calling `pick_session`.
- The returned `ctx, orch` are then passed to `App(cfg, ctx, orch)` at line 1890.
