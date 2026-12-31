# OpenSecurity

**Multi-agent offensive security assessment platform with an auditable evidence trail.**

Version 1.1.0 · Status: stable · License: MIT · Python 3.9+

---

## Legal Notice

OpenSecurity performs active testing against assets designated by the operator: DNS
resolution, HTTP requests, port scanning, parameter testing, and local shell execution.
All activity originates from the operator's workstation and touches only targets declared
in the session configuration.

Active testing of third-party systems requires prior written authorization. Ensure a
statement of work, contract, or asset owner consent is on file before execution. For
public assets, observe the applicable bug bounty or responsible disclosure policy.

The software is provided as is, without warranty of any kind, including fitness for a
particular purpose or freedom from service disruption.

## Compatibility

| From | Status |
|---|---|
| `.env` 1.0.0 (`OPENAI_*`, `CUSTOM_*`, `PROVIDER_CHAIN`) | readable, auto-migrated when the chain is saved again |
| `sessions/` 1.0.0 | readable as-is |
| `requirements.txt` + pip | still supported, see "Without uv" |

## Install

Prerequisites: [uv](https://docs.astral.sh/uv/) and Python 3.9+.

```bash
git clone https://github.com/M4-Community/OpenSecurity.git
cd OpenSecurity
uv sync
uv run opensecurity
```

Run without clone:

```bash
uvx --from git+https://github.com/M4-Community/OpenSecurity opensecurity
```

Install as a global command:

```bash
uv tool install git+https://github.com/M4-Community/OpenSecurity
os --version
```

### Without uv

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python opensecurity.py
```

### System binaries (optional)

`nmap` and `nuclei` are invoked when present on `PATH`; the application runs fine without them.

- Debian/Ubuntu: `sudo apt install nmap && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`
- macOS: `brew install nmap nuclei`

---

## Overview

OpenSecurity automates the security assessment lifecycle from planning and attack surface
mapping through infrastructure analysis, vulnerability testing, independent verification,
and report assembly. Every observation is recorded as a hashed piece of evidence, and
every agent decision is written to an audit log.

The tool targets professional work: security consultancies, internal red teams, compliance
audits, and pre-release testing. The goal is not merely to surface anomalies, but to
produce artifacts that hold up procedurally.

## Design Principles

1. **Authorization first.** Targets and scope are declared before execution.
2. **Every action is traceable.** No operation runs without an audit entry.
3. **Evidence is tamper-evident.** Observations are sealed with SHA-256 and stored locally.
4. **Claims need proof.** Findings without supporting evidence are marked `unverified`, not reported as fact.
5. **Verification is separate.** The investigator agent re-assesses findings independently of the discovering agent.
6. **Operational reliability.** A model fallback chain keeps long sessions alive when one provider degrades.

## Features

- Multi-agent orchestration with separation of duties: planner, surface team, infrastructure team, specialist attacker team, investigator, and reporter.
- Seven testing specializations: XSS, SQLi, authentication, authorization, CSRF, file handling, and misconfiguration.
- Real execution tools: HTTP client, DNS, TLS inspection, header inspection, port mapping, content discovery, technology fingerprinting, crawling, bounded credential testing, local shell, and `nmap`/`nuclei` wrappers.
- Evidence ledger with SHA-256 digests and separate artifact files.
- Append-only audit log recording actor, action, and permission evaluation outcome.
- Cross-provider model fallback chain with automatic cooldown and rotation.
- Automatic credential redaction in logs and output.
- Three scope enforcement tiers, including a low-friction operating mode.
- Final `HASIL.md` report with strict separation between confirmed, unverified, and rejected findings.

## Architecture

```text
                 +---------------------------+
                 |     Operator / CLI        |
                 +-------------+-------------+
                               |
                 +-------------v-------------+
                 |     Permission Engine     |  authorization + audit
                 +-------------+-------------+
                               |
                 +-------------v-------------+
                 |        Orchestrator       |  queue, priority, limits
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
                    sessions/<id>/ (local)
```

## UI Modes

OpenSecurity supports four UI modes via `--ui {auto,plain,rich,live}`:

- `auto` (default): detects rich terminal support and picks `rich` if available, else `plain`.
- `plain`: ASCII-only output, no ANSI escapes. Safe for piping and CI.
- `rich`: Rich tables and panels.
- `live`: Live dashboard with agent panels, findings counters, and chain display.

`NO_COLOR=1` (or `--no-color`) forces `plain` mode. `--quiet` suppresses informational output.

## Main Menu

Running `os` (or `opensecurity`) with no arguments opens the main menu. It presents
three choices:

- **Config** — provider configuration and other settings (sub-menu).
- **Check** — prints Findings, Evidence, Activity, and Raw output sequentially.
- **Start** — prompts for a target URL, then runs Scope, Planner, Teams, and Export automatically.

At startup, an existing session can be selected or a new one created.

## Provider Configuration

Providers are configured via `OS_PROVIDER_<N>_*` environment variables (or the
interactive wizard):

```bash
# Add a provider interactively
opensecurity --provider-add

# List configured providers
opensecurity --provider-list

# Test all configured providers
opensecurity --provider-test

# Remove by index
opensecurity --provider-remove 0
```

Providers can also be managed from the **Config** menu entry.

## What's new in 1.1.0

- Version single source of truth via `version.py`.
- uv-based packaging with console entry points `opensecurity` and `os`.
- Multi-provider registry with 12 built-in presets.
- Provider migration from legacy `OPENAI_*`/`CUSTOM_*` env vars.
- UI modes: auto/plain/rich/live with live session dashboard.
- `--version`, `--quiet`, `--ui` flags.
- `os` CLI alias for menu access.
- Session selection at startup and in-place menu redraw.
- Comprehensive test suite.

## Update

```bash
# Manual update
os update latest

# Automatic update on each run
os update latest --auto
```

Updates use tagged releases for safe rollback. On failure, the previous version is restored and update cache is cleared.

## Sessions

Sessions are stored locally under `sessions/<id>/` (see `.gitignore`). Each session
contains a `context.json` and an `evidence/` directory with hashed artifacts.

## Hasil pentest — fakturin.vercel.app

Hasil pentest lengkap untuk `fakturin.vercel.app` tersimpan di
`out/fakturin.vercel.app/HASIL.md` (106 bukti, 34 temuan, 6 confirmed).

Baca `out/fakturin.vercel.app/HASIL.md` sebelum mengubah `opensecurity.py`
atau menjalankan assessment ulang terhadap target ini.
