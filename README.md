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

| Dari | Status |
|---|---|
| `.env` 1.0.0 (`OPENAI_*`, `CUSTOM_*`, `PROVIDER_CHAIN`) | terbaca, termigrasi otomatis saat rantai disimpan ulang |
| `sessions/` 1.0.0 | terbaca apa adanya |
| `requirements.txt` + pip | masih didukung, lihat "Tanpa uv" |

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
