"""Registry provider, preset, masking, dan probe endpoint.

Provider OpenAI-compatible memakai satu adapter HTTP yang sudah ada
(kind openai_compat). Anthropic dan Gemini memakai adapter native.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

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
          transport: Optional[httpx.BaseTransport] = None) -> tuple[bool, float, str]:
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
