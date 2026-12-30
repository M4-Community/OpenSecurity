from providers import (
    Endpoint,
    ProviderKind,
    build_endpoint,
    chain_from_env,
    chain_to_env,
    mask_key,
    presets_from_legacy_env,
    resolve_preset,
)


def test_provider_kind_parse() -> None:
    assert ProviderKind.parse("openai") == ProviderKind.OPENAI_COMPAT
    assert ProviderKind.parse("anthropic") == ProviderKind.ANTHROPIC
    assert ProviderKind.parse("gemini") == ProviderKind.GEMINI


def test_resolve_preset() -> None:
    p = resolve_preset("openai")
    assert p.id == "openai"
    assert p.kind == ProviderKind.OPENAI_COMPAT


def test_mask_key() -> None:
    assert mask_key("") == "-"
    assert mask_key("short") == "****"
    assert mask_key("sk-proj-1234567890abcdef") == "sk-p…cdef"


def test_build_endpoint() -> None:
    ep = build_endpoint("openai", model="gpt-4", api_key="sk-1234567890abcdef")
    assert ep.kind == "openai_compat"
    assert ep.model == "gpt-4"
    assert ep.api_key == "sk-1234567890abcdef"
    assert ep.base_url == "https://api.openai.com/v1"


def test_chain_env_roundtrip() -> None:
    endpoints = [
        Endpoint(kind="openai_compat", model="gpt-4", api_key="sk-1234", base_url="https://api.openai.com/v1", label="OpenAI"),
        Endpoint(kind="anthropic", model="claude-3", api_key="sk-ant-1234", base_url="https://api.anthropic.com", label="Anthropic"),
    ]
    env_str = chain_to_env(endpoints)
    assert "OS_PROVIDER_1_PRESET=openai" in env_str
    assert "OS_PROVIDER_2_PRESET=anthropic" in env_str

    env_dict = {
        "OS_PROVIDER_1_PRESET": "openai",
        "OS_PROVIDER_1_MODEL": "gpt-4",
        "OS_PROVIDER_1_API_KEY": "sk-1234",
        "OS_PROVIDER_2_PRESET": "anthropic",
        "OS_PROVIDER_2_MODEL": "claude-3",
        "OS_PROVIDER_2_API_KEY": "sk-ant-1234",
    }
    loaded = chain_from_env(env_dict)
    assert len(loaded) == 2
    assert loaded[0].model == "gpt-4"
    assert loaded[1].model == "claude-3"


def test_legacy_env_migration() -> None:
    legacy_env = {
        "OPENAI_API_KEY": "sk-openai-legacy",
        "OPENAI_MODEL": "gpt-4o",
        "ANTHROPIC_API_KEY": "sk-ant-legacy",
        "ANTHROPIC_MODEL": "claude-3-5-sonnet",
    }
    loaded = presets_from_legacy_env(legacy_env)
    assert len(loaded) == 2
    assert any(ep.model == "gpt-4o" for ep in loaded)
    assert any(ep.model == "claude-3-5-sonnet" for ep in loaded)
