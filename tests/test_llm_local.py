"""A plain scan uses a local Ollama when one answers; nothing else is assumed."""
from __future__ import annotations

import pytest

from aws_arch_agent.tools import llm


class _Resp:
    def __init__(self, data: dict) -> None:
        self.data = data

    def raise_for_status(self) -> None:
        pass

    def json(self) -> dict:
        return self.data


def _probe(
    monkeypatch: pytest.MonkeyPatch,
    models: tuple[str, ...],
    shown: dict[str, llm.ModelInfo] | None = None,
) -> None:
    """A local Ollama with these models pulled; /api/show knows the ones in `shown`."""
    monkeypatch.setattr(llm, "local_ollama_models", lambda: models)
    monkeypatch.setattr(llm, "ollama_model_info", lambda _s, _h, name: (shown or {}).get(name))
    for name in llm.CONFIG_VARS:
        monkeypatch.delenv(name, raising=False)


def test_the_probe_reads_ollama_tags(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = llm.local_ollama_models.real  # type: ignore[attr-defined]  # conftest stubs the probe out
    calls: list[tuple[str, float]] = []

    def get(url: str, timeout: float) -> _Resp:
        calls.append((url, timeout))
        return _Resp({"models": [{"name": "qwen2.5:7b"}, {"name": "llama3:8b"}, {"x": 1}]})

    monkeypatch.setattr(llm.requests, "get", get)
    probe.cache_clear()
    try:
        assert probe() == ("qwen2.5:7b", "llama3:8b")
        assert probe() == ("qwen2.5:7b", "llama3:8b")
        assert calls == [("http://localhost:11434/api/tags", 1.0)]  # asked once per process

        def refused(url: str, timeout: float) -> _Resp:
            raise ConnectionError("refused")

        monkeypatch.setattr(llm.requests, "get", refused)
        probe.cache_clear()
        assert probe() == ()
    finally:
        probe.cache_clear()


@pytest.mark.parametrize("models, configured, model", [
    ((), False, "llama3:8b"),
    (("llama3:8b", "qwen2.5:7b"), True, "qwen2.5:7b"),  # llama3:8b is no longer preferred
    (("qwen2.5:7b",), True, "qwen2.5:7b"),
    (("llama3:8b",), True, "llama3:8b"),
])
def test_local_ollama_is_used_when_nothing_is_set(monkeypatch: pytest.MonkeyPatch, models, configured, model) -> None:
    _probe(monkeypatch, models)
    assert llm.llm_configured() is configured
    client = llm.LLMClient()
    assert client.provider == "ollama" and client.ollama_host == "http://localhost:11434"
    assert client.ollama_model == model


def test_env_settings_win_over_the_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, ("qwen2.5:7b",))
    monkeypatch.setenv("OLLAMA_HOST", "http://gpu-box:11434")
    assert llm.LLMClient().ollama_model == "llama3:8b"
    monkeypatch.setenv("OLLAMA_MODEL", "mistral")
    assert llm.LLMClient().ollama_model == "mistral"


def test_no_server_skips_without_sending(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, ())
    result = llm.LLMClient().polish("prompt", "system")
    assert result.status == "skipped" and "run Ollama on localhost:11434" in (result.reason or "")


def test_embedding_models_are_not_picked(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, ("nomic-embed-text:latest", "qwen2.5:7b"))
    assert llm.LLMClient().ollama_model == "qwen2.5:7b"
    _probe(monkeypatch, ("nomic-embed-text:latest",))
    assert llm.LLMClient().ollama_model == "llama3:8b"


def test_building_a_client_probes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> tuple[str, ...]:
        raise AssertionError("probed")

    monkeypatch.setattr(llm, "local_ollama_models", boom)
    for name in llm.CONFIG_VARS:
        monkeypatch.delenv(name, raising=False)
    llm.LLMClient()  # --no-llm paths build a client and never call it


def _info(context: int | None, *capabilities: str) -> llm.ModelInfo:
    return llm.ModelInfo(context, frozenset(capabilities))


def test_a_long_context_beats_the_family_order(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, ("llama3:8b", "qwen2.5-coder:7b", "phi4:14b"), {
        "llama3:8b": _info(8192, "completion"),
        "qwen2.5-coder:7b": _info(8192, "completion"),  # a short context despite its family
        "phi4:14b": _info(16384, "completion"),
    })
    assert llm.LLMClient().ollama_model == "phi4:14b"


def test_the_family_order_ranks_long_context_models(monkeypatch: pytest.MonkeyPatch) -> None:
    long = _info(32768, "completion")
    _probe(monkeypatch, ("mistral-nemo:12b", "gemma3:12b", "qwen3:8b", "qwen2.5-coder:14b"), {
        name: long for name in ("mistral-nemo:12b", "gemma3:12b", "qwen3:8b", "qwen2.5-coder:14b")
    })
    assert llm.LLMClient().ollama_model == "qwen2.5-coder:14b"
    _probe(monkeypatch, ("mistral-nemo:12b", "gemma3:12b", "qwen3:8b"), {
        name: long for name in ("mistral-nemo:12b", "gemma3:12b", "qwen3:8b")
    })
    assert llm.LLMClient().ollama_model == "qwen3:8b"


def test_embedding_capability_is_not_picked(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, ("bge-m3:latest", "llama3:8b"), {
        "bge-m3:latest": _info(8192, "embedding"),  # no "embed" in its name
        "llama3:8b": _info(8192, "completion"),
    })
    assert llm.LLMClient().ollama_model == "llama3:8b"


def test_explicit_model_wins_over_ranking(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, ("qwen2.5-coder:14b",), {"qwen2.5-coder:14b": _info(32768, "completion")})
    monkeypatch.setenv("OLLAMA_MODEL", "llama3:8b")
    assert llm.LLMClient().ollama_model == "llama3:8b"


def test_a_failed_probe_is_asked_again_by_the_next_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    """A long-lived process (the MCP server) sees Ollama start and models change between scans,
    and one scan still asks once."""
    probe = llm.local_ollama_models.real  # type: ignore[attr-defined]  # conftest stubs the probe out
    monkeypatch.setattr(llm, "local_ollama_models", probe)
    answers = [ConnectionError("refused"), {"models": [{"name": "qwen2.5:7b"}]},
               {"models": [{"name": "qwen2.5:7b"}, {"name": "llama3.1:8b"}]}]
    calls: list[str] = []

    def get(url: str, timeout: float) -> _Resp:
        calls.append(url)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return _Resp(answer)

    monkeypatch.setattr(llm.requests, "get", get)
    for name in llm.CONFIG_VARS:
        monkeypatch.delenv(name, raising=False)
    try:
        llm.LLMClient()  # scan 1: Ollama not running yet
        assert not llm.llm_configured() and not llm.llm_configured()
        llm.LLMClient()  # scan 2: Ollama started
        assert llm.local_ollama_models() == ("qwen2.5:7b",) and llm.llm_configured()
        llm.LLMClient()  # scan 3: a model pulled
        assert llm.local_ollama_models() == ("qwen2.5:7b", "llama3.1:8b")
        assert len(calls) == 3  # once per scan
    finally:
        probe.cache_clear()
