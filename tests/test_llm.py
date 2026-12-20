"""Tests for LLM client fallback behavior."""
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from aws_arch_agent.tools.llm import (
    CONFIG_VARS,
    DEFAULT_OLLAMA_NUM_CTX,
    NOT_CONFIGURED,
    NO_LLM,
    LLMClient,
    LLMResult,
    aggregate_results,
)


def test_no_server_configured_makes_no_call(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in CONFIG_VARS:
        monkeypatch.delenv(name, raising=False)
    with patch("aws_arch_agent.tools.llm.requests.Session.post") as post:
        result = LLMClient().polish("the prompt", "system")
    post.assert_not_called()
    assert (result.status, result.text, result.reason) == ("skipped", "the prompt", NOT_CONFIGURED)


@pytest.mark.parametrize("name, value", [
    ("OLLAMA_HOST", "http://models.internal:11434"),
    ("LLM_BASE_URL", "http://models.internal:8000/v1"),
])
def test_a_configured_server_is_called(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    for var in CONFIG_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv(name, value)
    monkeypatch.setenv("LLM_MODEL", "qwen")
    reply = MagicMock()
    reply.json.return_value = {"message": {"content": "ok"}, "choices": [{"message": {"content": "ok"}}]}
    client = LLMClient()
    if name == "LLM_BASE_URL":
        client.provider = "selfhosted"
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=reply) as post:
        result = client.polish("p", "s")
    # Ollama is also asked once for the model's context length (/api/show).
    assert [c for c in post.call_args_list if not c.args[0].endswith("/api/show")] == [post.call_args]
    assert result.status == "ok"


def test_ollama_fallback_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "http://localhost:11434")
    client = LLMClient()
    client.provider = "ollama"
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=ConnectionError("down")):
        result = client.polish("original markdown", "system")
    assert result.text == "original markdown"
    assert result.status == "fallback"
    assert result.reason == "Ollama request failed"
    assert result.line == "LLM: fallback (Ollama request failed)"


def _ollama_reply(body: dict) -> MagicMock:
    response = MagicMock()
    response.json.return_value = body
    return response


def _client(monkeypatch: pytest.MonkeyPatch, provider: str) -> LLMClient:
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.setenv("OLLAMA_MODEL", "llama3:8b")
    monkeypatch.setenv("LLM_BASE_URL", "http://models.internal:8000/v1/")
    monkeypatch.setenv("LLM_MODEL", "qwen")
    return LLMClient()


def test_ollama_success_reports_provider_and_model(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")
    reply = _ollama_reply({"message": {"content": "polished"}})
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=reply):
        result = client.polish("prompt", "system")
    assert (result.text, result.status, result.provider, result.model, result.reason) == (
        "polished", "ok", "ollama", "llama3:8b", None,
    )
    assert result.line == "LLM: ollama/llama3:8b responded"


@pytest.mark.parametrize("provider", ["openai", "anthropic", "mystery"])
def test_other_providers_are_refused_without_a_call(
    monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    client = _client(monkeypatch, provider)
    with patch("aws_arch_agent.tools.llm.requests.Session.post") as post:
        result = client.polish("prompt", "system")
    post.assert_not_called()
    assert (result.status, result.text) == ("fallback", "prompt")
    assert result.line == (
        "LLM: fallback (unsupported LLM_PROVIDER, use ollama, selfhosted, or bedrock)"
    )


def test_no_cloud_sdk_in_the_source_or_the_dependencies() -> None:
    root = Path(__file__).resolve().parents[1]
    importing = re.compile(r"^\s*(?:from|import)\s+(?:openai|anthropic)\b", re.MULTILINE)
    assert [p for p in (root / "src").rglob("*.py") if importing.search(p.read_text())] == []
    pyproject = (root / "pyproject.toml").read_text()
    assert '"openai' not in pyproject and '"anthropic' not in pyproject


def test_failure_reason_holds_no_exception_text(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "http://secret-host:1")
    client = _client(monkeypatch, "ollama")
    error = requests.ConnectionError("http://secret-host:1 refused key=abc")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=error):
        result = client.polish("prompt", "system")
    assert result.reason == "Ollama request failed"
    assert "secret-host" not in result.line
    assert "secret-host" not in str(result.to_dict())


@pytest.mark.parametrize("body", [
    {"message": {"content": ""}},
    {"message": {"content": "  \n"}},
    {"message": {}},
    {},
])
def test_ollama_empty_reply_is_invalid(monkeypatch: pytest.MonkeyPatch, body: dict) -> None:
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=_ollama_reply(body)):
        result = client.polish("prompt", "system")
    assert result.status == "invalid"
    assert result.text == "prompt"
    assert result.line == "LLM: invalid (Ollama returned an empty reply)"


def _selfhosted_reply(content: object) -> MagicMock:
    return _ollama_reply({"choices": [{"message": {"content": content}}]})


def test_selfhosted_success_reports_provider_and_model(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "selfhosted")
    with patch(
        "aws_arch_agent.tools.llm.requests.Session.post", return_value=_selfhosted_reply("answer")
    ) as post:
        result = client.polish("prompt", "system")
    assert (result.text, result.status) == ("answer", "ok")
    assert result.line == "LLM: selfhosted/qwen responded"
    assert post.call_args.args[0] == "http://models.internal:8000/v1/chat/completions"
    assert post.call_args.kwargs["timeout"] == 300
    payload = post.call_args.kwargs["json"]
    assert payload["model"] == "qwen"
    assert payload["max_tokens"] == 4096
    assert payload["messages"][1] == {"role": "user", "content": "prompt"}


@pytest.mark.parametrize("variable, reason", [
    ("LLM_BASE_URL", "LLM_BASE_URL not set"),
    ("LLM_MODEL", "LLM_MODEL not set"),
])
def test_selfhosted_settings_are_required(
    monkeypatch: pytest.MonkeyPatch, variable: str, reason: str
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "selfhosted")
    monkeypatch.setenv("LLM_BASE_URL", "http://models.internal:8000/v1")
    monkeypatch.setenv("LLM_MODEL", "qwen")
    monkeypatch.delenv(variable)
    with patch("aws_arch_agent.tools.llm.requests.Session.post") as post:
        result = LLMClient().polish("prompt", "system")
    post.assert_not_called()
    assert (result.status, result.reason, result.text) == ("fallback", reason, "prompt")


def test_selfhosted_failure_and_empty_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "selfhosted")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=ConnectionError("down")):
        failed = client.polish("prompt", "system")
    assert (failed.status, failed.reason) == ("fallback", "Self-hosted LLM request failed")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=_selfhosted_reply(None)):
        empty = client.polish("prompt", "system")
    assert (empty.status, empty.text) == ("invalid", "prompt")
    assert empty.reason == "Self-hosted LLM returned an empty reply"


OK = LLMResult("a", "ok", "ollama", "llama3:8b")
FALLBACK = LLMResult("b", "fallback", "ollama", "llama3:8b", "Ollama request failed")
INVALID = LLMResult("c", "invalid", "ollama", "llama3:8b", "Ollama returned an empty reply")


def test_aggregate_all_ok() -> None:
    run = aggregate_results([OK, OK])
    assert run.status == "ok"
    assert run.line == "LLM: ollama/llama3:8b responded"
    assert run.text == ""


def test_aggregate_mixed_reports_first_non_ok() -> None:
    mixed = aggregate_results([OK, FALLBACK, INVALID])
    assert mixed.line == "LLM: fallback (Ollama request failed)"
    assert aggregate_results([INVALID, OK, FALLBACK]).status == "invalid"
    assert aggregate_results([OK, OK, FALLBACK]).reason == "Ollama request failed"


def test_aggregate_all_skipped() -> None:
    assert aggregate_results([NO_LLM, NO_LLM]).line == "LLM: skipped (--no-llm)"


def test_aggregate_no_calls_never_claims_responded() -> None:
    assert aggregate_results([]).line == "LLM: skipped (no LLM call made)"


def test_to_dict_leaves_the_text_out() -> None:
    assert FALLBACK.to_dict() == {
        "status": "fallback",
        "provider": "ollama",
        "model": "llama3:8b",
        "reason": "Ollama request failed",
    }


def _sent_num_ctx(client: LLMClient) -> int:
    reply = _ollama_reply({"message": {"content": "ok"}})
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=reply) as post:
        client.polish("prompt", "system")
    return post.call_args.kwargs["json"]["options"]["num_ctx"]


def test_ollama_context_fits_the_largest_prompt_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_NUM_CTX", raising=False)
    assert _sent_num_ctx(_client(monkeypatch, "ollama")) == DEFAULT_OLLAMA_NUM_CTX


def test_ollama_context_can_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_NUM_CTX", "8192")
    assert _sent_num_ctx(_client(monkeypatch, "ollama")) == 8192


@pytest.mark.parametrize("value", ["0", "-1", "lots", "1.5"])
def test_a_bad_ollama_context_falls_back_to_the_default(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("OLLAMA_NUM_CTX", value)
    assert _sent_num_ctx(_client(monkeypatch, "ollama")) == DEFAULT_OLLAMA_NUM_CTX


def test_ollama_calls_take_turns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Six pillars in parallel never have two HTTP calls open against one Ollama."""
    import threading
    import time

    client = _client(monkeypatch, "ollama")
    open_calls, most = 0, 0
    guard = threading.Lock()

    def post(*_a: object, **_k: object) -> MagicMock:
        nonlocal open_calls, most
        with guard:
            open_calls += 1
            most = max(most, open_calls)
        time.sleep(0.02)
        with guard:
            open_calls -= 1
        return _ollama_reply({"message": {"content": "ok"}})

    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=post):
        threads = [threading.Thread(target=client.polish, args=("p", "s")) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert most == 1


def test_the_progress_line_names_the_call_in_flight(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_arch_agent.tools import llm

    client = _client(monkeypatch, "ollama")
    seen: list[str] = []
    monkeypatch.setattr(llm, "report", lambda line: seen.append(line))
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=_ollama_reply({"message": {"content": "ok"}})):
        with llm.activity("Reviewing Security"):
            client.polish("p", "s")
        client.polish("p", "s")  # no activity: nothing printed
    assert seen == ["Reviewing Security"]


@pytest.mark.parametrize("value, expected", [(None, 300), ("45", 45), ("0", 300), ("soon", 300), ("inf", 300)])
def test_timeout_defaults_to_300_and_can_be_set(
    monkeypatch: pytest.MonkeyPatch, value: str | None, expected: float
) -> None:
    client = _client(monkeypatch, "ollama")
    if value is None:
        monkeypatch.delenv("LLM_TIMEOUT_S", raising=False)
    else:
        monkeypatch.setenv("LLM_TIMEOUT_S", value)
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=_ollama_reply({"message": {"content": "ok"}})) as post:
        client.polish("p", "s")
    assert post.call_args.kwargs["timeout"] == expected


def test_json_reply_asks_ollama_for_json(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=_ollama_reply({"message": {"content": "{}"}})) as post:
        client.polish("p", "s", json_reply=True)
        assert post.call_args.kwargs["json"]["format"] == "json"
        client.polish("p", "s")
        assert "format" not in post.call_args.kwargs["json"]


def test_aggregate_partial_keeps_what_answered() -> None:
    ok = LLMResult("a", "ok", "ollama", "llama3:8b")
    bad = LLMResult("p", "invalid", "ollama", "llama3:8b", "reply is not JSON")
    assert aggregate_results([ok, bad]).status == "invalid"  # default unchanged
    run = aggregate_results([ok, ok, bad], allow_partial=True)
    assert run.status == "partial" and run.line == "LLM: partial (2 of 3 calls answered; reply is not JSON)"
    assert aggregate_results([ok, ok], allow_partial=True).status == "ok"
    assert aggregate_results([bad], allow_partial=True).status == "invalid"


def _ollama_with_context(trained: int | None):
    """requests.post for an Ollama whose model was trained on `trained` tokens."""
    def post(url: str, **kwargs):
        if url.endswith("/api/show"):
            info = {"general.architecture": "llama"}
            if trained is not None:
                info["llama.context_length"] = trained
            return _ollama_reply({"model_info": info})
        return _ollama_reply({"message": {"content": "ok"}})
    return post


def test_ollama_context_is_capped_at_the_trained_length(monkeypatch: pytest.MonkeyPatch) -> None:
    # llama3:8b: Ollama runs 8192 whatever num_ctx asks, and cuts a longer prompt from the middle.
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_ollama_with_context(8192)) as post:
        client.polish("text", system="s")
        assert client.prompt_chars(48_000) == (8192 - 2048) * 7 // 2
    chat = [c for c in post.call_args_list if c.args[0].endswith("/api/chat")]
    assert chat[0].kwargs["json"]["options"]["num_ctx"] == 8192
    assert sum(c.args[0].endswith("/api/show") for c in post.call_args_list) == 1  # asked once


@pytest.mark.parametrize("trained", [None, 131072])
def test_a_long_or_unknown_context_keeps_the_full_prompt(monkeypatch: pytest.MonkeyPatch, trained) -> None:
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_ollama_with_context(trained)):
        assert client.context_tokens() == DEFAULT_OLLAMA_NUM_CTX
        assert client.prompt_chars(48_000) == 48_000


def test_a_selfhosted_server_keeps_the_full_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    with patch("aws_arch_agent.tools.llm.requests.Session.post") as post:
        assert _client(monkeypatch, "selfhosted").prompt_chars(48_000) == 48_000
    post.assert_not_called()


def test_a_failed_context_lookup_is_asked_again(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=requests.Timeout("slow")):
        assert client.context_tokens() == DEFAULT_OLLAMA_NUM_CTX
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_ollama_with_context(8192)):
        assert client.context_tokens() == 8192


def _show_and_chat(capabilities: list[str] | None = None, trained: int = 32768, chat_status: int = 200):
    """Session.post for an Ollama whose model has these /api/show capabilities."""
    def post(url: str, **kwargs):
        if url.endswith("/api/show"):
            body = {"model_info": {"qwen3.context_length": trained}}
            if capabilities is not None:
                body["capabilities"] = capabilities
            return _ollama_reply(body)
        reply = _ollama_reply({"message": {"content": "{}"}, "prompt_eval_count": 10, "eval_count": 2,
                               "total_duration": 1_500_000_000})
        reply.status_code = chat_status
        return reply
    return post


def _chats(post: MagicMock) -> list:
    return [c for c in post.call_args_list if c.args[0].endswith("/api/chat")]


def test_model_info_is_cached_per_host_and_model(monkeypatch: pytest.MonkeyPatch) -> None:
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"])) as post:
        for _ in range(3):
            client = _client(monkeypatch, "ollama")  # a new client per pillar still asks once
            client.polish("p", "s")
            client.prompt_chars(48_000)
        shows = [c for c in post.call_args_list if c.args[0].endswith("/api/show")]
        assert len(shows) == 1
        monkeypatch.setenv("OLLAMA_MODEL", "qwen3:4b")
        LLMClient().polish("p", "s")
        assert sum(c.args[0].endswith("/api/show") for c in post.call_args_list) == 2


def test_a_client_reuses_one_session(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")
    sessions: set[int] = set()

    def post(self, url: str, **kwargs):  # autospec passes the session
        sessions.add(id(self))
        return _show_and_chat(["completion"])(url, **kwargs)

    with patch("aws_arch_agent.tools.llm.requests.Session.post", autospec=True, side_effect=post):
        client.polish("p", "s")
        client.polish("p", "s")
    assert sessions == {id(client.session)}
    assert client.session.get_adapter("http://localhost:11434")._pool_maxsize == 1


@pytest.mark.parametrize("value, expected", [(None, 1), ("3", 3), ("0", 1), ("-2", 1), ("many", 1)])
def test_concurrency_comes_from_the_env(monkeypatch: pytest.MonkeyPatch, value, expected) -> None:
    if value is not None:
        monkeypatch.setenv("OLLAMA_CONCURRENCY", value)
    client = _client(monkeypatch, "ollama")
    assert client.concurrency == expected
    assert client.session.get_adapter("http://x")._pool_maxsize == expected


def test_ollama_concurrency_allows_parallel_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading
    import time

    monkeypatch.setenv("OLLAMA_CONCURRENCY", "2")
    client = _client(monkeypatch, "ollama")
    open_calls, most = 0, 0
    guard = threading.Lock()

    def post(url: str, **_k: object) -> MagicMock:
        nonlocal open_calls, most
        if url.endswith("/api/show"):
            return _ollama_reply({})
        with guard:
            open_calls += 1
            most = max(most, open_calls)
        time.sleep(0.05)
        with guard:
            open_calls -= 1
        return _ollama_reply({"message": {"content": "ok"}})

    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=post):
        threads = [threading.Thread(target=client.polish, args=("p", "s")) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert most == 2


SCHEMA = {"type": "object", "required": ["verdicts"], "properties": {"verdicts": {"type": "array"}}}


def test_a_schema_is_sent_as_the_format(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"])) as post:
        result = client.polish("p", "s", json_reply=SCHEMA)
    assert result.status == "ok"
    assert _chats(post)[-1].kwargs["json"]["format"] == SCHEMA


def test_an_old_ollama_gets_plain_json_after_a_400(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")
    statuses = iter([400, 200, 200])

    def post(url: str, **kwargs):
        if url.endswith("/api/show"):
            return _ollama_reply({})
        reply = _ollama_reply({"message": {"content": "{}"}})
        reply.status_code = next(statuses)
        return reply

    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=post) as post_mock:
        assert client.polish("p", "s", json_reply=SCHEMA).status == "ok"
        assert [c.kwargs["json"]["format"] for c in _chats(post_mock)] == [SCHEMA, "json"]
        client.polish("p", "s", json_reply=SCHEMA)  # remembered for this host
        assert _chats(post_mock)[-1].kwargs["json"]["format"] == "json"


@pytest.mark.parametrize("capabilities, env, expected", [
    (["completion", "thinking"], None, False),
    (["completion", "thinking"], "true", True),
    (["completion", "thinking"], "auto", False),
    (["completion"], "true", "absent"),  # a model that cannot think is never asked to
    (None, None, "absent"),  # an Ollama that does not report capabilities
])
def test_thinking_is_off_by_default(monkeypatch: pytest.MonkeyPatch, capabilities, env, expected) -> None:
    if env is not None:
        monkeypatch.setenv("OLLAMA_THINK", env)
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(capabilities)) as post:
        client.polish("p", "s", json_reply=True)
    payload = _chats(post)[-1].kwargs["json"]
    assert payload.get("think", "absent") == expected


@pytest.mark.parametrize("temperature, expected", [(None, 0.0), ("0.3", 0.3), ("hot", 0.0), ("9", 0.0)])
def test_sampling_is_deterministic_and_bounded(monkeypatch: pytest.MonkeyPatch, temperature, expected) -> None:
    if temperature is not None:
        monkeypatch.setenv("OLLAMA_TEMPERATURE", temperature)
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"])) as post:
        client.polish("p", "s")
    payload = _chats(post)[-1].kwargs["json"]
    assert payload["options"]["temperature"] == expected
    assert payload["options"]["num_predict"] == 4096
    assert payload["keep_alive"] == "10m"


def test_keep_alive_can_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_KEEP_ALIVE", "-1")
    client = _client(monkeypatch, "ollama")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"])) as post:
        client.polish("p", "s")
    assert _chats(post)[-1].kwargs["json"]["keep_alive"] == -1  # a bare number is seconds to Ollama


@pytest.mark.parametrize("raw, expected, ignored", [
    ("-1", -1, False), ("300", 300, False), ("10m", "10m", False), ("1h30m", "1h30m", False), ("+5m", "+5m", False),
    ("--1", "10m", True), ("-", "10m", True), ("forever", "10m", True), ("1.5", "10m", True),
])
def test_keep_alive_values(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
                           raw: str, expected: object, ignored: bool) -> None:
    from aws_arch_agent.tools import llm

    monkeypatch.setenv("OLLAMA_KEEP_ALIVE", raw)
    with caplog.at_level("WARNING", logger=llm.logger.name):
        assert llm.ollama_keep_alive() == expected
    assert ("Ignoring OLLAMA_KEEP_ALIVE" in caplog.text) is ignored


def test_bad_keep_alive_falls_back_to_config(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_arch_agent.tools import llm

    monkeypatch.setenv("OLLAMA_KEEP_ALIVE", "--1")
    with llm.use_settings(llm.LLMSettings(keep_alive="30m")):
        assert llm.ollama_keep_alive() == "30m"


def test_selfhosted_sampling_is_deterministic(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "selfhosted")
    with patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=_selfhosted_reply("a")) as post:
        client.polish("p", "s")
    assert post.call_args.kwargs["json"]["temperature"] == 0


def test_ollama_timing_is_logged(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    client = _client(monkeypatch, "ollama")
    with caplog.at_level("INFO", logger="aws_arch_agent.tools.llm"):
        with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"])):
            client.polish("p", "s")
    assert "Ollama llama3:8b: 10 prompt tokens, 2 reply tokens, 1.5s" in caplog.text


@pytest.mark.parametrize("prompt_chars, expected", [
    (1_000, 8192), (21_504, 8192), (21_505, 16384), (43_008, 16384), (60_000, 24576), (500_000, 32768),
])
def test_a_scan_picks_one_context_bucket(monkeypatch: pytest.MonkeyPatch, prompt_chars, expected) -> None:
    client = _client(monkeypatch, "ollama")
    client.size_context(prompt_chars)
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"], 131072)) as post:
        client.polish("p", "s")
        client.polish("p", "s")
    assert {c.kwargs["json"]["options"]["num_ctx"] for c in _chats(post)} == {expected}


def test_a_scan_context_is_capped_at_the_trained_length(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")
    client.size_context(60_000)
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"], 8192)):
        assert client.context_tokens() == 8192


def test_an_explicit_context_is_not_resized(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_NUM_CTX", "12000")
    client = _client(monkeypatch, "ollama")
    client.size_context(1_000)
    assert _sent_num_ctx(client) == 12000


def test_a_failing_show_is_asked_once_per_request(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")

    def post(url: str, **kwargs):
        if url.endswith("/api/show"):
            raise requests.Timeout("slow")
        return _ollama_reply({"message": {"content": "ok"}})

    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=post) as post_mock:
        client.polish("p", "s")
    assert sum(c.args[0].endswith("/api/show") for c in post_mock.call_args_list) == 1


def test_a_400_unrelated_to_the_schema_does_not_drop_it(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, "ollama")

    def post(url: str, **kwargs):
        reply = _ollama_reply({})
        reply.status_code = 200 if url.endswith("/api/show") else 400
        reply.raise_for_status.side_effect = None if url.endswith("/api/show") else requests.HTTPError("400")
        return reply

    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=post):
        assert client.polish("p", "s", json_reply=SCHEMA).status == "fallback"
    with patch("aws_arch_agent.tools.llm.requests.Session.post", side_effect=_show_and_chat(["completion"])) as ok:
        client.polish("p", "s", json_reply=SCHEMA)
    assert _chats(ok)[-1].kwargs["json"]["format"] == SCHEMA


# --- Amazon Bedrock (LLM_PROVIDER=bedrock) -------------------------------------------------

ERGO = "us.amazon.ergo-1.0"


def _bedrock(monkeypatch: pytest.MonkeyPatch, **env: str) -> LLMClient:
    for name in (*CONFIG_VARS, "BEDROCK_MODEL", "BEDROCK_REGION", "BEDROCK_MAX_TOKENS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LLM_PROVIDER", "bedrock")
    monkeypatch.setenv("BEDROCK_MODEL", ERGO)
    for name, value in env.items():
        if value:
            monkeypatch.setenv(name, value)
        else:
            monkeypatch.delenv(name, raising=False)
    return LLMClient()


def _converse(*blocks: dict) -> dict:
    return {"output": {"message": {"role": "assistant", "content": list(blocks)}}}


def _runtime(response: object = None, error: Exception | None = None) -> MagicMock:
    runtime = MagicMock()
    if error is not None:
        runtime.converse.side_effect = error
    else:
        runtime.converse.return_value = response
    return runtime


def _polish_bedrock(client: LLMClient, runtime: MagicMock) -> LLMResult:
    with patch.object(LLMClient, "_bedrock_client", return_value=runtime), \
            patch("aws_arch_agent.tools.llm.requests.Session.post") as post:
        result = client.polish("prompt", "system")
    post.assert_not_called()
    return result


def test_bedrock_converse_reply_is_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _bedrock(monkeypatch)
    runtime = _runtime(_converse({"text": "polished"}))
    result = _polish_bedrock(client, runtime)
    assert (result.text, result.status, result.provider, result.model, result.reason) == (
        "polished", "ok", "bedrock", ERGO, None,
    )
    assert result.line == f"LLM: bedrock/{ERGO} responded"
    runtime.converse.assert_called_once_with(
        modelId=ERGO,
        system=[{"text": "system"}],
        messages=[{"role": "user", "content": [{"text": "prompt"}]}],
        inferenceConfig={"maxTokens": 8192},
    )


def test_bedrock_reasoning_blocks_are_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    reasoning = {"reasoningContent": {"reasoningText": {"text": "thinking...", "signature": "x"}}}
    result = _polish_bedrock(_bedrock(monkeypatch), _runtime(_converse(reasoning, {"text": "answer"})))
    assert (result.status, result.text) == ("ok", "answer")


@pytest.mark.parametrize("response", [
    _converse({"reasoningContent": {"reasoningText": {"text": "thinking only"}}}),
    _converse({"text": "  \n"}),
    _converse(),
    {"output": {}},
    {},
])
def test_bedrock_empty_reply_is_invalid(monkeypatch: pytest.MonkeyPatch, response: dict) -> None:
    result = _polish_bedrock(_bedrock(monkeypatch), _runtime(response))
    assert (result.status, result.text, result.provider, result.model) == (
        "invalid", "prompt", "bedrock", ERGO,
    )
    assert result.reason == "Bedrock returned an empty reply"


def test_bedrock_model_falls_back_to_llm_model(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _bedrock(monkeypatch, BEDROCK_MODEL="", LLM_MODEL="global.amazon.ergo-1.0")
    assert client.bedrock_model == "global.amazon.ergo-1.0"


def test_bedrock_without_a_model_makes_no_client(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _bedrock(monkeypatch, BEDROCK_MODEL="")
    with patch.object(LLMClient, "_bedrock_client") as factory:
        result = client.polish("prompt", "system")
    factory.assert_not_called()
    assert (result.status, result.text, result.provider, result.model, result.reason) == (
        "fallback", "prompt", "bedrock", None, "BEDROCK_MODEL not set",
    )


@pytest.mark.parametrize("raw, expected", [
    ("", 8192), ("16000", 16000), ("0", 8192), ("-1", 8192), ("lots", 8192),
])
def test_bedrock_max_tokens(monkeypatch: pytest.MonkeyPatch, raw: str, expected: int) -> None:
    client = _bedrock(monkeypatch, BEDROCK_MAX_TOKENS=raw)
    runtime = _runtime(_converse({"text": "ok"}))
    _polish_bedrock(client, runtime)
    assert runtime.converse.call_args.kwargs["inferenceConfig"] == {"maxTokens": expected}


def _fake_sdk() -> tuple[MagicMock, MagicMock, dict]:
    boto3, config_module = MagicMock(), MagicMock()
    botocore = MagicMock(config=config_module)
    modules = {"boto3": boto3, "botocore": botocore, "botocore.config": config_module}
    return boto3, config_module, modules


def test_bedrock_client_gets_region_timeout_and_adaptive_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_TIMEOUT_S", "120")
    client = _bedrock(monkeypatch, BEDROCK_REGION="eu-west-1")
    boto3, config_module, modules = _fake_sdk()
    with patch.dict("sys.modules", modules):
        runtime = client._bedrock_client()
        assert client._bedrock_client() is runtime  # built once per client
    boto3.Session.assert_called_once_with(region_name="eu-west-1")
    config_module.Config.assert_called_once_with(
        read_timeout=120.0,
        connect_timeout=10,
        retries={"max_attempts": 5, "mode": "adaptive"},
    )
    boto3.Session.return_value.client.assert_called_once_with(
        "bedrock-runtime", config=config_module.Config.return_value,
    )


def test_bedrock_client_is_built_once_across_threads(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    client = _bedrock(monkeypatch)
    boto3, _, modules = _fake_sdk()
    built: list[object] = []
    with patch.dict("sys.modules", modules):
        threads = [threading.Thread(target=lambda: built.append(client._bedrock_client()))
                   for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
    boto3.Session.assert_called_once()
    assert len(built) == 6 and len({id(b) for b in built}) == 1


def test_bedrock_region_defaults_to_the_session(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _bedrock(monkeypatch)
    boto3, _, modules = _fake_sdk()
    with patch.dict("sys.modules", modules):
        client._bedrock_client()
    boto3.Session.assert_called_once_with(region_name=None)


def test_bedrock_without_boto3_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _bedrock(monkeypatch)
    with patch.dict("sys.modules", {"boto3": None}):  # None makes the import raise ImportError
        result = client.polish("prompt", "system")
    assert (result.status, result.text, result.provider) == ("fallback", "prompt", "bedrock")
    assert result.reason == "boto3 not installed (install aws-arch-agent[bedrock])"


SECRET = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/x AKIAIOSFODNN7EXAMPLE"


def _botocore_error(name: str, base: type[Exception] = Exception) -> type[Exception]:
    return type(name, (base,), {})


def _client_error(code: str) -> Exception:
    error = _botocore_error("ClientError")(SECRET)
    error.response = {"Error": {"Code": code, "Message": SECRET}}  # type: ignore[attr-defined]
    return error


@pytest.mark.parametrize("error, reason", [
    (_botocore_error("NoCredentialsError")(SECRET), "no AWS credentials for Bedrock"),
    (_botocore_error("PartialCredentialsError")(SECRET), "no AWS credentials for Bedrock"),
    # botocore's subclasses are matched through their bases
    (_botocore_error("Sub", _botocore_error("NoCredentialsError"))(SECRET),
     "no AWS credentials for Bedrock"),
    (_botocore_error("NoRegionError")(SECRET), "no AWS region configured for Bedrock"),
    (_client_error("ThrottlingException"), "Bedrock request throttled"),
    (_client_error("AccessDeniedException"), "Bedrock access denied"),
    (_client_error("ValidationException"), "Bedrock rejected the request"),
    (_client_error("ModelNotReadyException"), "Bedrock request failed"),
    (RuntimeError(SECRET), "Bedrock request failed"),
])
def test_bedrock_errors_have_static_reasons(
    monkeypatch: pytest.MonkeyPatch, error: Exception, reason: str
) -> None:
    result = _polish_bedrock(_bedrock(monkeypatch), _runtime(error=error))
    assert (result.status, result.text, result.provider, result.model, result.reason) == (
        "fallback", "prompt", "bedrock", ERGO, reason,
    )
    for leak in ("arn:aws", "123456789012", "AKIA"):
        assert leak not in result.line
        assert leak not in str(result.to_dict())


def test_bedrock_keeps_the_full_prompt_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _bedrock(monkeypatch)
    with patch("aws_arch_agent.tools.llm.requests.Session.post") as post, \
            patch("aws_arch_agent.tools.llm.requests.get") as get:
        assert client.prompt_chars(48_000) == 48_000
    post.assert_not_called()
    get.assert_not_called()


def test_bedrock_calls_run_in_parallel(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    client = _bedrock(monkeypatch)
    both_in_flight = threading.Barrier(2, timeout=5)

    def converse(**_: object) -> dict:
        both_in_flight.wait()  # breaks (and fails the call) if calls take turns
        return _converse({"text": "ok"})

    runtime = MagicMock()
    runtime.converse.side_effect = converse
    results: list[LLMResult] = []
    with patch.object(LLMClient, "_bedrock_client", return_value=runtime), \
            patch("aws_arch_agent.tools.llm._ollama_slots", side_effect=AssertionError("slot taken")):
        threads = [threading.Thread(target=lambda: results.append(client.polish("p", "s")))
                   for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
    assert [r.status for r in results] == ["ok", "ok"]


@pytest.mark.parametrize("provider", ["ollama", "selfhosted"])
def test_aws_settings_alone_never_reach_bedrock(
    monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("BEDROCK_MODEL", ERGO)
    client = _client(monkeypatch, provider)
    reply = _ollama_reply({"message": {"content": "ok"}, "choices": [{"message": {"content": "ok"}}]})
    with patch.object(LLMClient, "_bedrock_client", side_effect=AssertionError("Bedrock")), \
            patch("aws_arch_agent.tools.llm.requests.Session.post", return_value=reply):
        result = client.polish("prompt", "system")
    assert (result.status, result.provider) == ("ok", provider)


def test_the_llm_module_does_not_import_boto3() -> None:
    import subprocess
    import sys

    code = (
        "import sys, aws_arch_agent.tools.llm as m; m.LLMClient(); "
        "print('boto3' in sys.modules or 'botocore' in sys.modules)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"
