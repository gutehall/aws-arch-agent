"""LLM client: Ollama or an OpenAI-compatible server you host, or Amazon Bedrock when opted in."""
from __future__ import annotations

import functools
from contextlib import contextmanager
from dataclasses import dataclass, replace
import logging
import math
import os
import re
import threading
from typing import Any, Iterable, Iterator, Literal

import requests
from requests.adapters import HTTPAdapter

from aws_arch_agent.progress import report

logger = logging.getLogger(__name__)

# The same bound on every request, so a stalled model cannot hang a scan. A local model
# answering a full verdict batch can take minutes; LLM_TIMEOUT_S overrides it.
DEFAULT_LLM_TIMEOUT_S = 300
# Room for a full batch of verdicts, so the reply is not cut off into invalid JSON.
MAX_REPLY_TOKENS = 4096
# Ollama silently cuts a prompt longer than its context, and its default is far below a full
# verdict batch (48k characters) or the hypothesis prompt (about 29k characters of IaC catalog
# plus the source), with room for the reply. A scan picks one of CONTEXT_BUCKETS for its largest
# prompt (LLMClient.size_context); this is the context before it does, or when it never does.
# Ollama also caps it at the model's trained context, so verdict and hypothesis prompts are
# sized to LLMClient.prompt_chars, which knows both.
DEFAULT_OLLAMA_NUM_CTX = 24576
# One size per scan, so Ollama never reallocates its KV cache between two calls of one scan.
CONTEXT_BUCKETS = (8192, 16384, 24576, 32768)
# A context at or below this forces smaller verdict batches and leaves no room for hypotheses.
SHORT_CONTEXT_TOKENS = 8192
# A pulled model with at least this context fits a verdict batch and the hypothesis catalog.
LONG_CONTEXT_TOKENS = 16384
DEFAULT_OLLAMA_KEEP_ALIVE = "10m"  # keeps the weights loaded between cdk synth and the LLM pass
DEFAULT_TEMPERATURE = 0.0  # the same verdicts for the same findings, run after run
# Characters per token when sizing a prompt to a context, as a fraction: llama3 measured
# about 4 on verdict prompts, so 3.5 leaves some room.
CHARS_PER_TOKEN = (7, 2)
SHOW_TIMEOUT_S = 10

LLMStatus = Literal["ok", "fallback", "skipped", "invalid", "partial"]

# A local Ollama answers OLLAMA_NUM_PARALLEL requests at a time (1 unless its operator raised
# it) and queues the rest, so callers past that would spend their timeout waiting in its queue.
# They take turns here instead, OLLAMA_CONCURRENCY at a time.
DEFAULT_OLLAMA_CONCURRENCY = 1
# Bedrock reply budget. A reasoning model (Amazon Ergo) thinks before it answers and needs at
# least 8192 output tokens to reach the text; leaving maxTokens unset reserves the model's whole
# output quota per request and gets throttled. BEDROCK_MAX_TOKENS overrides it.
DEFAULT_BEDROCK_MAX_TOKENS = 8192
BEDROCK_CONNECT_TIMEOUT_S = 10
BEDROCK_MAX_ATTEMPTS = 5
# Static reasons for Bedrock failures, by botocore exception class or ClientError code, so no
# exception text (ARNs, account IDs, credentials) reaches the report.
_BEDROCK_ERRORS = {
    "NoCredentialsError": "no AWS credentials for Bedrock",
    "PartialCredentialsError": "no AWS credentials for Bedrock",
    "NoRegionError": "no AWS region configured for Bedrock",
}
_BEDROCK_CLIENT_ERRORS = {
    "ThrottlingException": "Bedrock request throttled",
    "AccessDeniedException": "Bedrock access denied",
    "ValidationException": "Bedrock rejected the request",
}
BEDROCK_NOT_INSTALLED = "boto3 not installed (install aws-arch-agent[bedrock])"
_activity = threading.local()


@dataclass(frozen=True)
class LLMSettings:
    """The `llm:` section of a config file. None leaves a setting to its env var or default.

    Only tuning lives here. Where prompts go (OLLAMA_HOST, LLM_BASE_URL, LLM_PROVIDER) is set
    in the environment alone, so a scanned repo's config cannot send its source elsewhere.
    """

    think: bool | None = None  # None: auto, which turns thinking off on a thinking model
    num_ctx: int | None = None
    timeout_s: float | None = None
    keep_alive: str | None = None
    concurrency: int | None = None


_settings = LLMSettings()


@contextmanager
def use_settings(settings: LLMSettings | None) -> Iterator[None]:
    """Apply a config file's `llm:` section for one scan. Env vars still win over it."""
    global _settings
    previous = _settings
    _settings = settings or LLMSettings()
    try:
        yield
    finally:
        _settings = previous


@contextmanager
def activity(label: str) -> Iterator[None]:
    """Name this thread's LLM calls. The progress line shows it once a call starts, so it
    names the call in flight rather than one still waiting for its turn."""
    previous = getattr(_activity, "label", None)
    _activity.label = label
    try:
        yield
    finally:
        _activity.label = previous


def _announce() -> None:
    label = getattr(_activity, "label", None)
    if label:
        report(label)


def llm_timeout_s() -> float:
    """LLM_TIMEOUT_S when it is a positive number of seconds, else llm.timeout_s, else the default."""
    fallback = _settings.timeout_s or DEFAULT_LLM_TIMEOUT_S
    raw = os.getenv("LLM_TIMEOUT_S", "").strip()
    if not raw:
        return fallback
    try:
        value = float(raw)
    except ValueError:
        value = 0
    if math.isfinite(value) and value > 0:
        return value
    logger.warning("Ignoring LLM_TIMEOUT_S=%r: not a positive number of seconds", raw)
    return fallback


def ollama_concurrency() -> int:
    """OLLAMA_CONCURRENCY when it is a positive whole number, else llm.concurrency, else 1."""
    fallback = _settings.concurrency or DEFAULT_OLLAMA_CONCURRENCY
    raw = os.getenv("OLLAMA_CONCURRENCY", "").strip()
    if not raw:
        return fallback
    if raw.isdecimal() and int(raw) > 0:
        return int(raw)
    logger.warning("Ignoring OLLAMA_CONCURRENCY=%r: not a positive whole number", raw)
    return fallback


@functools.lru_cache(maxsize=None)
def _ollama_slots(concurrency: int) -> threading.Semaphore:
    """One semaphore per concurrency, shared by every client in the process."""
    return threading.Semaphore(concurrency)


def bedrock_max_tokens() -> int:
    """BEDROCK_MAX_TOKENS when it is a positive whole number, else 8192."""
    raw = os.getenv("BEDROCK_MAX_TOKENS", "").strip()
    if not raw:
        return DEFAULT_BEDROCK_MAX_TOKENS
    if raw.isdecimal() and int(raw) > 0:
        return int(raw)
    logger.warning("Ignoring BEDROCK_MAX_TOKENS=%r: not a positive whole number", raw)
    return DEFAULT_BEDROCK_MAX_TOKENS


def ollama_think() -> bool | None:
    """OLLAMA_THINK as a bool, else llm.think; None is auto."""
    raw = os.getenv("OLLAMA_THINK", "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    if raw and raw != "auto":
        logger.warning("Ignoring OLLAMA_THINK=%r: not true, false or auto", raw)
    return None if raw == "auto" else _settings.think


_WHOLE_NUMBER = re.compile(r"-?[0-9]+")
# A Go duration as Ollama parses one: numbers with units, such as 10m, 1h30m or -1s.
_DURATION = re.compile(r"[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:ns|us|µs|ms|s|m|h)(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:ns|us|µs|ms|s|m|h))*")


def _keep_alive_value(value: str) -> str | int | None:
    """A keep_alive as Ollama takes it: a whole number of seconds as a number, a duration with
    a unit as a string; None when it is neither."""
    if _WHOLE_NUMBER.fullmatch(value):
        return int(value)
    return value if _DURATION.fullmatch(value) else None


def ollama_keep_alive() -> str | int:
    """OLLAMA_KEEP_ALIVE, else llm.keep_alive, else 10m. Ollama reads a bare number as seconds
    and a string as a duration with a unit, so "-1" (stay loaded) is sent as a number. A value
    that is neither is ignored with a warning."""
    for name, raw in (("OLLAMA_KEEP_ALIVE", os.getenv("OLLAMA_KEEP_ALIVE", "").strip()),
                      ("llm.keep_alive", _settings.keep_alive or "")):
        if not raw:
            continue
        value = _keep_alive_value(raw)
        if value is not None:
            return value
        logger.warning("Ignoring %s=%r: not a number of seconds or a duration such as 10m", name, raw)
    return DEFAULT_OLLAMA_KEEP_ALIVE


def ollama_temperature() -> float:
    """OLLAMA_TEMPERATURE when it is a number from 0 to 2, otherwise 0."""
    raw = os.getenv("OLLAMA_TEMPERATURE", "").strip()
    if not raw:
        return DEFAULT_TEMPERATURE
    try:
        value = float(raw)
    except ValueError:
        value = -1
    if math.isfinite(value) and 0 <= value <= 2:
        return value
    logger.warning("Ignoring OLLAMA_TEMPERATURE=%r: not a number from 0 to 2", raw)
    return DEFAULT_TEMPERATURE


@dataclass(frozen=True)
class LLMResult:
    """What one LLM call, or one whole run, did. A failed call keeps the prompt as its text."""

    text: str
    status: LLMStatus
    provider: str | None = None
    model: str | None = None
    reason: str | None = None

    @property
    def line(self) -> str:
        """The one line the console and the Markdown report both print."""
        if self.status == "ok":
            return f"LLM: {self.provider}/{self.model} responded"
        return f"LLM: {self.status} ({self.reason})"

    def to_dict(self) -> dict[str, str | None]:
        """The JSON report's `llm` object. The text is the report itself, so it stays out."""
        return {
            "status": self.status,
            "provider": self.provider,
            "model": self.model,
            "reason": self.reason,
        }


NO_LLM = LLMResult("", "skipped", reason="--no-llm")
NO_CALL = LLMResult("", "skipped", reason="no LLM call made")
NOT_CONFIGURED = (
    "no LLM configured: set OLLAMA_HOST or LLM_BASE_URL, set LLM_PROVIDER=bedrock, "
    "or run Ollama on localhost:11434"
)
# Any of these means the user chose a model server. With none set, a local Ollama is used
# when one answers on its default port with at least one model pulled.
CONFIG_VARS = ("OLLAMA_HOST", "OLLAMA_MODEL", "LLM_BASE_URL", "LLM_MODEL", "LLM_PROVIDER")
LOCAL_OLLAMA = "http://localhost:11434"
# The model asked for when OLLAMA_HOST names a server and OLLAMA_MODEL does not name a model,
# or when no pulled model can chat.
DEFAULT_OLLAMA_MODEL = "llama3:8b"
LOCAL_PROBE_TIMEOUT_S = 1.0
# Pulled model families a scan prefers, best first: code and instruct models that follow a JSON
# reply format. A long enough context comes first (LONG_CONTEXT_TOKENS), then this order.
PREFERRED_FAMILIES = (
    "qwen2.5-coder", "qwen3", "qwen2.5", "llama3.3", "llama3.1", "gemma3", "mistral-nemo",
)


@functools.lru_cache(maxsize=1)
def _probe_local_ollama() -> tuple[str, ...]:
    """The models a local Ollama has pulled; empty when none answers.

    Asked once per scan: the answer is kept until the next LLMClient (one per scan) forgets
    it, so a long-lived process such as the MCP server sees Ollama start or a model arrive."""
    try:
        r = requests.get(f"{LOCAL_OLLAMA}/api/tags", timeout=LOCAL_PROBE_TIMEOUT_S)
        r.raise_for_status()
        models = r.json().get("models") or []
    except Exception:  # not running, refused, not Ollama: no LLM
        return ()
    return tuple(str(m.get("name")) for m in models if isinstance(m, dict) and m.get("name"))


local_ollama_models = _probe_local_ollama


def llm_configured() -> bool:
    """True when the environment names a model server, or a local Ollama answers with a model."""
    return any(os.getenv(name, "").strip() for name in CONFIG_VARS) or bool(local_ollama_models())


def _family_rank(name: str) -> int:
    """Where the model's family stands in PREFERRED_FAMILIES; past the end when it is not there."""
    base = name.lower().split(":", 1)[0].rsplit("/", 1)[-1]
    for rank, family in enumerate(PREFERRED_FAMILIES):
        if base == family or base.startswith(f"{family}-"):
            return rank
    return len(PREFERRED_FAMILIES)


def _default_ollama_model(session: requests.Session | None = None) -> str:
    """OLLAMA_MODEL, else the best chat model a local Ollama has pulled, else llama3:8b.

    Embedding models cannot answer a chat request: they are left out by name and by the
    capabilities /api/show reports. The rest rank by a context that fits the prompts
    (LONG_CONTEXT_TOKENS), then by PREFERRED_FAMILIES, then in the order Ollama lists them.
    """
    if os.getenv("OLLAMA_MODEL", "").strip() or os.getenv("OLLAMA_HOST", "").strip():
        return os.getenv("OLLAMA_MODEL", "").strip() or DEFAULT_OLLAMA_MODEL
    local = [name for name in local_ollama_models() if "embed" not in name.lower()]
    if not local:
        return DEFAULT_OLLAMA_MODEL
    session = session or requests.Session()
    ranked: list[tuple[bool, int, int, str]] = []
    for order, name in enumerate(local):
        info = ollama_model_info(session, LOCAL_OLLAMA, name)
        if info is not None and info.capabilities and "completion" not in info.capabilities:
            continue  # an embedding-only model
        long_enough = info is not None and (info.context_length or 0) >= LONG_CONTEXT_TOKENS
        ranked.append((not long_enough, _family_rank(name), order, name))
    return min(ranked)[3] if ranked else DEFAULT_OLLAMA_MODEL


def aggregate_results(results: Iterable[LLMResult], allow_partial: bool = False) -> LLMResult:
    """One run-level result with no text: the first non-ok call, otherwise the first ok call.

    A partial failure never reports `responded`. With allow_partial, some ok calls and some
    failed ones are `partial`, so the caller can keep what the ok calls returned. No calls
    at all is NO_CALL.
    """
    calls = list(results)
    if not calls:
        return NO_CALL
    failed = [c for c in calls if c.status != "ok"]
    ok = [c for c in calls if c.status == "ok"]
    if allow_partial and ok and failed:
        return LLMResult("", "partial", ok[0].provider, ok[0].model,
                         f"{len(ok)} of {len(calls)} calls answered; {failed[0].reason}")
    return replace(failed[0] if failed else calls[0], text="")


class LLMClient:
    """Calls the configured model: Ollama or a server you host by default. Amazon Bedrock is
    the one cloud provider, and only with LLM_PROVIDER=bedrock: AWS credentials alone never
    send a prompt to it.

    A scan builds one client and shares it, so its HTTP connections, its model and the one
    context it picks (size_context) hold for every call of the scan.
    """

    def __init__(self) -> None:
        _probe_local_ollama.cache_clear()  # a new scan asks the local Ollama again
        self.provider = os.getenv("LLM_PROVIDER", "ollama").lower()
        self.ollama_host = os.getenv("OLLAMA_HOST", LOCAL_OLLAMA)
        self._ollama_model: str | None = None  # resolved on first use: building a client probes nothing
        self.ollama_num_ctx = _ollama_num_ctx()  # None: sized per scan
        self._scan_num_ctx: int | None = None  # set once by size_context
        self._context_tokens: int | None = None  # asked of Ollama until it answers
        self.selfhosted_url = os.getenv("LLM_BASE_URL", "")
        self.selfhosted_model = os.getenv("LLM_MODEL", "")
        # Never defaulted: the inference profile (us. or global.) decides where prompts go.
        self.bedrock_model = os.getenv("BEDROCK_MODEL", "").strip() or self.selfhosted_model.strip()
        self.bedrock_region = os.getenv("BEDROCK_REGION", "").strip() or None
        self.bedrock_max_tokens = bedrock_max_tokens()
        self._bedrock_runtime: Any = None  # built on the first Bedrock call
        self._bedrock_lock = threading.Lock()
        self.concurrency = ollama_concurrency()
        self.session = requests.Session()
        adapter = HTTPAdapter(pool_connections=1, pool_maxsize=self.concurrency)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.sent_num_ctx: int | None = None  # the num_ctx of the last Ollama request, for the CLI

    @property
    def ollama_model(self) -> str:
        if self._ollama_model is None:
            self._ollama_model = _default_ollama_model(self.session)
        return self._ollama_model

    @ollama_model.setter
    def ollama_model(self, value: str) -> None:
        self._ollama_model = value

    def _info(self) -> ModelInfo | None:
        return ollama_model_info(self.session, self.ollama_host, self.ollama_model)

    def size_context(self, prompt_chars: int) -> None:
        """Pick the scan's context: the smallest of CONTEXT_BUCKETS whose room fits the scan's
        largest prompt, so a one-finding scan does not allocate a 24k KV cache. Call it once,
        before the first request. An explicit OLLAMA_NUM_CTX or llm.num_ctx is kept as is."""
        if self.provider != "ollama" or self.ollama_num_ctx is not None:
            return
        fits = [b for b in CONTEXT_BUCKETS if _room_chars(b) >= prompt_chars]
        self._scan_num_ctx = fits[0] if fits else CONTEXT_BUCKETS[-1]
        self._context_tokens = None

    def context_tokens(self) -> int | None:
        """The context Ollama really runs: the scan's num_ctx, capped at what the model was
        trained on. Ollama caps it too, then cuts a longer prompt from the middle, instructions
        and all. None for a self-hosted server or Bedrock, which do not say."""
        if self.provider != "ollama":
            return None
        if self._context_tokens is not None:
            return self._context_tokens
        return self._context_for(self._info())

    def _context_for(self, info: ModelInfo | None) -> int:
        """The context for this model's /api/show answer, kept once Ollama has said."""
        wanted = self.ollama_num_ctx or self._scan_num_ctx or DEFAULT_OLLAMA_NUM_CTX
        if self._context_tokens is None:
            if info is None or info.context_length is None:
                return wanted  # not known yet: ask again on the next call
            self._context_tokens = min(wanted, info.context_length)
        return self._context_tokens

    def context_limit(self) -> int | None:
        """The most context this model can get in any scan: OLLAMA_NUM_CTX (or the largest
        bucket), capped at its trained context. None for a self-hosted server or Bedrock."""
        if self.provider != "ollama":
            return None
        wanted = self.ollama_num_ctx or CONTEXT_BUCKETS[-1]
        info = self._info()
        trained = info.context_length if info is not None else None
        return min(wanted, trained) if trained else wanted

    def used_context_limit(self) -> int | None:
        """context_limit, once an Ollama request was sent; None before."""
        return self.context_limit() if self.sent_num_ctx is not None else None

    def prompt_chars(self, cap: int) -> int:
        """The longest prompt, in characters, that leaves the model room to reply; at most cap."""
        if not llm_configured():
            return cap
        tokens = self.context_tokens()
        if tokens is None:
            return cap
        return max(min(cap, _room_chars(tokens)), 0)

    def polish(
        self, markdown: str, system: str, json_reply: bool | dict[str, Any] = False
    ) -> LLMResult:
        """Send content to LLM with system prompt; a failure returns the original as its text.

        With no server configured nothing is sent: the result is skipped, with the prompt as text.
        json_reply asks Ollama for a JSON body: True for any JSON, a JSON Schema for that shape.
        The caller still parses and checks it.
        """
        if not llm_configured():
            return LLMResult(markdown, "skipped", reason=NOT_CONFIGURED)
        if self.provider == "ollama":
            with _ollama_slots(self.concurrency):
                _announce()
                return self._ollama(markdown, system, json_reply)
        if self.provider == "selfhosted":
            _announce()
            return self._selfhosted(markdown, system)
        if self.provider == "bedrock":
            # No Ollama slot: Bedrock serves the six V2 pillars side by side.
            _announce()
            return self._bedrock(markdown, system)
        # No fall-through: a leftover setting must not send the prompt somewhere unexpected.
        logger.warning("Unsupported LLM_PROVIDER: %s", self.provider)
        return LLMResult(
            markdown, "fallback",
            reason="unsupported LLM_PROVIDER, use ollama, selfhosted, or bedrock",
        )

    def _ollama(self, prompt: str, system: str, json_reply: bool | dict[str, Any] = False) -> LLMResult:
        model = self.ollama_model
        url = f"{self.ollama_host}/api/chat"
        info = self._info()  # one /api/show at most per request, even when it fails
        num_ctx = self._context_for(info)
        payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "options": {
                "num_ctx": num_ctx,
                "temperature": ollama_temperature(),
                "num_predict": MAX_REPLY_TOKENS,
            },
            "stream": False,
            "keep_alive": ollama_keep_alive(),
        }
        if json_reply:
            schema = isinstance(json_reply, dict) and self.ollama_host not in _SCHEMA_REJECTED
            payload["format"] = json_reply if schema else "json"
        if info is not None and "thinking" in info.capabilities:
            # A thinking model spends thousands of tokens reasoning before a verdict batch,
            # and can run out before it writes the JSON. Off unless asked for.
            payload["think"] = bool(ollama_think())
        try:
            self.sent_num_ctx = num_ctx
            r = self.session.post(url, json=payload, timeout=llm_timeout_s())
            if r.status_code == 400 and isinstance(payload.get("format"), dict):
                # An Ollama older than 0.5 takes only "json": remember it for this host.
                logger.info("Ollama at this host rejected a JSON Schema format; trying \"json\"")
                payload = {**payload, "format": "json"}
                r = self.session.post(url, json=payload, timeout=llm_timeout_s())
                if r.status_code < 400:  # plain JSON works: the schema was the problem
                    _SCHEMA_REJECTED.add(self.ollama_host)
            r.raise_for_status()
            data = r.json()
            _log_timing(data, model)
            reply = data.get("message", {}).get("content")
            return _from_reply(reply, prompt, "ollama", model, "Ollama")
        except Exception as e:
            logger.warning("Ollama request failed: %s", e)
            return LLMResult(prompt, "fallback", "ollama", model, "Ollama request failed")

    def _selfhosted(self, prompt: str, system: str) -> LLMResult:
        """vLLM, llama.cpp, LM Studio, LocalAI: anything serving /chat/completions."""
        model = self.selfhosted_model
        if not self.selfhosted_url:
            return LLMResult(prompt, "fallback", "selfhosted", model, "LLM_BASE_URL not set")
        if not model:
            return LLMResult(prompt, "fallback", "selfhosted", None, "LLM_MODEL not set")
        url = f"{self.selfhosted_url.rstrip('/')}/chat/completions"
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": MAX_REPLY_TOKENS,
            "temperature": DEFAULT_TEMPERATURE,
            "stream": False,
        }
        try:
            r = self.session.post(url, json=payload, timeout=llm_timeout_s())
            r.raise_for_status()
            reply = r.json()["choices"][0]["message"]["content"]
            return _from_reply(reply, prompt, "selfhosted", model, "Self-hosted LLM")
        except Exception as e:
            logger.warning("Self-hosted LLM request failed: %s", e)
            return LLMResult(
                prompt, "fallback", "selfhosted", model, "Self-hosted LLM request failed"
            )

    def _bedrock_client(self) -> Any:
        """The bedrock-runtime client, built once per LLMClient. boto3 is imported here only,
        so a scan that never sets LLM_PROVIDER=bedrock never loads it."""
        with self._bedrock_lock:
            if self._bedrock_runtime is None:
                import boto3  # type: ignore[import-not-found]
                from botocore.config import Config  # type: ignore[import-not-found]

                config = Config(
                    read_timeout=llm_timeout_s(),
                    connect_timeout=BEDROCK_CONNECT_TIMEOUT_S,
                    retries={"max_attempts": BEDROCK_MAX_ATTEMPTS, "mode": "adaptive"},
                )
                session = boto3.Session(region_name=self.bedrock_region)
                self._bedrock_runtime = session.client("bedrock-runtime", config=config)
            return self._bedrock_runtime

    def _bedrock(self, prompt: str, system: str) -> LLMResult:
        """Amazon Bedrock's Converse API. Reasoning blocks are dropped; only text is the reply."""
        model = self.bedrock_model
        if not model:
            return LLMResult(prompt, "fallback", "bedrock", None, "BEDROCK_MODEL not set")
        try:
            client = self._bedrock_client()
            response = client.converse(
                modelId=model,
                system=[{"text": system}],
                messages=[{"role": "user", "content": [{"text": prompt}]}],
                inferenceConfig={"maxTokens": self.bedrock_max_tokens},
            )
        except Exception as e:
            reason = _bedrock_reason(e)
            logger.warning("Bedrock request failed: %s", reason)
            return LLMResult(prompt, "fallback", "bedrock", model, reason)
        return _from_reply(_converse_text(response), prompt, "bedrock", model, "Bedrock")


def _bedrock_reason(error: Exception) -> str:
    """A static reason for a Bedrock failure, matched by class name so botocore need not be
    imported to tell them apart. Nothing from the exception's text is kept."""
    if isinstance(error, ImportError):
        return BEDROCK_NOT_INSTALLED
    names = [cls.__name__ for cls in type(error).__mro__]
    for name in names:
        if name in _BEDROCK_ERRORS:
            return _BEDROCK_ERRORS[name]
    if "ClientError" in names:
        response = getattr(error, "response", None)
        detail = response.get("Error") if isinstance(response, dict) else None
        code = detail.get("Code") if isinstance(detail, dict) else None
        if code in _BEDROCK_CLIENT_ERRORS:
            return _BEDROCK_CLIENT_ERRORS[code]
    return "Bedrock request failed"


def _converse_text(response: Any) -> str | None:
    """The text blocks of a Converse reply, joined; reasoningContent blocks are skipped."""
    try:
        content = response["output"]["message"]["content"]
    except (KeyError, TypeError):
        return None
    if not isinstance(content, list):
        return None
    texts = [b["text"] for b in content if isinstance(b, dict) and isinstance(b.get("text"), str)]
    return "".join(texts)


def _room_chars(tokens: int) -> int:
    """The prompt characters a context of `tokens` holds once the reply has its room."""
    reply = min(MAX_REPLY_TOKENS, tokens // 4)
    num, den = CHARS_PER_TOKEN
    return (tokens - reply) * num // den


@dataclass(frozen=True)
class ModelInfo:
    """What Ollama's /api/show says about a model: its trained context, and what it can do
    (completion, embedding, thinking, ...). Either may be missing on an older Ollama."""

    context_length: int | None
    capabilities: frozenset[str]


# /api/show answers by (host, model), once per process. A failed lookup is not kept, so the
# next call asks again.
_MODEL_INFO: dict[tuple[str, str], ModelInfo] = {}
_MODEL_INFO_LOCK = threading.Lock()
# Hosts whose Ollama answered 400 to a JSON Schema in `format`: they get "json" from then on.
_SCHEMA_REJECTED: set[str] = set()


def ollama_model_info(session: requests.Session, host: str, model: str) -> ModelInfo | None:
    """The model's /api/show facts, cached per process; None when Ollama did not answer."""
    key = (host, model)
    with _MODEL_INFO_LOCK:
        if key in _MODEL_INFO:
            return _MODEL_INFO[key]
    try:
        r = session.post(f"{host}/api/show", json={"model": model}, timeout=SHOW_TIMEOUT_S)
        r.raise_for_status()
        body = r.json()
    except Exception:  # an older Ollama, a model not pulled yet: ask again next time
        return None
    if not isinstance(body, dict):
        return None
    info = body.get("model_info")
    context = None
    if isinstance(info, dict):
        for name, value in info.items():
            if str(name).endswith(".context_length") and isinstance(value, int) and value > 0:
                context = value
                break
    raw = body.get("capabilities")
    capabilities = frozenset(str(c) for c in raw) if isinstance(raw, list) else frozenset()
    found = ModelInfo(context, capabilities)
    with _MODEL_INFO_LOCK:
        _MODEL_INFO[key] = found
    return found


def clear_model_info() -> None:
    """Forget every /api/show answer and JSON Schema refusal (tests, a long-lived process)."""
    with _MODEL_INFO_LOCK:
        _MODEL_INFO.clear()
    _SCHEMA_REJECTED.clear()


def _ollama_num_ctx() -> int | None:
    """OLLAMA_NUM_CTX when it is a positive whole number, else llm.num_ctx; None to size per scan."""
    raw = os.getenv("OLLAMA_NUM_CTX", "").strip()
    if raw:
        if raw.isdecimal() and int(raw) > 0:
            return int(raw)
        logger.warning("Ignoring OLLAMA_NUM_CTX=%r: not a positive whole number", raw)
    return _settings.num_ctx


def _log_timing(data: Any, model: str) -> None:
    """Ollama's own counts for one answer: prompt and reply tokens, and the whole time it took."""
    if not isinstance(data, dict):
        return
    total = data.get("total_duration")
    seconds = total / 1e9 if isinstance(total, (int, float)) else None
    logger.info(
        "Ollama %s: %s prompt tokens, %s reply tokens, %s",
        model,
        data.get("prompt_eval_count", "?"),
        data.get("eval_count", "?"),
        f"{seconds:.1f}s" if seconds is not None else "time unknown",
    )


def _from_reply(reply: Any, prompt: str, provider: str, model: str, label: str) -> LLMResult:
    """An answered request: ok with its text, or invalid when the reply holds nothing."""
    if isinstance(reply, str) and reply.strip():
        return LLMResult(reply, "ok", provider, model)
    logger.warning("%s returned an empty reply", label)
    return LLMResult(prompt, "invalid", provider, model, f"{label} returned an empty reply")
