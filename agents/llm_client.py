"""OpenAI-compatible & Anthropic Messages LLM client.

Works unchanged with:

* Anthropic (direct or `/v1/messages` relay)  -> base_url (no /v1 needed) + api_key
* Anthropic (via an OpenAI-compatible relay)  -> base_url (/v1) + api_key
* DeepSeek                                    -> https://api.deepseek.com/v1
* Google AI Studio (OpenAI-compat endpoint)   -> https://generativelanguage.googleapis.com/v1beta/openai
* Ollama                                      -> http://localhost:11434/v1  (api_key = "ollama")

Features needed by HT-Backtrack:

* ``chat`` returns text plus token usage, so the agent can bill each branch.
* retries with jittered backoff on 429/5xx.
* refusal detection: a filtered/refused completion is marked so the agent can
  escalate to a different model instead of silently burning steps.
* native tool calling when the provider supports it, otherwise the caller falls
  back to the JSON protocol in ``prompts.py``.
"""

from __future__ import annotations

import json
import logging
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

try:  # optional dependency, keeps the module importable without requests
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore

log = logging.getLogger(__name__)

DEFAULT_BASE_URL = "http://localhost:11434/v1"
RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504}

try:  # optional: load .env if python-dotenv is installed
    from dotenv import load_dotenv as _load_dotenv

    _load_dotenv()
except Exception:  # noqa: BLE001 - .env support is a convenience, never required
    pass

# Which env-var families each role reads, in priority order.
ROLE_ENV_ALIASES = {
    "planner": ("PLANNER", "LLM"),
    "reflector": ("PLANNER", "LLM"),
    "executor": ("EXECUTOR", "LLM"),
    "react": ("EXECUTOR", "LLM"),
    "llm": ("LLM",),
}

REFUSAL_MARKERS = (
    "i can't help with that",
    "i cannot help with that",
    "i can't assist",
    "i cannot assist",
    "i'm not able to help",
    "against my guidelines",
    "i must decline",
    "unable to comply",
)


def _env_lookup(families: tuple, suffix: str) -> Optional[str]:
    """First non-empty env var like PLANNER_BASE_URL, then LLM_BASE_URL."""
    for family in families:
        value = os.getenv(f"{family}_{suffix}")
        if value:
            return value
    return None


@dataclass
class LLMUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    calls: int = 0

    def add(self, prompt: int, completion: int) -> None:
        self.input_tokens += max(0, int(prompt or 0))
        self.output_tokens += max(0, int(completion or 0))
        self.calls += 1

    @property
    def total(self) -> int:
        return self.input_tokens + self.output_tokens

    def to_dict(self) -> Dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total,
            "calls": self.calls,
        }


@dataclass
class LLMResponse:
    text: str
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    finish_reason: str = ""
    refused: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)
    latency: float = 0.0

    def json_payload(self) -> Optional[Dict[str, Any]]:
        """Extract the first JSON object from the completion."""
        return extract_json(self.text)


class LLMClient:
    def __init__(
        self,
        model: str,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        temperature: float = 0.2,
        max_tokens: int = 2048,
        timeout: int = 180,
        max_retries: int = 4,
        role: str = "llm",
        api_format: Optional[str] = None,
    ) -> None:
        self.model = model
        families = ROLE_ENV_ALIASES.get((role or "llm").lower(), ("LLM",))
        self.base_url = (base_url or _env_lookup(families, "BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.api_key = api_key or _env_lookup(families, "API_KEY") or "not-needed"
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.max_retries = max_retries
        self.role = role
        raw_fmt = (api_format or _env_lookup(families, "API_FORMAT") or "auto").strip().lower()
        self.api_format = raw_fmt if raw_fmt in ("auto", "openai", "anthropic") else "auto"
        self._active_format = self._detect_initial_format()
        self.usage = LLMUsage()

        if requests is None:  # pragma: no cover
            raise RuntimeError("`requests` is required: pip install requests")

    def _detect_initial_format(self) -> str:
        if self.api_format in ("openai", "anthropic"):
            return self.api_format
        low_url = self.base_url.lower()
        low_model = (self.model or "").lower()
        if "api.anthropic.com" in low_url or low_url.endswith("/messages"):
            return "anthropic"
        if "claude" in low_model and not low_url.endswith(("/v1", "/openai")):
            return "anthropic"
        return "openai"

    # ------------------------------------------------------------------ core

    def _build_openai_request(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]],
        eff_temp: float,
        eff_max_tokens: int,
        json_mode: bool,
    ) -> tuple[str, Dict[str, str], Dict[str, Any]]:
        url = (
            self.base_url
            if self.base_url.endswith("/chat/completions")
            else f"{self.base_url}/chat/completions"
        )
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": eff_temp,
            "max_tokens": eff_max_tokens,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        return url, headers, payload

    def _build_anthropic_request(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]],
        eff_temp: float,
        eff_max_tokens: int,
    ) -> tuple[str, Dict[str, str], Dict[str, Any]]:
        if self.base_url.endswith("/v1/messages") or self.base_url.endswith("/messages"):
            url = self.base_url
        elif self.base_url.endswith("/v1"):
            url = f"{self.base_url}/messages"
        else:
            url = f"{self.base_url}/v1/messages"

        headers = {
            "x-api-key": self.api_key,
            "Authorization": f"Bearer {self.api_key}",
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }

        sys_parts: List[str] = []
        anth_messages: List[Dict[str, Any]] = []
        for msg in messages:
            m_role = msg.get("role", "user")
            content = msg.get("content", "")
            if m_role == "system":
                if content:
                    sys_parts.append(str(content))
            else:
                anth_messages.append(
                    {
                        "role": "assistant" if m_role == "assistant" else "user",
                        "content": content,
                    }
                )
        if not anth_messages:
            anth_messages.append({"role": "user", "content": "Continue."})

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": anth_messages,
            "max_tokens": eff_max_tokens,
            "temperature": eff_temp,
        }
        if sys_parts:
            payload["system"] = "\n\n".join(sys_parts)
        if tools:
            anth_tools = []
            for t in tools:
                fn = t.get("function") if t.get("type") == "function" else t
                if isinstance(fn, dict) and fn.get("name"):
                    anth_tools.append(
                        {
                            "name": fn["name"],
                            "description": fn.get("description", ""),
                            "input_schema": fn.get("parameters")
                            or fn.get("input_schema")
                            or {"type": "object", "properties": {}},
                        }
                    )
            if anth_tools:
                payload["tools"] = anth_tools
                payload["tool_choice"] = {"type": "auto"}
        return url, headers, payload

    def chat(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
    ) -> LLMResponse:
        eff_temp = self.temperature if temperature is None else temperature
        eff_max_tokens = self.max_tokens if max_tokens is None else max_tokens

        last_error = ""
        switched_to_anthropic = False
        attempt = 0
        while attempt <= self.max_retries:
            started = time.time()
            use_anthropic = self._active_format == "anthropic"
            if use_anthropic:
                url, headers, payload = self._build_anthropic_request(
                    messages, tools, eff_temp, eff_max_tokens
                )
            else:
                url, headers, payload = self._build_openai_request(
                    messages, tools, eff_temp, eff_max_tokens, json_mode
                )

            try:
                resp = requests.post(url, headers=headers, json=payload, timeout=self.timeout)
            except Exception as exc:  # noqa: BLE001 - network layer
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt >= self.max_retries:
                    break
                self._sleep(attempt)
                attempt += 1
                continue

            # Auto-fallback: some Claude relays forbid /v1/chat/completions and require /v1/messages
            if (
                not use_anthropic
                and self.api_format == "auto"
                and not switched_to_anthropic
                and resp.status_code in (400, 403, 404)
                and (
                    "/v1/messages" in resp.text
                    or "forbidden_endpoint_for_key" in resp.text
                    or ("claude" in (self.model or "").lower() and resp.status_code == 404)
                )
            ):
                log.info("[%s] switching protocol to Anthropic /v1/messages", self.role)
                self._active_format = "anthropic"
                switched_to_anthropic = True
                continue

            if resp.status_code in RETRY_STATUS and attempt < self.max_retries:
                last_error = f"HTTP {resp.status_code}: {resp.text[:300]}"
                self._sleep(attempt)
                attempt += 1
                continue

            if resp.status_code >= 400:
                raise RuntimeError(f"[{self.role}] HTTP {resp.status_code}: {resp.text[:800]}")

            try:
                data = resp.json()
            except json.JSONDecodeError:
                raise RuntimeError(f"[{self.role}] non-JSON response: {resp.text[:500]}")

            usage = data.get("usage") or {}
            if use_anthropic:
                prompt_toks = int(usage.get("input_tokens", 0) or 0) + int(
                    usage.get("cache_creation_input_tokens", 0) or 0
                )
                self.usage.add(prompt_toks, usage.get("output_tokens", 0))
                text_parts: List[str] = []
                tool_calls: List[Dict[str, Any]] = []
                for block in data.get("content") or []:
                    if not isinstance(block, dict):
                        continue
                    btype = block.get("type")
                    if btype == "text":
                        text_parts.append(str(block.get("text") or ""))
                    elif btype == "tool_use":
                        raw_in = block.get("input") or {}
                        if isinstance(raw_in, str):
                            try:
                                raw_in = json.loads(raw_in)
                            except json.JSONDecodeError:
                                raw_in = {"_raw": raw_in}
                        tool_calls.append(
                            {"name": block.get("name"), "arguments": raw_in, "id": block.get("id")}
                        )
                text = "".join(text_parts)
                finish_reason = str(data.get("stop_reason") or "")
            else:
                self.usage.add(usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0))

                choice = (data.get("choices") or [{}])[0]
                message = choice.get("message") or {}
                text = message.get("content") or ""
                if isinstance(text, list):  # some relays return content parts
                    text = "".join(part.get("text", "") for part in text if isinstance(part, dict))

                tool_calls = []
                for call in message.get("tool_calls") or []:
                    fn = call.get("function") or {}
                    raw_args = fn.get("arguments") or "{}"
                    try:
                        parsed = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    except json.JSONDecodeError:
                        parsed = {"_raw": raw_args}
                    tool_calls.append({"name": fn.get("name"), "arguments": parsed, "id": call.get("id")})
                finish_reason = str(choice.get("finish_reason") or "")

            return LLMResponse(
                text=text.strip(),
                tool_calls=tool_calls,
                finish_reason=finish_reason,
                refused=self._looks_refused(text),
                raw=data,
                latency=time.time() - started,
            )

        raise RuntimeError(f"[{self.role}] request failed after retries: {last_error}")

    def chat_text(self, system: str, user: str, **kwargs) -> str:
        resp = self.chat(
            [{"role": "system", "content": system}, {"role": "user", "content": user}],
            **kwargs,
        )
        return resp.text

    # --------------------------------------------------------------- helpers

    @staticmethod
    def _looks_refused(text: str) -> bool:
        """Chỉ coi là refusal khi output KHÔNG phải một JSON action hợp lệ.

        Bản cũ quét cả chuỗi JSON nên một ``thought`` có cụm như "the server
        cannot help with that" biến một action bình thường thành "model
        refused" -> mất bước oan.
        """
        low = (text or "").lower()
        if not any(marker in low for marker in REFUSAL_MARKERS):
            return False
        parsed = extract_json(text)
        if isinstance(parsed, dict):
            action = parsed.get("action") if isinstance(parsed.get("action"), dict) else parsed
            if "hypotheses" in parsed:
                return False
            if isinstance(action, dict) and (
                action.get("tool") or action.get("type") or action.get("name")
            ):
                return False
        return True

    def _sleep(self, attempt: int) -> None:
        delay = min(30, (2 ** attempt) + random.uniform(0, 1))
        log.warning("[%s] retrying in %.1fs (attempt %s/%s)", self.role, delay, attempt + 1, self.max_retries)
        time.sleep(delay)


def extract_json(text: str) -> Optional[Dict[str, Any]]:
    """Parse the first complete JSON object in a completion.

    Tolerates markdown fences and prose around the object.
    """
    if not text:
        return None
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[-1]
        if stripped.rstrip().endswith("```"):
            stripped = stripped.rstrip()[:-3]
    try:
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except json.JSONDecodeError:
        pass

    start = stripped.find("{")
    if start == -1:
        return None
    depth = 0
    in_string = False
    escape = False
    for index in range(start, len(stripped)):
        char = stripped[index]
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                try:
                    parsed = json.loads(stripped[start : index + 1])
                    return parsed if isinstance(parsed, dict) else None
                except json.JSONDecodeError:
                    return None
    return None
