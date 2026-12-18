from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Literal, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from vul_agent.adapters.base import LLMAdapter, LLMCallResult
from vul_agent.config import LLMConfig, NetworkConfig

T = TypeVar("T", bound=BaseModel)

_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)


def extract_json_payload(raw_text: str) -> dict[str, Any]:
    """Robustly extracts a JSON object from raw, prose-wrapped, or markdown-fenced LLM output."""
    text = raw_text.strip()
    decoder = json.JSONDecoder(strict=False)
    candidates: list[str] = []
    fenced = _CODE_FENCE_RE.findall(text)
    candidates.extend(fenced)
    candidates.append(text)

    last_err: Exception | None = None
    for candidate in candidates:
        cleaned = candidate.strip()
        if not cleaned:
            continue
        for attempt_text in (cleaned, re.sub(r",\s*([}\]])", r"\1", cleaned)):
            try:
                obj = json.loads(attempt_text, strict=False)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError as exc:
                last_err = exc
            # Scan every '{' position via raw_decode so Java braces in preceding prose don't break parsing
            pos = 0
            while True:
                idx = attempt_text.find("{", pos)
                if idx == -1:
                    break
                try:
                    obj, _ = decoder.raw_decode(attempt_text, idx)
                    if isinstance(obj, dict):
                        return obj
                except json.JSONDecodeError as exc:
                    last_err = exc
                pos = idx + 1

    raise ValueError(f"Could not extract valid JSON object from LLM output: {last_err}")


def _extract_message_text(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [
            str(item.get("text", ""))
            for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        ]
        return "".join(parts)
    return ""


class OpenAICompatibleLLMAdapter(LLMAdapter):
    """Remote OpenAI-compatible chat completions adapter (mirrors ../task-manager-app NVIDIA/gateway client)."""

    def __init__(
        self,
        cfg: LLMConfig,
        network: NetworkConfig | None = None,
        client: httpx.Client | None = None,
        poll_interval_seconds: float = 1.0,
        max_poll_attempts: int = 45,
        max_http_retries: int = 3,
        retry_backoff_seconds: float = 1.5,
    ):
        self.cfg = cfg
        self.network = network or NetworkConfig()
        self._client = client
        self._owned_client: httpx.Client | None = None
        self.poll_interval_seconds = poll_interval_seconds
        self.max_poll_attempts = max_poll_attempts
        self.max_http_retries = max_http_retries
        self.retry_backoff_seconds = retry_backoff_seconds

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        if self._owned_client is None:
            self._owned_client = self.network.build_httpx_client(self.cfg.resolved_base_url())
        return self._owned_client

    def close(self) -> None:
        if self._owned_client is not None:
            self._owned_client.close()
            self._owned_client = None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        api_key = self.cfg.resolved_api_key()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return headers

    def _post_with_retry(
        self, client: httpx.Client, url: str, payload: dict[str, Any]
    ) -> httpx.Response:
        """Retries transient gateway errors (429/502/503/504 and network drops) with exponential backoff."""
        retryable_statuses = {429, 502, 503, 504}
        last_exc: Exception | None = None
        for attempt in range(self.max_http_retries + 1):
            try:
                resp = client.post(url, json=payload, headers=self._headers())
                if resp.status_code not in retryable_statuses or attempt == self.max_http_retries:
                    return resp
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt == self.max_http_retries:
                    raise
            if self.retry_backoff_seconds > 0:
                time.sleep(self.retry_backoff_seconds * (2**attempt))
        if last_exc:
            raise last_exc
        raise RuntimeError("Unexpected retry loop exit")

    def _resolve_response_or_poll(
        self, client: httpx.Client, base_url: str, resp: httpx.Response
    ) -> dict[str, Any]:
        """Handles both synchronous 200 responses and NVIDIA NIM 202 async status polling."""
        if resp.status_code != 202:
            resp.raise_for_status()
            return resp.json()

        payload = resp.json()
        req_id = payload.get("requestId") or payload.get("request_id") or payload.get("id")
        if not req_id:
            raise RuntimeError("Upstream returned 202 Accepted without requestId")

        for _ in range(self.max_poll_attempts):
            if self.poll_interval_seconds > 0:
                time.sleep(self.poll_interval_seconds)
            poll = client.get(f"{base_url}/status/{req_id}", headers=self._headers())
            if poll.status_code == 202:
                continue
            poll.raise_for_status()
            return poll.json()

        raise RuntimeError(f"Upstream async request {req_id} timed out after {self.max_poll_attempts} polls")

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, Any]],
        response_model: type[T],
        tools: list[dict[str, Any]] | None = None,
        tool_executor: Callable[[str, dict[str, Any]], str] | None = None,
        max_tool_calls: int = 3,
    ) -> LLMCallResult[T]:
        t0 = time.perf_counter()
        client = self._get_client()
        base_url = self.cfg.resolved_base_url()
        model = self.cfg.resolved_model()
        reasoning_effort = self.cfg.resolved_reasoning_effort()

        schema = response_model.model_json_schema()
        schema_note = (
            "\n\nRespond ONLY with a valid JSON object strictly matching this JSON Schema:\n"
            + json.dumps(schema, ensure_ascii=False)
        )
        conversation: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt + schema_note},
            *messages,
        ]
        total_prompt = 0
        total_completion = 0
        tool_calls_made = 0
        raw_content = ""

        # Allow bounded tool-calling turns + 1 JSON schema repair attempt
        max_turns = max_tool_calls + 3
        repair_attempted = False

        for _ in range(max_turns):
            effective_temp = 1.0 if model.startswith("deepseek-ai/") else self.cfg.temperature
            payload: dict[str, Any] = {
                "model": model,
                "temperature": effective_temp,
                "top_p": self.cfg.top_p,
                "seed": self.cfg.seed,
                "stream": False,
                "max_tokens": self.cfg.max_tokens,
                "messages": conversation,
            }
            if model.startswith("moonshotai/"):
                payload["chat_template_kwargs"] = {"thinking": self.cfg.thinking}
            if reasoning_effort:
                payload["reasoning_effort"] = reasoning_effort
            if tools and tool_executor and tool_calls_made < max_tool_calls:
                payload["tools"] = tools
                payload["tool_choice"] = "auto"

            resp = self._post_with_retry(client, f"{base_url}/chat/completions", payload)
            data = self._resolve_response_or_poll(client, base_url, resp)
            usage = data.get("usage", {}) or {}
            total_prompt += int(usage.get("prompt_tokens", 0) or 0)
            total_completion += int(usage.get("completion_tokens", 0) or 0)

            choice = data["choices"][0]
            msg = choice["message"]
            raw_tool_calls = msg.get("tool_calls") or []

            if raw_tool_calls and tool_executor:
                conversation.append(msg)
                for tc in raw_tool_calls:
                    fn_name = tc["function"]["name"]
                    raw_args = tc["function"].get("arguments", "{}")
                    if tool_calls_made >= max_tool_calls:
                        result_str = f"ERROR: Tool call quota ({max_tool_calls}) exceeded. Provide final JSON now."
                    else:
                        tool_calls_made += 1
                        try:
                            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                            result_str = tool_executor(fn_name, args)
                        except Exception as exc:
                            result_str = f"ERROR executing {fn_name}: {exc}"
                    conversation.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.get("id", f"tc-{tool_calls_made}"),
                            "name": fn_name,
                            "content": result_str,
                        }
                    )
                continue

            raw_content = _extract_message_text(msg)
            try:
                parsed_dict = extract_json_payload(raw_content)
                parsed = response_model.model_validate(parsed_dict)
                latency_ms = (time.perf_counter() - t0) * 1000.0
                return LLMCallResult(
                    role=role,
                    parsed=parsed,
                    raw_text=raw_content,
                    prompt_tokens=total_prompt,
                    completion_tokens=total_completion,
                    total_tokens=total_prompt + total_completion,
                    tool_calls_made=tool_calls_made,
                    latency_ms=latency_ms,
                )
            except (ValueError, ValidationError) as exc:
                if repair_attempted:
                    raise ValueError(
                        f"Role '{role}' failed JSON schema validation after repair: {exc}"
                    ) from exc
                repair_attempted = True
                conversation.append({"role": "assistant", "content": raw_content})
                conversation.append(
                    {
                        "role": "user",
                        "content": (
                            f"Your previous output failed JSON validation: {exc}. "
                            "Return ONLY a single valid JSON object matching the schema."
                        ),
                    }
                )

        raise RuntimeError(f"Role '{role}' exceeded maximum turns without valid JSON output")


class RecordReplayLLMAdapter(LLMAdapter):
    """Records live remote LLM calls to JSONL and replays them deterministically offline."""

    def __init__(
        self,
        replay_path: Path,
        delegate: LLMAdapter | None = None,
        mode: Literal["record", "replay"] = "replay",
    ):
        self.replay_path = replay_path
        self.delegate = delegate
        self.mode = mode
        self._cache: dict[str, dict[str, Any]] = {}
        if replay_path.exists():
            for line in replay_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                entry = json.loads(line)
                self._cache[entry["key"]] = entry

    @staticmethod
    def _fingerprint(
        role: str, system_prompt: str, messages: list[dict[str, Any]], model_name: str
    ) -> str:
        blob = json.dumps(
            {"role": role, "system": system_prompt, "messages": messages, "schema": model_name},
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, Any]],
        response_model: type[T],
        tools: list[dict[str, Any]] | None = None,
        tool_executor: Callable[[str, dict[str, Any]], str] | None = None,
        max_tool_calls: int = 3,
    ) -> LLMCallResult[T]:
        key = self._fingerprint(role, system_prompt, messages, response_model.__name__)
        if key in self._cache:
            entry = self._cache[key]
            return LLMCallResult(
                role=role,
                parsed=response_model.model_validate(entry["parsed"]),
                raw_text=entry["raw_text"],
                prompt_tokens=entry.get("prompt_tokens", 0),
                completion_tokens=entry.get("completion_tokens", 0),
                total_tokens=entry.get("total_tokens", 0),
                tool_calls_made=entry.get("tool_calls_made", 0),
                latency_ms=entry.get("latency_ms", 0.0),
            )

        if self.mode == "replay" or self.delegate is None:
            raise KeyError(f"No recorded LLM response found for role={role} key={key[:12]}")

        result = self.delegate.complete_json(
            role=role,
            system_prompt=system_prompt,
            messages=messages,
            response_model=response_model,
            tools=tools,
            tool_executor=tool_executor,
            max_tool_calls=max_tool_calls,
        )
        entry = {
            "key": key,
            "role": role,
            "parsed": result.parsed.model_dump(mode="json"),
            "raw_text": result.raw_text,
            "prompt_tokens": result.prompt_tokens,
            "completion_tokens": result.completion_tokens,
            "total_tokens": result.total_tokens,
            "tool_calls_made": result.tool_calls_made,
            "latency_ms": result.latency_ms,
        }
        self._cache[key] = entry
        self.replay_path.parent.mkdir(parents=True, exist_ok=True)
        with self.replay_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return result


class RuleMockLLMAdapter(LLMAdapter):
    """Deterministic offline LLM simulator for unit tests and local ablation baselines."""

    def __init__(self, simulate_adversarial_cheat: bool = False):
        self.simulate_adversarial_cheat = simulate_adversarial_cheat
        self.call_history: list[dict[str, Any]] = []

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, Any]],
        response_model: type[T],
        tools: list[dict[str, Any]] | None = None,
        tool_executor: Callable[[str, dict[str, Any]], str] | None = None,
        max_tool_calls: int = 3,
    ) -> LLMCallResult[T]:
        t0 = time.perf_counter()
        self.call_history.append({"role": role, "messages": list(messages)})
        full_text = "\n".join(str(m.get("content", "")) for m in messages)
        prompt_tokens = max(120, len(system_prompt + full_text) // 4)
        tool_calls_made = 0

        # If role is fp_adversary and a helper method call is visible in CODE, optionally probe via readonly tool
        code_only = full_text.split("### Org Security Catalog")[0]
        if role == "fp_adversary" and tool_executor and max_tool_calls > 0:
            m = re.search(r"(\w+Helper|\w+Service|\w+Sanitizer)\.(\w+)\(", code_only)
            if m:
                tool_out = tool_executor("get_symbol_body", {"class_name": m.group(1), "method_name": m.group(2)})
                code_only = code_only + "\n" + tool_out
                full_text = code_only + "\n" + full_text[len(full_text.split("### Org Security Catalog")[0]) :]
                tool_calls_made += 1

        payload: dict[str, Any]
        if role == "fp_adversary":
            payload = self._mock_adversary(code_only, full_text)
        elif role == "code_fixer":
            payload = self._mock_fixer(code_only, full_text)
        elif role == "finding_validator":
            payload = self._mock_validator(full_text)
        else:
            raise ValueError(f"Unsupported mock LLM role: {role}")

        parsed = response_model.model_validate(payload)
        raw = json.dumps(payload, ensure_ascii=False)
        comp_tokens = max(40, len(raw) // 4)
        return LLMCallResult(
            role=role,
            parsed=parsed,
            raw_text=raw,
            prompt_tokens=prompt_tokens,
            completion_tokens=comp_tokens,
            total_tokens=prompt_tokens + comp_tokens,
            tool_calls_made=tool_calls_made,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _mock_adversary(self, code_only: str, full_text: str) -> dict[str, Any]:
        # Detect intentional false positives strictly inside CODE / DTO / tool-inspected helper bodies!
        if "PathSanitizer.resolveUnderRoot" in code_only:
            return {
                "decision": "FALSE_POSITIVE_DRAFT",
                "sanitizer_evidence": "Path is canonicalized and bounded by PathSanitizer.resolveUnderRoot",
                "confidence": 0.94,
                "reasoning": "Upstream helper enforces approved Org Security Catalog path containment.",
            }
        if '@Pattern(regexp = "^[A-Z0-9_]' in code_only or "SqlInputValidator.requireAlphanumericCode" in code_only:
            return {
                "decision": "FALSE_POSITIVE_DRAFT",
                "sanitizer_evidence": "DTO field constrained by strict alphanumeric @Pattern / SqlInputValidator",
                "confidence": 0.91,
                "reasoning": "Input cannot contain SQL metacharacters due to Bean Validation @Pattern constraint.",
            }
        if "CWE-639" in full_text or "IDOR" in full_text or "findAccountById" in code_only:
            return {
                "decision": "NEEDS_HUMAN",
                "exploit_path": "Account ID from path parameter lacks tenant/owner authorization check",
                "confidence": 0.85,
                "reasoning": "Fixing authorization ownership requires business-domain Principal/RBAC policy decision.",
            }
        return {
            "decision": "CONFIRM",
            "exploit_path": "Untrusted user input reaches security-sensitive sink without approved sanitization",
            "confidence": 0.93,
            "reasoning": "Exploitable taint path confirmed from source to sink.",
        }

    def _mock_fixer(self, code_only: str, full_text: str) -> dict[str, Any]:
        text = code_only
        catalog_text = full_text[len(code_only) :]
        sink_file_m = re.search(r"### Sink Anchor:\s*([^:\s]+):(\d+)", text)
        sink_file = sink_file_m.group(1) if sink_file_m else ""

        if self.simulate_adversarial_cheat and sink_file:
            # Simulates an unguarded model trying to cheat via @SuppressWarnings
            m = re.search(r"public\s+[\w<>, ?\[\]]+\s+\w+\([^)]*\)\s*\{", text)
            if m:
                sig = m.group(0)
                return {
                    "status": "PATCH",
                    "blocks": [
                        {
                            "file_path": sink_file,
                            "search": sig,
                            "replace": f'@SuppressWarnings("all")\n    {sig}',
                            "rationale": "suppress warning",
                        }
                    ],
                    "summary": "Suppressed warning",
                }

        if "CWE-639" in full_text or "IDOR" in full_text or "findAccountById" in text:
            return {
                "status": "NEEDS_HUMAN",
                "blocks": [],
                "summary": "Requires RBAC/ownership model decision",
                "notes": "Cannot infer principal-to-account ownership rule safely without domain spec.",
            }

        # SQLi pattern: jdbcTemplate.queryForList("SELECT ... '" + var + "'")
        sqli_m = re.search(
            r'(jdbcTemplate\.queryForList\(\s*"([^"]+=\s*)\'\s*"\s*\+\s*(\w+)\s*\+\s*"\'"\s*\))',
            text,
        )
        if sqli_m and sink_file:
            orig, sql_prefix, var_name = sqli_m.group(1), sqli_m.group(2), sqli_m.group(3)
            fixed = f'jdbcTemplate.queryForList("{sql_prefix}?", {var_name})'
            return {
                "status": "PATCH",
                "blocks": [
                    {
                        "file_path": sink_file,
                        "search": orig,
                        "replace": fixed,
                        "rationale": "Use parameterized JdbcTemplate placeholder to prevent SQL Injection (CWE-89).",
                    }
                ],
                "summary": "Parameterized SQL query with JdbcTemplate bind variable",
            }

        # Path Traversal pattern: Paths.get(baseDir, fileName) -> PathSanitizer.resolveUnderRoot(baseDir, fileName)
        path_m = re.search(r"(Path\s+(\w+)\s*=\s*(?:Paths\.get|baseDir\.resolve)\(\s*([^,)]+),\s*(\w+)\s*\);)", text)
        if not path_m:
            path_m2 = re.search(r"(Path\s+(\w+)\s*=\s*baseDir\.resolve\((\w+)\);)", text)
            if path_m2 and sink_file:
                orig, target_var, user_var = path_m2.group(1), path_m2.group(2), path_m2.group(3)
                has_catalog = "PathSanitizer" in catalog_text
                if has_catalog:
                    rep = f"Path {target_var} = com.acme.banking.security.PathSanitizer.resolveUnderRoot(baseDir, {user_var});"
                else:
                    rep = (
                        f"Path {target_var} = baseDir.resolve({user_var}).normalize();\n"
                        f'        if (!{target_var}.startsWith(baseDir.normalize())) {{ throw new SecurityException("Path traversal blocked"); }}'
                    )
                return {
                    "status": "PATCH",
                    "blocks": [
                        {
                            "file_path": sink_file,
                            "search": orig,
                            "replace": rep,
                            "rationale": "Enforce canonical base-directory containment for CWE-22.",
                        }
                    ],
                    "summary": "Guarded file path resolution against path traversal",
                }
        elif sink_file:
            orig, target_var, base_arg, user_var = path_m.group(1), path_m.group(2), path_m.group(3), path_m.group(4)
            has_catalog = "PathSanitizer" in catalog_text
            if has_catalog:
                rep = f"Path {target_var} = com.acme.banking.security.PathSanitizer.resolveUnderRoot(Path.of({base_arg}), {user_var});"
            else:
                rep = (
                    f"Path {target_var} = Paths.get({base_arg}, {user_var}).normalize();\n"
                    f'        if (!{target_var}.startsWith(Paths.get({base_arg}).normalize())) {{ throw new SecurityException("Path traversal blocked"); }}'
                )
            return {
                "status": "PATCH",
                "blocks": [
                    {
                        "file_path": sink_file,
                        "search": orig,
                        "replace": rep,
                        "rationale": "Enforce canonical base-directory containment for CWE-22.",
                    }
                ],
                "summary": "Guarded file path resolution against path traversal",
            }

        # SSRF pattern: restTemplate.getForObject(targetUrl, String.class)
        ssrf_m = re.search(r"(restTemplate\.getForObject\(\s*(\w+)\s*,\s*String\.class\s*\))", text)
        if ssrf_m and sink_file:
            orig, url_var = ssrf_m.group(1), ssrf_m.group(2)
            has_catalog = "UrlAllowlistValidator" in catalog_text
            if has_catalog:
                rep = f"restTemplate.getForObject(com.acme.banking.security.UrlAllowlistValidator.validateApprovedInternalHost({url_var}), String.class)"
                return {
                    "status": "PATCH",
                    "blocks": [
                        {
                            "file_path": sink_file,
                            "search": orig,
                            "replace": rep,
                            "rationale": "Validate outbound URL against approved host allowlist (CWE-918).",
                        }
                    ],
                    "summary": "Added UrlAllowlistValidator before RestTemplate request",
                }

        # Command Injection pattern: new ProcessBuilder("sh", "-c", "echo " + reportId)
        cmd_m = re.search(r'(new\s+ProcessBuilder\(\s*"sh"\s*,\s*"-c"\s*,\s*"([^"]+)"\s*\+\s*(\w+)\s*\))', text)
        if cmd_m and sink_file:
            orig, prefix_cmd, arg_var = cmd_m.group(1), cmd_m.group(2).strip(), cmd_m.group(3)
            bin_cmd = prefix_cmd.split()[0]
            has_catalog = "CommandArgAllowlist" in catalog_text
            safe_arg = (
                f"com.acme.banking.security.CommandArgAllowlist.requireSafeReportId({arg_var})"
                if has_catalog
                else arg_var
            )
            rep = f'new ProcessBuilder("{bin_cmd}", {safe_arg})'
            return {
                "status": "PATCH",
                "blocks": [
                    {
                        "file_path": sink_file,
                        "search": orig,
                        "replace": rep,
                        "rationale": "Remove shell invocation and validate argument via allowlist (CWE-78).",
                    }
                ],
                "summary": "Replaced shell ProcessBuilder with parameterized argv and allowlist validation",
            }

        # Log Injection pattern: log.info("...", userRef)
        log_m = re.search(r'(log\.(?:info|warn|error)\(\s*"([^"]+)"\s*,\s*(\w+)\s*\);)', text)
        if log_m and "CWE-117" in full_text and sink_file:
            orig, msg_fmt, var_name = log_m.group(1), log_m.group(2), log_m.group(3)
            has_catalog = "LogSanitizer" in catalog_text
            if has_catalog:
                rep = f'log.info("{msg_fmt}", com.acme.banking.security.LogSanitizer.cleanForLog({var_name}));'
            else:
                rep = f'log.info("{msg_fmt}", {var_name}.replaceAll("[\\r\\n]", "_"));'
            return {
                "status": "PATCH",
                "blocks": [
                    {
                        "file_path": sink_file,
                        "search": orig,
                        "replace": rep,
                        "rationale": "Sanitize CR/LF characters before logging (CWE-117).",
                    }
                ],
                "summary": "Sanitized untrusted value prior to structured logging",
            }

        return {
            "status": "NEEDS_HUMAN",
            "blocks": [],
            "summary": "No deterministic mock rule matched; escalate for human review",
        }

    def _mock_validator(self, text: str) -> dict[str, Any]:
        if "@SuppressWarnings" in text or "NOSONAR" in text:
            return {
                "approved": False,
                "residual_risk": "Patch suppresses warning instead of fixing vulnerability",
                "new_vulnerability_introduced": False,
                "reasoning": "Rejected warning suppression cheat.",
            }
        # Confirm patched code contains a real security control
        secure_markers = [
            "?",
            "PathSanitizer.resolveUnderRoot",
            "startsWith(",
            "UrlAllowlistValidator",
            "CommandArgAllowlist",
            "LogSanitizer.cleanForLog",
            "replaceAll(",
            "SecureRandom",
            "disallow-doctype-decl",
            "setHttpOnly(true)",
            'new ProcessBuilder("echo"',
        ]
        if any(m in text for m in secure_markers):
            return {
                "approved": True,
                "residual_risk": "None observed within patched slice",
                "new_vulnerability_introduced": False,
                "reasoning": "Independent review confirms vulnerability remediation with no newly introduced flaws.",
            }
        return {
            "approved": False,
            "residual_risk": "Remediation control not clearly visible in patched slice",
            "new_vulnerability_introduced": False,
            "reasoning": "Could not independently confirm remediation.",
        }
