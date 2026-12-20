"""Streaming (SSE) normalizer for OpenAI-style chat completion streams.

Fixes two protocol violations seen in some gateways:
  * ``finish_reason`` delivered more than once;
  * text / tool-call deltas delivered after ``finish_reason``.
Strict clients (e.g. OpenCode) abort with "received content after the finish reason".
The output always has exactly one finish_reason per choice, after all content,
followed by the usage chunk and ``[DONE]``. Also restores redaction placeholders.
"""
from __future__ import annotations

import json
import time
from typing import Any, AsyncIterator

from .redact import Redactor, StreamRestorer


def sse(obj: Any) -> bytes:
    return b"data: " + json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n\n"


async def process_stream(
    lines: AsyncIterator[str],
    redactor: Redactor,
    *,
    fix: bool = True,
    stats: dict | None = None,
    model: str | None = None,
) -> AsyncIterator[bytes]:
    stats = stats if stats is not None else {}
    restorer = StreamRestorer(redactor)
    finish: dict[int, str] = {}
    seen_idx: set[int] = set()
    seen_tools: set[int] = set()
    usage: Any = None
    base: dict[str, Any] = {"id": "chatcmpl-scrubgate", "object": "chat.completion.chunk", "created": int(time.time())}
    if model:
        base["model"] = model

    def bump(k: str) -> None:
        stats[k] = stats.get(k, 0) + 1

    def flush_events() -> list[bytes]:
        out = []
        for key, text in restorer.flush().items():
            if not text:
                continue
            if key[0] == "c":
                delta: dict[str, Any] = {"content": text}
            else:
                delta = {"tool_calls": [{"index": key[2], "function": {"arguments": text}}]}
            out.append(sse({**base, "choices": [{"index": key[1], "delta": delta, "finish_reason": None}]}))
        return out

    async for raw in lines:
        line = raw.strip()
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if payload == "[DONE]":
            break
        try:
            chunk = json.loads(payload)
        except ValueError:
            bump("bad_chunks")
            continue
        if not isinstance(chunk, dict):
            bump("bad_chunks")
            continue
        for k in ("id", "object", "created", "model", "system_fingerprint"):
            if k in chunk:
                base[k] = chunk[k]
        if fix and chunk.get("usage") is not None:
            usage = chunk.pop("usage")

        out_choices = []
        for ch in chunk.get("choices") or []:
            idx = ch.get("index", 0)
            seen_idx.add(idx)
            delta = ch.get("delta")
            if isinstance(delta, dict):
                c = delta.get("content")
                if isinstance(c, str):
                    r = restorer.feed(("c", idx), c)
                    if r:
                        delta["content"] = r
                    else:
                        delta.pop("content")
                tcs = delta.get("tool_calls")
                if isinstance(tcs, list):
                    for tc in tcs:
                        seen_tools.add(idx)
                        fn = tc.get("function") if isinstance(tc, dict) else None
                        if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                            fn["arguments"] = restorer.feed(("t", idx, tc.get("index", 0)), fn["arguments"])
            fr = ch.get("finish_reason")
            if not fix:
                out_choices.append(ch)
                continue
            if fr:
                if idx in finish:
                    bump("dup_finish")
                prev = finish.get(idx)
                finish[idx] = "tool_calls" if "tool_calls" in (fr, prev) else (prev or fr)
                ch["finish_reason"] = None
            elif idx in finish and isinstance(delta, dict) and (delta.get("content") or delta.get("tool_calls")):
                bump("content_after_finish")
            if isinstance(delta, dict) and delta:
                out_choices.append(ch)

        if not fix:
            if any(c.get("finish_reason") for c in out_choices):
                for e in flush_events():
                    yield e
            yield sse(chunk)
        elif out_choices:
            chunk["choices"] = out_choices
            yield sse(chunk)

    for e in flush_events():
        yield e
    if fix:
        for idx in sorted(seen_idx or {0}):
            fr = finish.get(idx)
            if fr is None:
                bump("missing_finish")
                fr = "tool_calls" if idx in seen_tools else "stop"
            yield sse({**base, "choices": [{"index": idx, "delta": {}, "finish_reason": fr}]})
        if usage is not None:
            yield sse({**base, "choices": [], "usage": usage})
    yield b"data: [DONE]\n\n"
