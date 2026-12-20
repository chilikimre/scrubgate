"""Secret redaction with reversible placeholders.

Secrets found in outgoing text are replaced with stable placeholders such as
``[REDACTED:groq_key#a3f1c9]``. The real values stay in this process' memory only.
When the model answers with a placeholder (for example inside a tool call that edits
your .env), the proxy puts the real value back before the answer reaches your agent,
so edits do not corrupt files.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections import Counter, OrderedDict
from typing import Any, Iterable

PLACEHOLDER_RE = re.compile(r"\[REDACTED:[a-z0-9_]+#[0-9a-f]{6,20}\]")
_PREFIX = "[REDACTED:"

# (kind, regex, group to replace; 0 = whole match). Order matters: specific before generic.
PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"), 0),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), 0),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}"), 0),
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}"), 0),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"), 0),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), 0),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"), 0),
    ("elevenlabs_key", re.compile(r"\bsk_[a-f0-9]{32,}\b"), 0),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b"), 0),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), 0),
    ("bearer_token", re.compile(r"\bBearer\s+([A-Za-z0-9._~+/\-]{20,}=*)", re.IGNORECASE), 1),
    ("url_password", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:([^\s/@]{3,})@", re.IGNORECASE), 1),
]

# NAME = value / "name": "value" where the name contains a secret-ish keyword.
# The match starts at the keyword (not at the start of the word) so the engine stays linear.
_KEYWORD = r"(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|passwd|pwd|private[_\-]?key|access[_\-]?key|auth[_\-]?key|credential|парол|токен|секрет|ключ)"
ASSIGN_RE = re.compile(
    r"(?P<name>" + _KEYWORD + r"[\w.\-]{0,40})"
    r"(?P<sep>[\"']?\s*[:=]\s*[\"']?)"
    r"(?P<value>[^\s\"'`,;{}\[\]()<>]{8,})",
    re.IGNORECASE,
)

# --- user names inside file paths (opt-in: --redact-paths) -------------------------------
_SEG = r"[^/\\\s\"'`\[\]<>:|*?]+"
PATH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(/home/)(" + _SEG + ")"),                       # Linux / WSL
    re.compile(r"(/Users/)(" + _SEG + ")"),                      # macOS, /mnt/c/Users/..., C:/Users/...
    re.compile(r"([A-Za-z]:\\{1,2}Users\\{1,2})(" + _SEG + ")"),  # C:\Users\name (also JSON-escaped)
]
_GENERIC_USERS = {"public", "default", "shared", "all", "defaultuser0", "linuxbrew", "user", "username",
                  "yourname", "your_name", "your-user", "example", "me", "name", "foo", "bar"}

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_ENV_NAME_RE = re.compile(r"key|token|secret|passw|pwd|credential", re.IGNORECASE)
_SAFE_PREFIXES = ("$", "%", "@", "http://", "https://", "./", "../", "/", "~", "os.", "env.", "env[",
                  "process.", "settings.", "config.", "self.", "getenv", "null", "none", "true", "false")


def looks_secret(value: str) -> bool:
    """Heuristic for assignment values: skip references, paths, plain words, pure numbers."""
    if len(value) < 8:
        return False
    if value.lower().startswith(_SAFE_PREFIXES):
        return False
    if value.isdigit():
        return False
    if re.fullmatch(r"[^\W\d](?:[^\W\d]|\.)*", value):  # identifier / plain word (any alphabet), no digits
        return False
    return True


class Redactor:
    def __init__(
        self,
        extra_literals: Iterable[str] = (),
        env_scan: bool = True,
        redact_ips: bool = False,
        redact_paths: bool = False,
        mask_names: Iterable[str] = (),
        salt: bytes | None = None,
        max_map: int = 20000,
    ) -> None:
        self._salt = salt or secrets.token_bytes(16)
        self._map: OrderedDict[str, str] = OrderedDict()
        self._max_map = max_map
        self.redact_ips = redact_ips
        self.redact_paths = redact_paths
        self._names = [re.compile(r"(?<![A-Za-z0-9_])" + re.escape(n.strip()) + r"(?![A-Za-z0-9_])")
                       for n in mask_names if len(n.strip()) >= 3]
        lits: dict[str, str] = {}
        for v in extra_literals:
            v = v.strip()
            if len(v) >= 8:
                lits[v] = "user_secret"
        if env_scan:
            for name, val in os.environ.items():
                if _ENV_NAME_RE.search(name) and looks_secret(val):
                    lits.setdefault(val, "env_secret")
        # longest first so that a secret containing another one is replaced whole
        self._literals = sorted(lits.items(), key=lambda kv: -len(kv[0]))

    # ---- placeholders -------------------------------------------------
    def _ph(self, kind: str, value: str) -> str:
        for n in (6, 10, 14, 20):
            h = hashlib.sha256(self._salt + value.encode("utf-8", "replace")).hexdigest()[:n]
            ph = f"{_PREFIX}{kind}#{h}]"
            known = self._map.get(ph)
            if known is None or known == value:
                self._map[ph] = value
                self._map.move_to_end(ph)
                if len(self._map) > self._max_map:
                    self._map.popitem(last=False)
                return ph
        return f"{_PREFIX}{kind}#{'0' * 20}]"  # practically unreachable

    def restore(self, text: str, json_escape: bool = False) -> str:
        if _PREFIX not in text:
            return text

        def sub(m: re.Match[str]) -> str:
            v = self._map.get(m.group(0))
            if v is None:
                return m.group(0)
            return json.dumps(v, ensure_ascii=False)[1:-1] if json_escape else v

        return PLACEHOLDER_RE.sub(sub, text)

    # ---- redaction ----------------------------------------------------
    def redact_text(self, text: str, counts: Counter[str]) -> str:
        if len(text) < 8:
            return text
        for lit, kind in self._literals:
            n = text.count(lit)
            if n:
                text = text.replace(lit, self._ph(kind, lit))
                counts[kind] += n

        def make_sub(kind: str, grp: int):
            def sub(m: re.Match[str]) -> str:
                whole = m.group(0)
                if grp == 0:
                    counts[kind] += 1
                    return self._ph(kind, whole)
                s, e = m.span(grp)
                counts[kind] += 1
                off = m.start()
                return whole[: s - off] + self._ph(kind, m.group(grp)) + whole[e - off:]
            return sub

        for kind, rx, grp in PATTERNS:
            text = rx.sub(make_sub(kind, grp), text)

        def assign_sub(m: re.Match[str]) -> str:
            value = m.group("value")
            if not looks_secret(value):
                return m.group(0)
            counts["secret_value"] += 1
            return m.group("name") + m.group("sep") + self._ph("secret_value", value)

        text = ASSIGN_RE.sub(assign_sub, text)
        if self.redact_ips:
            text = IPV4_RE.sub(lambda m: self._ph("ipv4", m.group(0)) if m.group(0) not in ("127.0.0.1", "0.0.0.0") else m.group(0), text)
            counts["ipv4"] += 0  # keep key present for reporting

        if self.redact_paths:
            def path_sub(m: re.Match[str]) -> str:
                name = m.group(2)
                if name.lower() in _GENERIC_USERS:
                    return m.group(0)
                counts["username"] += 1
                return m.group(1) + self._ph("username", name)

            for rx in PATH_PATTERNS:
                text = rx.sub(path_sub, text)
        for rx in self._names:
            def name_sub(m: re.Match[str]) -> str:
                counts["name"] += 1
                return self._ph("name", m.group(0))
            text = rx.sub(name_sub, text)
        return text

    def redact_json(self, obj: Any, counts: Counter[str]) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj, counts)
        if isinstance(obj, list):
            return [self.redact_json(x, counts) for x in obj]
        if isinstance(obj, dict):
            return {k: self.redact_json(v, counts) for k, v in obj.items()}
        return obj

    def restore_json(self, obj: Any, key: str | None = None) -> Any:
        if isinstance(obj, str):
            return self.restore(obj, json_escape=(key == "arguments"))
        if isinstance(obj, list):
            return [self.restore_json(x, key) for x in obj]
        if isinstance(obj, dict):
            return {k: self.restore_json(v, k) for k, v in obj.items()}
        return obj


class StreamRestorer:
    """Restores placeholders in streamed text even when a placeholder is split across chunks."""

    def __init__(self, redactor: Redactor) -> None:
        self.r = redactor
        self.buf: dict[tuple, str] = {}

    def feed(self, key: tuple, text: str) -> str:
        s = self.buf.pop(key, "") + text
        i = s.rfind("[")
        if i != -1:
            tail = s[i:]
            if "]" not in tail and len(tail) <= 64 and (_PREFIX.startswith(tail) or tail.startswith(_PREFIX)):
                self.buf[key] = tail
                s = s[:i]
        return self.r.restore(s, json_escape=(key[0] == "t"))

    def flush(self) -> dict[tuple, str]:
        out = {k: self.r.restore(v, json_escape=(k[0] == "t")) for k, v in self.buf.items()}
        self.buf.clear()
        return out
