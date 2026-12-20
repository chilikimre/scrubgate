import json
import re

import httpx

from scrubgate.server import Config, create_app
from conftest import *


def make(handler, tmp_path, **kw):
    cfg = Config(upstream="https://gw.example/v1", log_file=str(tmp_path / "audit.jsonl"), quiet=True, env_scan=False, **kw)
    app = create_app(cfg, transport=httpx.MockTransport(handler))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://scrubgate")


def test_secret_never_reaches_upstream_and_answer_is_restored(tmp_path):
    seen = {}

    def handler(req: httpx.Request):
        seen["url"] = str(req.url)
        seen["auth"] = req.headers.get("authorization")
        seen["body"] = req.content.decode()
        user = json.loads(req.content)["messages"][0]["content"]
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {
            "role": "assistant", "content": f"echo: {user}",
            "tool_calls": [{"id": "c", "type": "function", "function": {"name": "w", "arguments": json.dumps({"v": user})}}]}}]})

    async def go():
        async with make(handler, tmp_path) as c:
            r = await c.post("/v1/chat/completions", headers={"Authorization": "Bearer gateway-key-123"},
                             json={"model": "m", "messages": [{"role": "user", "content": f"GROQ_API_KEY={fake_groq()}"}]})
            return r.json()

    out = run(go())
    assert fake_groq() not in seen["body"] and "[REDACTED:" in seen["body"]
    assert seen["auth"] == "Bearer gateway-key-123"                 # gateway key passes through untouched
    assert seen["url"] == "https://gw.example/v1/chat/completions"
    msg = out["choices"][0]["message"]
    assert fake_groq() in msg["content"]                              # restored for the local agent
    assert json.loads(msg["tool_calls"][0]["function"]["arguments"])["v"].endswith(fake_groq())
    log = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert log[0]["redactions"] == {"secret_value": 1} or log[0]["redactions"].get("groq_key") == 1
    assert fake_groq() not in (tmp_path / "audit.jsonl").read_text()  # the log never holds secrets


def test_streaming_end_to_end_repairs_neon_pattern(tmp_path):
    def chunk(delta, fr=None):
        return "data: " + json.dumps({"id": "x", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": fr}]}) + "\n\n"
    body = (chunk({"role": "assistant"}) + chunk({"tool_calls": [{"index": 0, "id": "c", "type": "function", "function": {"name": "w", "arguments": "{}"}}]})
            + chunk({}, "tool_calls") + chunk({}, "tool_calls") + chunk({"content": "ok"})
            + 'data: {"id":"x","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2}}\n\n' + "data: [DONE]\n\n")

    def handler(req):
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body.encode())

    async def go():
        async with make(handler, tmp_path) as c:
            r = await c.post("/v1/chat/completions", json={"model": "gemini-4-neon", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
            return r.text

    text = run(go())
    from test_stream import parse, strict_validate
    t, a, f = strict_validate(parse([text]))
    assert f == ["tool_calls"] and t == "ok"
    rec = json.loads((tmp_path / "audit.jsonl").read_text().splitlines()[-1])
    assert rec["stream"] is True and rec["stream_fixes"] == {"dup_finish": 1, "content_after_finish": 1}


def test_upstream_errors_pass_through(tmp_path):
    def handler(req):
        return httpx.Response(429, json={"error": {"message": "slow down"}}, headers={"retry-after": "7"})

    async def go():
        async with make(handler, tmp_path) as c:
            r = await c.post("/v1/chat/completions", json={"model": "m", "messages": []})
            return r.status_code, r.json(), r.headers.get("retry-after")

    assert run(go()) == (429, {"error": {"message": "slow down"}}, "7")


def test_unreachable_upstream_returns_502(tmp_path):
    def handler(req):
        raise httpx.ConnectError("boom")

    async def go():
        async with make(handler, tmp_path) as c:
            return (await c.post("/v1/chat/completions", json={"model": "m", "messages": []})).status_code

    assert run(go()) == 502


def test_other_endpoints_are_redacted_too_and_get_passthrough(tmp_path):
    seen = {}

    def handler(req):
        seen["m"], seen["body"] = req.method, req.content.decode()
        return httpx.Response(200, json={"data": [{"id": "gemini-4-neon"}]})

    async def go():
        async with make(handler, tmp_path) as c:
            a = await c.get("/v1/models")
            b = await c.post("/v1/embeddings", json={"input": "key " + fake_github()})
            return a.json(), b.status_code

    models, st = run(go())
    assert models["data"][0]["id"] == "gemini-4-neon" and st == 200
    assert fake_github() not in seen["body"]


def test_defaults_are_local_only():
    assert Config(upstream="x").host == "127.0.0.1"


def test_socks_proxy_in_environment_does_not_crash(monkeypatch):
    # Regression: WSL users often have ALL_PROXY=socks5://... set; httpx then needs the socks extra.
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:9")
    create_app(Config(upstream="https://gw.example/v1", quiet=True, env_scan=False))
    create_app(Config(upstream="https://gw.example/v1", quiet=True, env_scan=False, trust_env=False))


def test_paths_masked_end_to_end_and_restored_in_tool_calls(tmp_path):
    seen = {}

    def handler(req):
        seen["body"] = req.content.decode()
        user = json.loads(req.content)["messages"][0]["content"]
        return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c", "type": "function", "function": {"name": "read", "arguments": json.dumps({"path": user.split()[-1]})}}]}}]})

    async def go():
        cfg = Config(upstream="https://gw.example/v1", quiet=True, env_scan=False, redact_paths=True,
                     log_file=str(tmp_path / "a.jsonl"))
        app = create_app(cfg, transport=httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://scrubgate") as c:
            r = await c.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "read /home/rsemi/test-neon/a.py"}]})
            return r.json()

    out = run(go())
    assert "rsemi" not in seen["body"]
    assert json.loads(out["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])["path"] == "/home/rsemi/test-neon/a.py"
