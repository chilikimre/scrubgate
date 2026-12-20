"""The local proxy: redacts requests, normalizes streams, restores placeholders."""
from __future__ import annotations

import json
import sys
import time
from contextlib import asynccontextmanager
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from .audit import AuditLog
from .redact import Redactor
from .stream import process_stream, sse

_HOP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding",
        "accept-encoding", "upgrade", "proxy-authorization", "te", "trailer"}
_KEEP_RESP = ("content-type", "x-request-id", "retry-after")


@dataclass
class Config:
    upstream: str
    host: str = "127.0.0.1"
    port: int = 8787
    redact_ips: bool = False
    redact_paths: bool = False
    mask_names: tuple = ()
    env_scan: bool = True
    secret_file: str | None = None
    log_file: str | None = None  # None = audit log disabled
    log_bodies: bool = False
    fix_stream: bool = True
    quiet: bool = False
    timeout: float = 600.0
    trust_env: bool = True  # honour HTTP(S)_PROXY / ALL_PROXY (incl. socks5://) for the upstream connection


def _load_literals(path: str | None) -> list[str]:
    if not path:
        return []
    return [ln.strip() for ln in Path(path).read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def create_app(cfg: Config, transport: httpx.AsyncBaseTransport | None = None) -> Starlette:
    redactor = Redactor(extra_literals=_load_literals(cfg.secret_file), env_scan=cfg.env_scan,
                        redact_ips=cfg.redact_ips, redact_paths=cfg.redact_paths, mask_names=cfg.mask_names)
    client = httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(cfg.timeout, connect=10.0),
                               follow_redirects=False, trust_env=cfg.trust_env)
    audit = AuditLog(Path(cfg.log_file) if cfg.log_file else None)

    def record(method, path, model, streaming, status, t0, counts, stats, nbytes, sent):
        ms = int((time.monotonic() - t0) * 1000)
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "method": method,
               "path": "/" + path, "model": model, "stream": streaming, "status": status, "ms": ms,
               "bytes_in": nbytes, "redactions": dict(counts),
               "stream_fixes": {k: v for k, v in stats.items() if v}}
        if cfg.log_bodies and sent is not None:
            rec["sent_redacted"] = sent
        audit.write(rec)
        if not cfg.quiet:
            parts = [f"{datetime.now().strftime('%H:%M:%S')} {model or '-':<20} {'stream' if streaming else 'json  '} {status} {ms/1000:.1f}s"]
            red = ", ".join(f"{k}x{v}" for k, v in counts.items() if v)
            if red:
                parts.append(f"redacted: {red}")
            fix = ", ".join(f"{k}x{v}" for k, v in stats.items() if v)
            if fix:
                parts.append(f"stream-fix: {fix}")
            print("  ".join(parts), file=sys.stderr, flush=True)

    async def health(request: Request) -> Response:
        return JSONResponse({"ok": True, "upstream": cfg.upstream})

    async def proxy(request: Request) -> Response:
        t0 = time.monotonic()
        path = request.path_params["path"]
        url = cfg.upstream.rstrip("/") + "/" + path
        if request.url.query:
            url += "?" + request.url.query
        raw = await request.body()
        counts: Counter[str] = Counter()
        body, model, streaming, sent = raw, None, False, None
        if raw and "json" in request.headers.get("content-type", ""):
            try:
                obj = json.loads(raw)
            except ValueError:
                obj = None
            if obj is not None:
                if isinstance(obj, dict):
                    model = obj.get("model") if isinstance(obj.get("model"), str) else None
                    streaming = bool(obj.get("stream"))
                sent = redactor.redact_json(obj, counts)
                body = json.dumps(sent, ensure_ascii=False).encode("utf-8")
        headers = {k: v for k, v in request.headers.items() if k.lower() not in _HOP}
        stats: dict = {}
        try:
            req = client.build_request(request.method, url, content=body or None, headers=headers)
            resp = await client.send(req, stream=True)
        except httpx.HTTPError as e:
            record(request.method, path, model, streaming, 502, t0, counts, stats, len(raw), sent)
            return JSONResponse({"error": {"message": f"scrubgate: cannot reach upstream ({type(e).__name__})"}}, status_code=502)

        ctype = resp.headers.get("content-type", "")
        out_headers = {k: v for k, v in resp.headers.items() if k.lower() in _KEEP_RESP}

        if resp.status_code == 200 and "text/event-stream" in ctype:
            is_chat = path.rstrip("/").endswith("chat/completions")

            async def gen():
                try:
                    try:
                        if is_chat:
                            async for out in process_stream(resp.aiter_lines(), redactor, fix=cfg.fix_stream, stats=stats, model=model):
                                yield out
                        else:
                            async for chunk in resp.aiter_raw():
                                yield chunk
                    except (httpx.HTTPError, OSError) as e:
                        stats["interrupted"] = 1
                        yield sse({"error": {"message": f"scrubgate: upstream stream interrupted ({type(e).__name__})"}})
                finally:
                    await resp.aclose()
                    record(request.method, path, model, True, 200, t0, counts, stats, len(raw), sent)

            h = {**out_headers, "cache-control": "no-cache", "x-accel-buffering": "no"}
            h.pop("content-type", None)
            return StreamingResponse(gen(), media_type="text/event-stream", headers=h)

        data = await resp.aread()
        await resp.aclose()
        record(request.method, path, model, streaming, resp.status_code, t0, counts, stats, len(raw), sent)
        if "json" in ctype:
            try:
                return JSONResponse(redactor.restore_json(json.loads(data)), status_code=resp.status_code,
                                    headers={k: v for k, v in out_headers.items() if k.lower() != "content-type"})
            except ValueError:
                pass
        return Response(data, status_code=resp.status_code, headers=out_headers)

    routes = [
        Route("/health", health),
        Route("/v1/{path:path}", proxy, methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
    ]
    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            await client.aclose()

    return Starlette(routes=routes, lifespan=lifespan)
