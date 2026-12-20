from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .redact import Redactor
from .server import Config, create_app

DEFAULT_LOG = Path.home() / ".scrubgate" / "audit.jsonl"


def _serve(a: argparse.Namespace) -> int:
    import uvicorn

    upstream = a.upstream or os.getenv("SCRUBGATE_UPSTREAM")
    if not upstream:
        print("Укажи адрес шлюза: scrubgate serve --upstream https://example.com/v1", file=sys.stderr)
        return 2
    cfg = Config(upstream=upstream, host=a.host, port=a.port, redact_ips=a.redact_ips,
                 redact_paths=a.redact_paths, mask_names=tuple(a.mask_name or ()),
                 env_scan=not a.no_env_scan, secret_file=a.secret_file,
                 log_file=None if a.no_log else (a.log_file or str(DEFAULT_LOG)),
                 log_bodies=a.log_bodies, fix_stream=not a.no_fix_stream, quiet=a.quiet, trust_env=not a.no_env_proxy)
    if cfg.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"ВНИМАНИЕ: прокси слушает {cfg.host} и доступен другим устройствам сети без пароля.", file=sys.stderr)
    print(f"scrubgate {__version__}\n  слушает : http://{cfg.host}:{cfg.port}/v1\n  шлюз    : {cfg.upstream}\n"
          f"  журнал  : {cfg.log_file or 'выключен'}\n  в агенте укажи baseURL = http://{cfg.host}:{cfg.port}/v1 "
          f"(ключ оставь прежний)\n", file=sys.stderr)
    uvicorn.run(create_app(cfg), host=cfg.host, port=cfg.port, log_level="warning")
    return 0


def _redact(a: argparse.Namespace) -> int:
    text = sys.stdin.read()
    counts: Counter[str] = Counter()
    r = Redactor(env_scan=not a.no_env_scan, redact_ips=a.redact_ips, redact_paths=a.redact_paths, mask_names=a.mask_name or ())
    sys.stdout.write(r.redact_text(text, counts))
    summary = ", ".join(f"{k}x{v}" for k, v in counts.items() if v) or "ничего не найдено"
    print(f"\n[scrubgate] найдено: {summary}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scrubgate", description="Локальный шлюз-фильтр между ИИ-агентом и сторонним LLM-API")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="запустить прокси")
    s.add_argument("--upstream", help="адрес API шлюза, например https://example.com/v1 (или SCRUBGATE_UPSTREAM)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.add_argument("--redact-ips", action="store_true", help="тоже скрывать IPv4-адреса")
    s.add_argument("--no-env-scan", action="store_true", help="не собирать значения секретных переменных окружения")
    s.add_argument("--redact-paths", action="store_true", help="скрывать имя пользователя в путях (/home/имя, /mnt/c/Users/имя, C:\\Users\\имя)")
    s.add_argument("--mask-name", action="append", metavar="ИМЯ", help="скрывать это слово везде (имя, ник, хост), можно несколько раз")
    s.add_argument("--secret-file", help="файл со своими секретными строками (по одной на строку)")
    s.add_argument("--log-file", help=f"журнал отправленного (по умолчанию {DEFAULT_LOG})")
    s.add_argument("--no-log", action="store_true")
    s.add_argument("--log-bodies", action="store_true", help="писать в журнал и очищенные тела запросов")
    s.add_argument("--no-fix-stream", action="store_true", help="не чинить порядок потока")
    s.add_argument("--no-env-proxy", action="store_true", help="не использовать прокси из переменных окружения (ALL_PROXY, HTTPS_PROXY…) при обращении к шлюзу")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=_serve)
    r = sub.add_parser("redact", help="прогнать текст из stdin через фильтр и показать результат")
    r.add_argument("--redact-ips", action="store_true")
    r.add_argument("--redact-paths", action="store_true")
    r.add_argument("--mask-name", action="append", metavar="ИМЯ")
    r.add_argument("--no-env-scan", action="store_true")
    r.set_defaults(func=_redact)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
