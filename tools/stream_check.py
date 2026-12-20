#!/usr/bin/env python3
"""
stream_check.py - проверяет, правильно ли шлюз отдаёт потоковый (stream) ответ.

Ошибка OpenCode "received content after the finish reason" означает: после сигнала
"ответ закончен" (finish_reason) в потоке пришёл ещё текст или вызов инструмента.
Скрипт воспроизводит это без OpenCode и показывает, на каких моделях и в каком режиме
(обычный текст / с инструментами) это случается.

Без зависимостей. Запуск:
    export API_KEY=...
    python3 stream_check.py
    python3 stream_check.py --models gemini-4-neon,gemini-3.1-pro --repeat 5
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

BASE_URL = os.getenv("BASE_URL", "http://127.0.0.1:8787/v1").rstrip("/")
API_KEY = os.getenv("API_KEY")

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a text file to disk",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                "required": ["path", "content"],
            },
        },
    }
]

PROMPT_PLAIN = "Write two short sentences about the sea."
PROMPT_TOOLS = (
    "Use the write_file tool to create hello.txt containing the word hi. "
    "Then, in the same turn, briefly tell me what you did."
)


def stream_once(model, with_tools):
    body = {
        "model": model,
        "stream": True,
        "stream_options": {"include_usage": True},
        "max_tokens": 3000,
        "messages": [{"role": "user", "content": PROMPT_TOOLS if with_tools else PROMPT_PLAIN}],
    }
    if with_tools:
        body["tools"] = TOOLS
    req = urllib.request.Request(
        BASE_URL + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"},
        method="POST",
    )
    info = {"chunks": 0, "finish": [], "anomalies": [], "done": False, "error": None}
    finished_at = None
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            for raw in r:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    info["done"] = True
                    continue
                try:
                    chunk = json.loads(payload)
                except json.JSONDecodeError:
                    info["anomalies"].append((info["chunks"], "не JSON: " + payload[:80]))
                    continue
                info["chunks"] += 1
                for ch in chunk.get("choices") or []:
                    delta = ch.get("delta") or {}
                    has_text = bool(delta.get("content"))
                    has_tool = bool(delta.get("tool_calls"))
                    if finished_at is not None and (has_text or has_tool):
                        what = "текст" if has_text else "вызов инструмента"
                        preview = (delta.get("content") or json.dumps(delta.get("tool_calls")))[:70]
                        info["anomalies"].append(
                            (info["chunks"], f"{what} ПОСЛЕ finish_reason={info['finish'][0]!r}: {preview!r}")
                        )
                    fr = ch.get("finish_reason")
                    if fr:
                        info["finish"].append(fr)
                        if finished_at is None:
                            finished_at = info["chunks"]
                        elif len(info["finish"]) > 1:
                            info["anomalies"].append((info["chunks"], f"второй finish_reason={fr!r}"))
    except urllib.error.HTTPError as e:
        info["error"] = f"HTTP {e.code}: {e.read().decode(errors='replace')[:200]}"
    except Exception as e:
        info["error"] = f"{type(e).__name__}: {e}"
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gemini-4-neon,gemini-3.1-pro,gemini-3.8-flash")
    ap.add_argument("--repeat", type=int, default=3)
    args = ap.parse_args()
    if not API_KEY:
        sys.exit("Задай ключ: export API_KEY=...")
    print(f"Шлюз: {BASE_URL}\n")
    table = []
    for model in [m.strip() for m in args.models.split(",") if m.strip()]:
        for with_tools in (False, True):
            mode = "с инструментами" if with_tools else "обычный текст"
            bad = ok = err = 0
            samples = []
            for _ in range(args.repeat):
                info = stream_once(model, with_tools)
                if info["error"]:
                    err += 1
                    samples.append(info["error"])
                elif info["anomalies"]:
                    bad += 1
                    samples.append(info["anomalies"][0][1])
                else:
                    ok += 1
            table.append((model, mode, ok, bad, err))
            print(f"{model:<22} {mode:<16} чисто {ok}, с нарушением порядка {bad}, ошибок запроса {err}")
            for s in samples[:1]:
                if bad or err:
                    print(f"      пример: {s}")
    print("\nКак читать: если нарушения только у одной модели или только в режиме с инструментами,")
    print("это ошибка перевода формата на стороне шлюза. Вывод целиком можно отправить в их поддержку.")


if __name__ == "__main__":
    main()
