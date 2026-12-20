import json

from scrubgate.redact import Redactor
from scrubgate.stream import process_stream
from conftest import *


async def _lines(events):
    for e in events:
        yield e


def sse_lines(chunks, done=True):
    ev = [f"data: {json.dumps(c)}" for c in chunks]
    ev = [x for e in ev for x in (e, "")]
    if done:
        ev += ["data: [DONE]", ""]
    return ev


def ch(delta=None, fr=None, idx=0):
    return {"id": "x", "object": "chat.completion.chunk", "model": "m",
            "choices": [{"index": idx, "delta": delta or {}, "finish_reason": fr}]}


USAGE = {"id": "x", "choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 7}}


def collect(events, fix=True, redactor=None, stats=None):
    async def go():
        out = []
        async for b in process_stream(_lines(events), redactor or Redactor(env_scan=False), fix=fix, stats=stats):
            out.append(b.decode())
        return out
    return run(go())


def parse(out):
    items = []
    for blob in out:
        for line in blob.strip().split("\n"):
            if line.startswith("data:"):
                p = line[5:].strip()
                items.append("DONE" if p == "[DONE]" else json.loads(p))
    return items


def strict_validate(items):
    """Mirrors what strict clients enforce."""
    assert items[-1] == "DONE" and items.count("DONE") == 1
    finished, text, args, finishes, usage_pos, finish_pos = set(), "", {}, [], None, None
    for n, it in enumerate(items[:-1]):
        if it.get("usage") is not None:
            usage_pos = n
        for c in it.get("choices", []):
            i, d, fr = c["index"], c.get("delta") or {}, c.get("finish_reason")
            if i in finished:
                assert not d.get("content") and not d.get("tool_calls"), "content after finish_reason"
                assert not fr, "second finish_reason"
            text += d.get("content") or ""
            for tc in d.get("tool_calls") or []:
                args[tc["index"]] = args.get(tc["index"], "") + (tc.get("function", {}).get("arguments") or "")
            if fr:
                finished.add(i); finishes.append(fr); finish_pos = n
    assert finishes, "no finish_reason"
    if usage_pos is not None:
        assert usage_pos > finish_pos, "usage must come after finish"
    return text, args, finishes


def test_neon_pattern_double_finish_and_text_after_finish():
    events = sse_lines([
        ch({"role": "assistant", "content": ""}),
        ch({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "write_file", "arguments": ""}}]}),
        ch({"tool_calls": [{"index": 0, "function": {"arguments": '{"path":"a.txt",'}}]}),
        ch({"tool_calls": [{"index": 0, "function": {"arguments": '"content":"hi"}'}}]}),
        ch({}, "tool_calls"),
        ch({}, "tool_calls"),                        # duplicate finish
        ch({"content": "Done, file written."}),     # text after finish
        USAGE,
    ])
    # sanity: the raw stream really violates the rules
    raw_items = parse(["\n".join(events)])
    try:
        strict_validate(raw_items); raise AssertionError("raw stream should be invalid")
    except AssertionError as e:
        assert "finish" in str(e)
    stats = {}
    items = parse(collect(events, stats=stats))
    text, args, finishes = strict_validate(items)
    assert finishes == ["tool_calls"]
    assert text == "Done, file written."
    assert json.loads(args[0]) == {"path": "a.txt", "content": "hi"}
    assert stats["dup_finish"] == 1 and stats["content_after_finish"] == 1


def test_clean_stream_stays_equivalent():
    events = sse_lines([ch({"role": "assistant", "content": "Hel"}), ch({"content": "lo"}), ch({}, "stop"), USAGE])
    text, args, finishes = strict_validate(parse(collect(events)))
    assert text == "Hello" and finishes == ["stop"]


def test_missing_finish_is_added_and_counted():
    stats = {}
    events = sse_lines([ch({"content": "partial"})])
    text, _, finishes = strict_validate(parse(collect(events, stats=stats)))
    assert finishes == ["stop"] and stats["missing_finish"] == 1


def test_stream_without_done_still_terminates_properly():
    events = sse_lines([ch({"content": "x"}), ch({}, "stop")], done=False)
    items = parse(collect(events))
    strict_validate(items)


def test_placeholders_restored_across_chunks_in_text_and_tool_args():
    r = Redactor(env_scan=False)
    from collections import Counter
    red = r.redact_text("K=" + fake_groq(), Counter())
    import re
    ph = re.search(r"\[REDACTED:[^\]]+\]", red).group(0)
    args_json = json.dumps({"content": f"KEY={ph}"})
    cut = args_json.index(ph) + 7
    events = sse_lines([
        ch({"role": "assistant", "content": f"your key is {ph[:5]}"}),
        ch({"content": f"{ph[5:]}, ok"}),
        ch({"tool_calls": [{"index": 0, "id": "c", "type": "function", "function": {"name": "w", "arguments": args_json[:cut]}}]}),
        ch({"tool_calls": [{"index": 0, "function": {"arguments": args_json[cut:]}}]}),
        ch({}, "tool_calls"),
    ])
    text, args, _ = strict_validate(parse(collect(events, redactor=r)))
    assert text == f"your key is {fake_groq()}, ok"
    assert json.loads(args[0]) == {"content": f"KEY={fake_groq()}"}


def test_held_text_is_flushed_before_finish_when_fix_disabled():
    r = Redactor(env_scan=False)
    events = sse_lines([ch({"content": "end with ["}), ch({}, "stop")])
    items = parse(collect(events, fix=False, redactor=r))
    text, _, finishes = strict_validate(items)
    assert text == "end with [" and finishes == ["stop"]


def test_two_choices_each_get_one_finish():
    events = sse_lines([ch({"content": "a"}, idx=0), ch({"content": "b"}, idx=1), ch({}, "stop", idx=0), ch({}, "stop", idx=1), ch({}, "stop", idx=1)])
    _, _, finishes = strict_validate(parse(collect(events)))
    assert finishes == ["stop", "stop"]
