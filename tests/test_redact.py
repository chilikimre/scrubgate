import json
import time
from collections import Counter

from scrubgate.redact import Redactor, StreamRestorer, PLACEHOLDER_RE
from conftest import *


def R(**kw):
    kw.setdefault("env_scan", False)
    return Redactor(**kw)


def red(text, **kw):
    c = Counter()
    r = R(**kw)
    return r.redact_text(text, c), c, r


def test_known_token_formats_are_redacted():
    for secret, kind in [(fake_github(), "github_token"), (fake_groq(), "groq_key"), (fake_openai(), "openai_key"),
                         (fake_anthropic(), "anthropic_key"), (fake_aws(), "aws_access_key"),
                         (fake_jwt(), "jwt"), (fake_telegram(), "telegram_bot_token")]:
        out, c, _ = red(f"here is the thing: {secret} and more")
        assert secret not in out, kind
        assert c[kind] == 1, (kind, dict(c))
        assert f"[REDACTED:{kind}#" in out


def test_private_key_block_multiline():
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\ndef123\n-----END RSA PRIVATE KEY-----"
    out, c, _ = red(f"before\n{key}\nafter")
    assert "MIIabc" not in out and c["private_key"] == 1 and out.startswith("before") and out.endswith("after")


def test_env_style_assignments():
    out, c, _ = red('GROQ_API_KEY=abc123def456ghi789\nDB_PASSWORD="hunter2hunter2"\n{"apiKey": "zz9988776655aa"}')
    assert "abc123def456ghi789" not in out and "hunter2hunter2" not in out and "zz9988776655aa" not in out
    assert "GROQ_API_KEY=" in out and 'DB_PASSWORD="' in out  # names stay readable
    assert c["secret_value"] == 3


def test_false_positives_are_left_alone():
    safe = [
        "max_tokens: 4096", "MAX_TOKENS=100000000", "api_key = os.environ['X']", "token = get_token_from_header",
        "password: $DB_PASSWORD", "api_key = settings.api_key_value", "secret_path=/run/secrets/db",
        "api_key={env:MY_API_KEY}", "token_url = https://example.com/oauth/token",
    ]
    for s in safe:
        out, c, _ = red(s)
        assert out == s, (s, out)


def test_url_password_and_bearer():
    out, c, _ = red("postgres://admin:s3cretpass@db.example.com/x and Authorization: Bearer abcdefghij0123456789klmnop")
    assert "s3cretpass" not in out and "abcdefghij0123456789klmnop" not in out
    assert "postgres://admin:" in out and "@db.example.com" in out


def test_literals_from_env_and_file(monkeypatch):
    monkeypatch.setenv("MY_SERVICE_TOKEN", "weirdformat-9f8e7d6c5b")
    r = Redactor(env_scan=True, extra_literals=["customsecret42"])
    c = Counter()
    out = r.redact_text("a weirdformat-9f8e7d6c5b b customsecret42 c", c)
    assert "weirdformat" not in out and "customsecret42" not in out
    assert c["env_secret"] == 1 and c["user_secret"] == 1


def test_roundtrip_and_stable_placeholder():
    r = R()
    c = Counter()
    s = fake_groq()
    a = r.redact_text(f"k1={s}", c)
    b = r.redact_text(f"again {s}", c)
    ph = PLACEHOLDER_RE.search(a).group(0)
    assert ph in b                      # same secret -> same placeholder
    assert r.restore(a) == f"k1={s}"
    # JSON-escape mode must not break JSON strings
    r2 = R(extra_literals=['pa"ss\\word1'])
    out = r2.redact_text('pa"ss\\word1', Counter())
    assert json.loads('"' + r2.restore(out, json_escape=True) + '"') == 'pa"ss\\word1'


def test_json_walk_covers_nested_message_parts():
    r = R()
    c = Counter()
    body = {"model": "m", "messages": [
        {"role": "user", "content": [{"type": "text", "text": f"x {fake_github()}"}]},
        {"role": "assistant", "tool_calls": [{"function": {"name": "w", "arguments": json.dumps({"c": f"K={fake_groq()}"})}}]},
        {"role": "tool", "content": "TOKEN=" + "q1w2e3r4t5y6u7i8"},
    ]}
    out = r.redact_json(body, c)
    dumped = json.dumps(out)
    for secret in (fake_github(), fake_groq(), "q1w2e3r4t5y6u7i8"):
        assert secret not in dumped
    assert r.restore_json(out)["messages"][0]["content"][0]["text"].endswith(fake_github())


def test_ipv4_optional():
    s = "server 193.233.202.27 and 127.0.0.1"
    assert red(s)[0] == s
    out, c, _ = red(s, redact_ips=True)
    assert "193.233.202.27" not in out and "127.0.0.1" in out


def test_stream_restorer_handles_split_placeholder():
    r = R()
    ph = r.redact_text("K=" + fake_groq(), Counter())
    ph = PLACEHOLDER_RE.search(ph).group(0)
    sr = StreamRestorer(r)
    pieces = [ph[:3], ph[3:15], ph[15:-2], ph[-2:] + " tail"]
    out = "".join(sr.feed(("c", 0), p) for p in pieces) + "".join(sr.flush().values())
    assert out == fake_groq() + " tail"
    # a literal "[" that is not a placeholder must not be swallowed
    sr2 = StreamRestorer(r)
    out2 = sr2.feed(("c", 0), "list[") + sr2.feed(("c", 0), "0] done") + "".join(sr2.flush().values())
    assert out2 == "list[0] done"


def test_performance_on_large_inputs():
    big_text = ("Log entry 1234: node alpha-7 reported value 0.1234 at tick 123456.\n" * 20000)   # ~1.3 MB
    blob = "A1b2" * 500000                                                                            # 2 MB, no spaces
    t = time.time()
    r = R()
    r.redact_text(big_text, Counter())
    r.redact_text(blob, Counter())
    assert time.time() - t < 8


def test_paths_are_masked_only_when_enabled_and_restore_cleanly():
    text = "cd /home/rsemi/test-neon && ls /mnt/c/Users/sfdf/Documents; C:\\Users\\sfdf\\Desktop; /Users/ivan/Code"
    assert red(text)[0] == text                                   # off by default
    out, c, r = red(text, redact_paths=True)
    for name in ("rsemi", "sfdf", "ivan"):
        assert name not in out
    for kept in ("/home/", "/mnt/c/Users/", "C:\\Users\\", "/test-neon", "/Documents", "/Code"):
        assert kept in out
    assert c["username"] == 4
    assert r.restore(out) == text


def test_paths_json_escaped_backslashes_and_tool_arguments():
    r = R(redact_paths=True)
    args = json.dumps({"path": "C:\\Users\\sfdf\\x.txt"})            # backslashes are doubled inside the JSON text
    out = r.redact_text(args, Counter())
    assert "sfdf" not in out
    assert json.loads(r.restore(out, json_escape=True)) == {"path": "C:\\Users\\sfdf\\x.txt"}


def test_generic_example_users_are_left_alone():
    text = "/home/user/project and /Users/Public/Desktop and /home/username/x"
    assert red(text, redact_paths=True)[0] == text


def test_mask_name_uses_word_boundaries():
    out, c, r = red("author: Ivanov, ivanov-tools, ivanovich, Ivan lives here", mask_names=["Ivan"])
    assert out.count("[REDACTED:name#") == 1 and "Ivanov," in out and "ivanovich" in out
    assert r.restore(out).startswith("author: Ivanov")


def test_russian_keywords_in_names():
    out, c, _ = red("пароль: hunter2hunter2, Токен = qwe123rty456uio, секретный_ключ: abcd1234efgh5678")
    for s in ("hunter2hunter2", "qwe123rty456uio", "abcd1234efgh5678"):
        assert s not in out, s
    assert c["secret_value"] == 3
    assert "пароль: [REDACTED" in out                      # the word itself stays readable
    # plain words and prose are not touched
    for safe in ("ключ: значение", "пароль: неизвестно", "токен = короткий", "секрет фирмы: не раскрывается"):
        assert red(safe)[0] == safe, safe
