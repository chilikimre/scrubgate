import asyncio


def run(coro):
    return asyncio.run(coro)


# Fake secrets are assembled at runtime so that this repo never contains full token-like strings
# (GitHub push protection / secret scanners would flag them).
def fake_github():     return "gh" + "p_" + "a1B2c3D4" * 5
def fake_groq():       return "gs" + "k_" + "Zx9Qw8Er7Ty6Ui5Op4As3"
def fake_openai():     return "sk" + "-" + "proj" + "-" + "Qq1Ww2Ee3Rr4Tt5Yy6Uu7"
def fake_anthropic():  return "sk" + "-ant-" + "api03" + "-" + "Aa1Bb2Cc3Dd4Ee5Ff6Gg7"
def fake_aws():        return "AK" + "IA" + "ABCDEFGHIJKLMNOP"
def fake_telegram():   return "12345678" + ":" + "AAA" + "x1y2z3q4w5e6r7t8y9u0i1o2p3a4s5d6"
def fake_jwt():        return "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "ey" + "J" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
