# Тесты verify() из rozb-captcha.py: валидный токен, одноразовость, истёкший TTL, битый MAC, чужой host.
# Запуск: python3 -m unittest test_captcha -v  (или pytest)
import hashlib
import importlib.util
import os
import secrets
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KEY_HEX = secrets.token_hex(32)

# модуль при импорте читает ключ из CREDENTIALS_DIRECTORY — подсовываем временный
_keydir = tempfile.TemporaryDirectory()
with open(os.path.join(_keydir.name, "key"), "w") as f:
    f.write(KEY_HEX)
os.environ["CREDENTIALS_DIRECTORY"] = _keydir.name
os.environ["CAPTCHA_BITS"] = "8"  # быстрый подбор в тестах

spec = importlib.util.spec_from_file_location("rozb_captcha", os.path.join(HERE, "rozb-captcha.py"))
rc = importlib.util.module_from_spec(spec)
sys.modules["rozb_captcha"] = rc
spec.loader.exec_module(rc)

KEY = bytes.fromhex(KEY_HEX)
HOST = "example.com"


def solve(c, bits):
    """Подбор nonce серверной логикой (та же задача, что решает api.js)."""
    p = hashlib.sha256(c.encode()).digest()
    n = 0
    while True:
        if rc.zero_bits(hashlib.sha256(p + n.to_bytes(8, "big")).digest()) >= bits:
            return n
        n += 1


def make_token(host=HOST, exp=None, bits=None, bad_mac=False):
    exp = int(time.time()) + rc.TTL if exp is None else exp
    bits = rc.BITS if bits is None else bits
    body = f"{host}|{exp}|{secrets.token_hex(8)}|{bits}"
    m = rc.mac(body)
    if bad_mac:
        m = ("0" if m[0] != "0" else "1") + m[1:]
    c = f"{body}|{m}"
    return c, solve(c, bits)


class VerifyTest(unittest.TestCase):
    def test_valid_token_accepted(self):
        c, n = make_token()
        ok, host, codes = rc.verify(f"{c}|{n}")
        self.assertTrue(ok, codes)
        self.assertEqual(host, HOST)
        self.assertEqual(codes, [])

    def test_token_is_single_use(self):
        c, n = make_token()
        ok, _, _ = rc.verify(f"{c}|{n}")
        self.assertTrue(ok)
        ok, _, codes = rc.verify(f"{c}|{n}")
        self.assertFalse(ok)
        self.assertEqual(codes, ["timeout-or-duplicate"])

    def test_expired_token_rejected(self):
        c, n = make_token(exp=int(time.time()) - 1)
        ok, _, codes = rc.verify(f"{c}|{n}")
        self.assertFalse(ok)
        self.assertEqual(codes, ["timeout-or-duplicate"])

    def test_bad_mac_rejected(self):
        c, n = make_token(bad_mac=True)
        ok, host, codes = rc.verify(f"{c}|{n}")
        self.assertFalse(ok)
        self.assertEqual(host, "")
        self.assertEqual(codes, ["invalid-input-response"])

    def test_foreign_host_rejected(self):
        # host зашит в тело и накрыт MAC: подмена host ломает подпись
        c, n = make_token(host="attacker.example")
        f = c.split("|")
        f[0] = HOST
        tampered = "|".join(f)
        ok, _, codes = rc.verify(f"{tampered}|{n}")
        self.assertFalse(ok)
        self.assertEqual(codes, ["invalid-input-response"])
        # а честный токен чужого host валиден, но verify возвращает его host —
        # бэкенд обязан сравнить hostname со своим (как у Turnstile)
        ok, host, _ = rc.verify(f"{c}|{n}")
        self.assertTrue(ok)
        self.assertEqual(host, "attacker.example")
        self.assertNotEqual(host, HOST)

    def test_wrong_nonce_rejected(self):
        c, n = make_token()
        ok, _, codes = rc.verify(f"{c}|{n + 1}")
        # n+1 может случайно тоже подойти при bits=8 (1/256) — тогда пересобираем
        if ok:
            return self.test_wrong_nonce_rejected()
        self.assertEqual(codes, ["invalid-input-response"])

    def test_garbage_rejected(self):
        for token in ["", "abc", "a|b|c", "a|b|c|d|e|notanumber"]:
            ok, host, codes = rc.verify(token)
            self.assertFalse(ok, token)
            self.assertEqual(codes, ["invalid-input-response"], token)


class BitsClampTest(unittest.TestCase):
    """Сервер зажимает CAPTCHA_BITS в 1..64 и переживает мусор в env."""

    def load_bits(self, value):
        import subprocess
        env = dict(os.environ, CREDENTIALS_DIRECTORY=_keydir.name)
        if value is not None:
            env["CAPTCHA_BITS"] = value
        else:
            env.pop("CAPTCHA_BITS", None)
        out = subprocess.run(
            [sys.executable, "-c",
             "import importlib.util, os, sys; "
             "s = importlib.util.spec_from_file_location('m', sys.argv[1]); "
             "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); print(m.BITS)",
             os.path.join(HERE, "rozb-captcha.py")],
            env=env, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return int(out.stdout.strip())

    def test_clamp(self):
        self.assertEqual(self.load_bits("40"), 40)
        self.assertEqual(self.load_bits("64"), 64)
        self.assertEqual(self.load_bits("999"), 64)
        self.assertEqual(self.load_bits("0"), 1)
        self.assertEqual(self.load_bits("-5"), 1)
        self.assertEqual(self.load_bits("мусор"), 18)
        self.assertEqual(self.load_bits(None), 18)


if __name__ == "__main__":
    unittest.main()
