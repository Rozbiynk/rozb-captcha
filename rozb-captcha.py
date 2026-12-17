#!/usr/bin/env python3
# rozb-captcha — лёгкая замена Cloudflare Turnstile на доказательстве работы (proof-of-work)
# для сайтов на прямом адресе (без CDN).
# Невидимая проверка «доказательство работы»: браузер подбирает число, пока SHA-256 не начнётся с BITS нулевых бит
# (~0,1–1 с на телефоне); боту каждая попытка входа стоит того же процессора.
# Для сайтов — как Turnstile: страница грузит /_captcha/api.js (turnstile.render → callback(token)),
# бэкенд шлёт token в POST /siteverify и получает {"success", "hostname", "error-codes"}.
# Только 127.0.0.1:8535; Caddy отдаёт наружу /_captcha/* (api.js, challenge), /siteverify — только локально.
#   GET  /api.js     — клиент
#   GET  /challenge  — {"c": "<host>|<exp>|<salt>|<bits>|<mac>", "bits": N}; host — из Host запроса
#   POST /siteverify — response=<c>|<nonce>; токен одноразовый, живёт TTL с
# Задача: p = SHA-256(c); найти nonce (uint64), чтобы SHA-256(p || nonce, big-endian) имел >= bits нулевых старших бит.
import hashlib, hmac, json, os, secrets, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
KEY = bytes.fromhex(open(os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/etc/rozb-captcha"), "key")).read().strip())
# клиент проверяет максимум 64 старших бита (h[0], h[1]); env может быть мусором — зажимаем в 1..64
try:
    BITS = min(max(int(os.environ.get("CAPTCHA_BITS", 18)), 1), 64)
except ValueError:
    BITS = 18
TTL = 600  # с: за это время задачу надо решить и предъявить
API_JS = open(os.environ.get("CAPTCHA_JS", os.path.join(HERE, "api.js")), "rb").read()

used = {}  # c -> exp: уже предъявленные токены
used_lock = threading.Lock()


def mac(msg):
    return hmac.new(KEY, msg.encode(), hashlib.sha256).hexdigest()[:24]


def new_challenge(host):
    body = f"{host}|{int(time.time()) + TTL}|{secrets.token_hex(8)}|{BITS}"
    return f"{body}|{mac(body)}"


def zero_bits(d):
    n = 0
    for b in d:
        if b:
            return n + 8 - b.bit_length()
        n += 8
    return n


def verify(token):
    """(успех, host, коды ошибок) — коды как у Turnstile."""
    c, _, nonce = token.rpartition("|")
    f = c.split("|")
    if len(f) != 5 or not nonce.isdigit() or len(nonce) > 20:
        return False, "", ["invalid-input-response"]
    host, exp, _salt, bits, m = f
    if not hmac.compare_digest(m, mac("|".join(f[:4]))):
        return False, "", ["invalid-input-response"]
    now = time.time()
    if int(exp) < now:
        return False, host, ["timeout-or-duplicate"]
    n = int(nonce)
    if n >= 1 << 64 or zero_bits(hashlib.sha256(hashlib.sha256(c.encode()).digest() + n.to_bytes(8, "big")).digest()) < int(bits):
        return False, host, ["invalid-input-response"]
    with used_lock:
        for k in [k for k, e in used.items() if e < now]:
            del used[k]
        if c in used:
            return False, host, ["timeout-or-duplicate"]
        used[c] = int(exp)
    return True, host, []


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json", cache="no-store"):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api.js":
            return self.send(200, API_JS, "text/javascript; charset=utf-8", "public, max-age=3600")
        if path == "/challenge":
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            if not host or "|" in host:
                return self.send(400, '{"error":"host"}')
            return self.send(200, json.dumps({"c": new_challenge(host), "bits": BITS}))
        self.send(404, '{"error":"not found"}')

    def do_POST(self):
        if self.path.split("?")[0] != "/siteverify":
            return self.send(404, '{"error":"not found"}')
        n = min(int(self.headers.get("Content-Length", 0) or 0), 8192)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        if "json" in self.headers.get("Content-Type", ""):
            try:
                token = str(json.loads(raw or "{}").get("response", ""))
            except ValueError:
                token = ""
        else:
            token = urllib.parse.parse_qs(raw).get("response", [""])[0]
        if not token:
            return self.send(200, json.dumps({"success": False, "error-codes": ["missing-input-response"]}))
        ok, host, codes = verify(token[:512])
        self.send(200, json.dumps({"success": ok, "hostname": host, "error-codes": codes,
                                   "challenge_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("CAPTCHA_PORT", 8535))), H).serve_forever()
