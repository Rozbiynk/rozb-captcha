// rozb-captcha: замена Cloudflare Turnstile (rozb-captcha.py). Тот же API, что нужен нашим страницам:
// <script src="/_captcha/api.js?render=explicit&onload=fn">, turnstile.render(el, {callback, 'error-callback',
// 'expired-callback'}) → id, turnstile.reset(id), turnstile.remove(id). Проверка невидимая: подбираем nonce,
// пока SHA-256(SHA-256(c) || nonce) не начнётся с bits нулевых бит; решение отдаём в callback как токен.
(() => {
  'use strict';
  const me = document.currentScript;
  const src = new URL(me ? me.src : '/_captcha/api.js', location.href);
  const base = new URL('./', src);

  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const W = new Uint32Array(64);

  // одно сжатие блока W[0..15] от состояния h (массив из 8 чисел) — возвращает новое состояние
  function compress(h) {
    for (let i = 16; i < 64; i++) {
      const a = W[i - 15], b = W[i - 2];
      const s0 = (a >>> 7 | a << 25) ^ (a >>> 18 | a << 14) ^ (a >>> 3);
      const s1 = (b >>> 17 | b << 15) ^ (b >>> 19 | b << 13) ^ (b >>> 10);
      W[i] = W[i - 16] + s0 + W[i - 7] + s1;
    }
    let [a, b, c, d, e, f, g, k] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const t1 = (k + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      k = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    return [(h[0] + a) | 0, (h[1] + b) | 0, (h[2] + c) | 0, (h[3] + d) | 0,
            (h[4] + e) | 0, (h[5] + f) | 0, (h[6] + g) | 0, (h[7] + k) | 0];
  }

  // SHA-256 строки (UTF-8) → 8 слов
  function sha256(str) {
    const bytes = new TextEncoder().encode(str), len = bytes.length;
    const total = ((len + 9 + 63) >> 6) << 6, buf = new Uint8Array(total);
    buf.set(bytes); buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 4, len * 8); dv.setUint32(total - 8, Math.floor(len / 0x20000000));
    let h = IV.slice();
    for (let o = 0; o < total; o += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
      h = compress(h);
    }
    return h;
  }

  // соответствие дайджеста серверному zero_bits: bits нулевых старших бит.
  // bits > 32: проверяем весь h[0] и старшие (bits - 32) биты h[1] (сервер считает по всему дайджесту)
  function fits(h, bits) {
    const m0 = bits >= 32 ? 0xffffffff : ~(0xffffffff >>> bits);
    if ((h[0] & m0) !== 0) return false;
    // (в JS сдвиг считается по модулю 32, поэтому bits >= 64 — отдельная ветка)
    const m1 = bits >= 64 ? 0xffffffff : bits > 32 ? ~(0xffffffff >>> (bits - 32)) : 0;
    return (h[1] & m1) === 0;
  }

  // уступить поток между кусками счёта: scheduler.yield() пропускает вперёд ввод и отрисовку и сразу продолжает
  // (без 4 мс задержки вложенных setTimeout); где его нет (Safari, старые браузеры) — setTimeout, как раньше
  const pause = () => (globalThis.scheduler && typeof globalThis.scheduler.yield === 'function')
    ? globalThis.scheduler.yield() : new Promise(r => setTimeout(r, 0));

  // подбор: блок = p (8 слов) || nonce (2 слова) || паддинг; 40 байт = 320 бит — ровно один блок
  async function solve(c, bits, isCancelled) {
    const p = sha256(c);
    let lo = 0, hi = 0;
    for (;;) {
      if (isCancelled()) throw new Error('cancelled');
      const until = performance.now() + 40;  // кусками короче 50 мс, чтобы страница отвечала и анимация не замирала
      while (performance.now() < until) {
        for (let n = 0; n < 4096; n++) {
          for (let i = 0; i < 8; i++) W[i] = p[i];
          W[8] = hi; W[9] = lo; W[10] = 0x80000000;
          W[11] = W[12] = W[13] = W[14] = 0; W[15] = 320;
          const h = compress(IV);
          if (fits(h, bits)) return String(hi * 4294967296 + lo);
          lo = (lo + 1) >>> 0;
          if (lo === 0) hi++;
        }
      }
      await pause();
    }
  }

  const widgets = new Map();
  let seq = 0;

  async function run(id) {
    const w = widgets.get(id);
    if (!w) return;
    const gen = ++w.gen, stale = () => !widgets.has(id) || widgets.get(id).gen !== gen;
    clearTimeout(w.expiry);
    try {
      const r = await fetch(new URL('challenge', base), {cache: 'no-store', credentials: 'omit'});
      if (!r.ok) throw new Error('challenge ' + r.status);
      const {c, bits} = await r.json();
      const nonce = await solve(c, bits, stale);
      if (stale()) return;
      w.token = c + '|' + nonce;
      // как у Turnstile: токен живёт ограниченное время, потом страница просит новый
      w.expiry = setTimeout(() => { w.token = ''; w.opts['expired-callback'] && w.opts['expired-callback'](); }, 8 * 60e3);
      w.opts.callback && w.opts.callback(w.token);
    } catch (e) {
      if (stale()) return;
      const cb = w.opts['error-callback'];
      if (!cb || !cb(String(e && e.message || e))) setTimeout(() => !stale() && run(id), 5000);
    }
  }

  // чистые функции — для тестов (node): подключают файл с заглушками window/document и дёргают напрямую
  window.__rozbCaptcha = {sha256, fits, solve};

  window.turnstile = {
    render(el, opts) {
      const id = 'rc' + (++seq);
      widgets.set(id, {opts: opts || {}, gen: 0, token: '', expiry: 0});
      setTimeout(() => run(id), 0);
      return id;
    },
    reset(id) { if (widgets.has(id)) { widgets.get(id).token = ''; run(id); } },
    remove(id) { const w = widgets.get(id); if (w) clearTimeout(w.expiry); widgets.delete(id); },
    getResponse(id) { const w = widgets.get(id); return w ? w.token : ''; },
    isExpired(id) { const w = widgets.get(id); return !w || !w.token; },
  };

  const onload = src.searchParams.get('onload');
  if (onload) setTimeout(() => typeof window[onload] === 'function' && window[onload](), 0);
})();
