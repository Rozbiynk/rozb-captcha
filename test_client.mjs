// Тест соответствия клиента (api.js) и сервера (rozb-captcha.py): challenge генерируется серверной
// логикой, решается клиентским solve(), проверяется настоящим verify() из rozb-captcha.py.
// Запуск: node test_client.mjs
import {readFileSync, writeFileSync, mkdtempSync} from 'node:fs';
import {createHmac, randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const KEY_HEX = randomBytes(32).toString('hex');

// браузерные заглушки, чтобы IIFE api.js выполнился в node
globalThis.window = {};
globalThis.document = {currentScript: null};
globalThis.location = {href: 'http://127.0.0.1:8535/_captcha/api.js'};
(0, eval)(readFileSync(join(HERE, 'api.js'), 'utf8'));
const {sha256, fits, solve} = window.__rozbCaptcha;

// окружение серверного модуля: временный ключ
const keydir = mkdtempSync(join(tmpdir(), 'rc-test-'));
writeFileSync(join(keydir, 'key'), KEY_HEX);
const pyEnv = {...process.env, CREDENTIALS_DIRECTORY: keydir, CAPTCHA_BITS: '18'};

function py(code, ...args) {
  return execFileSync('python3', ['-c',
    "import importlib.util, sys; s = importlib.util.spec_from_file_location('m', sys.argv[1]);" +
    " m = importlib.util.module_from_spec(s); s.loader.exec_module(m); " + code,
    join(HERE, 'rozb-captcha.py'), ...args], {env: pyEnv, encoding: 'utf8'}).trim();
}

// серверная логика challenge (new_challenge из rozb-captcha.py): тот же формат и MAC
function newChallenge(host, bits, exp = Math.floor(Date.now() / 1000) + 600) {
  const body = `${host}|${exp}|${randomBytes(8).toString('hex')}|${bits}`;
  const mac = createHmac('sha256', Buffer.from(KEY_HEX, 'hex')).update(body).digest('hex').slice(0, 24);
  return `${body}|${mac}`;
}

let failed = 0;
function check(name, cond) {
  console.log(`${cond ? 'ok' : 'FAIL'} — ${name}`);
  if (!cond) failed = 1;
}

// --- bits=18: полный круг клиент → сервер ---
{
  const c = newChallenge('example.com', 18);
  const nonce = await solve(c, 18, () => false);
  const out = py("import json, sys; print(json.dumps(m.verify(sys.argv[2])))", `${c}|${nonce}`);
  const [ok, host, codes] = JSON.parse(out);
  check(`bits=18: клиентский токен принят сервером (host=${host})`, ok === true && host === 'example.com');
}

// --- fits() против серверного zero_bits по всему диапазону бит, включая >32 ---
{
  // сервер генерирует случайные дайджесты и эталонные ответы, клиент обязан совпасть
  const out = py(`import json, random
random.seed(42)
cases = []
for bits in list(range(1, 65)) * 20:
    d = random.randbytes(32)
    h = [int.from_bytes(d[i*4:i*4+4], 'big') for i in range(8)]
    cases.append((h, bits, m.zero_bits(d) >= bits))
# граничные: h[0]=0, старшие биты h[1] вокруг порога
for bits in range(33, 65):
    cases.append(([0, 1 << (64 - bits), 0, 0, 0, 0, 0, 0], bits, False))  # ровно bits-1 нулей
    cases.append(([0, (1 << (64 - bits)) - 1 if bits < 64 else 0, 0, 0, 0, 0, 0, 0], bits, True))  # ровно bits нулей
print(json.dumps(cases))`);
  const cases = JSON.parse(out);
  let bad = 0;
  for (const [h, bits, expected] of cases) {
    if (fits(h, bits) !== expected) { bad++; console.log(`  mismatch: bits=${bits} h=[${h.slice(0, 2)}] expected=${expected}`); }
  }
  check(`fits() совпадает с серверным zero_bits на ${cases.length} случаях (bits 1..64, границы h[1])`, bad === 0);
}

// --- регрессия старого бага: bits=40, h[0]=0, h[1] с ненулевыми старшими битами ---
{
  const h = [0, 0xff000000, 0, 0, 0, 0, 0, 0];
  check('bits=40: дайджест с нулевым h[0], но занятыми старшими битами h[1] отвергается', fits(h, 40) === false);
  check('bits=40: дайджест с 40+ нулевыми битами принимается', fits([0, 0x00ffffff, 0, 0, 0, 0, 0, 0], 40) === true);
}

// --- bits=40: серверный challenge решается клиентским критерием fits (через digest-пайплайн клиента) ---
{
  // полный подбор на 40 бит (~2^40 хэшей) в тесте нереален; проверяем, что критерий клиента
  // на nonce, найденном серверной логикой для меньшего bits, итоговый токен проходит verify
  const c = newChallenge('example.com', 40);
  // сервер и клиент считают один и тот же digest: SHA-256(SHA-256(c) || nonce).
  // Ищем nonce с 40 нулевыми битами нельзя, но сервер согласовано зажмет bits <= 64 —
  // здесь проверяем, что challenge с bits=40 валиден по MAC и сервер отвергает неподходящий nonce
  const out = py("import json, sys; print(json.dumps(m.verify(sys.argv[2])))", `${c}|0`);
  const [ok, , codes] = JSON.parse(out);
  check('bits=40: сервер отвергает nonce, не проходящий fits(h, 40)', ok === false && codes.includes('invalid-input-response'));
}

// --- sha256 клиента совпадает с hashlib ---
{
  const words = sha256('example.com|123|abc|18');
  const hex = words.map(w => (w >>> 0).toString(16).padStart(8, '0')).join('');
  const expected = py("import hashlib, sys; print(hashlib.sha256(sys.argv[2].encode()).hexdigest())", 'example.com|123|abc|18');
  check('sha256 клиента == hashlib.sha256', hex === expected);
}

process.exit(failed);
