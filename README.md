# rozb-captcha

Невидимая proof-of-work капча на стандартной библиотеке Python с клиентским API, совместимым с Cloudflare Turnstile.

Браузер подбирает `nonce` (`uint64`) так, чтобы `SHA-256(SHA-256(c) || nonce)` начинался минимум с `BITS` нулевых старших бит (~0.1–1 с на телефоне). Для сайта интеграция не отличается от Turnstile: страница грузит `/_captcha/api.js` и вызывает `turnstile.render(...)`, а бэкенд проверяет токен через `POST /siteverify`.

## API и маршруты

Сервер слушает `127.0.0.1:8535` (порт настраивается через `CAPTCHA_PORT`). Наружу через обратный прокси отдаются только `/api.js` и `/challenge`, а `/siteverify` остаётся доступным только локальному бэкенду:

- `GET /api.js` — клиентский скрипт (чистый JS со встроенным SHA-256 и `scheduler.yield()`);
- `GET /challenge` — выдача задачи `{"c": "<host>|<exp>|<salt>|<bits>|<mac>", "bits": N}` (`host` берётся из заголовка `Host`);
- `POST /siteverify` — проверка токена `response=<c>|<nonce>`, ответ `{"success": true|false, "hostname": "...", "error-codes": [...]}`. Токены одноразовые и живут `TTL` секунд (по умолчанию 600).

## Настройка и запуск

1. Сгенерируйте 32-байтный hex-ключ для HMAC:
   ```bash
   sudo mkdir -p /etc/rozb-captcha
   openssl rand -hex 32 | sudo tee /etc/rozb-captcha/key >/dev/null
   sudo chmod 600 /etc/rozb-captcha/key
   ```

2. Переменные окружения:
   - `CREDENTIALS_DIRECTORY` — каталог с файлом `key` (по умолчанию `/etc/rozb-captcha`, удобно с `LoadCredential=key:...` в systemd);
   - `CAPTCHA_BITS` — сложность в битах (`1..64`, по умолчанию `18`);
   - `CAPTCHA_PORT` — порт (по умолчанию `8535`);
   - `CAPTCHA_JS` — путь к `api.js` (по умолчанию рядом со скриптом).

3. Запуск вручную:
   ```bash
   CREDENTIALS_DIRECTORY=./secrets CAPTCHA_BITS=18 python3 rozb-captcha.py
   ```

### Пример для Caddy

```caddy
handle_path /_captcha/* {
    @allowed path /api.js /challenge
    handle @allowed {
        reverse_proxy 127.0.0.1:8535
    }
    respond 404
}
```

### Пример для nginx

```nginx
location = /_captcha/api.js {
    proxy_pass http://127.0.0.1:8535/api.js;
}

location = /_captcha/challenge {
    proxy_pass http://127.0.0.1:8535/challenge;
    proxy_set_header Host $host;
}
```

### Пример systemd-юнита

```ini
[Unit]
Description=rozb-captcha PoW service
After=network.target

[Service]
ExecStart=/usr/bin/python3 /opt/rozb-captcha/rozb-captcha.py
LoadCredential=key:/etc/rozb-captcha/key
Environment=CAPTCHA_BITS=18
Restart=always
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

## Подключение на странице

```html
<script src="/_captcha/api.js?render=explicit&onload=onCaptchaLoad" async defer></script>
<script>
  function onCaptchaLoad() {
    turnstile.render('#captcha', {
      callback(token) {
        document.querySelector('[name="cf-turnstile-response"]').value = token;
      },
    });
  }
</script>
```

## Тесты

```bash
python3 -m unittest test_captcha -v
node test_client.mjs
```

## Лицензия

MIT
