# TuiGram 🐔

Telegram-клиент для терминала: **Nim + Chicken Scheme**.

## Архитектура

```
┌─────────────────────────────────────────┐
│                TuiGram                  │
├─────────────────────────────────────────┤
│  TUI (Nim)        │  Scripts (Scheme)   │
│  ─────────        │  ───────────────    │
│  чаты, список     │  хоткеи, макросы    │
│  сообщений,       │  фильтры чатов      │
│  ввод, рендер      │  темы, REPL         │
├─────────────────────────────────────────┤
│  Scheme-рантайм (libchicken, встроен)   │
│  CHICKEN_eval_string — синхронные вызовы│
├─────────────────────────────────────────┤
│  MTProto 2.0 (Nim)                      │
│  intermediate transport (+ обфускация)  │
│  TCP ──► DC  |  WSS-прокси (в планах)   │
└─────────────────────────────────────────┘
```

## Стек

| Слой | Язык | Зачем |
|------|------|-------|
| Ядро, TUI, MTProto | Nim | скорость C, маленький бинарник |
| Скрипты/конфиг | Chicken Scheme | встроен в бинарник как libchicken |
| Крипто | OpenSSL (libcrypto) + nimcrypto | RSA, DH, AES-IGE, SHA |

## Структура

```
tuigram/
├── tuigram.nimble        # Nim-пакет
├── nim.cfg               # флаги сборки Nim
├── Makefile              # сборка, тесты, загрузка TL-схемы
├── src/
│   ├── tuigram.nim       # точка входа (main + event loop)
│   ├── tui/              # терминальный интерфейс
│   │   ├── app.nim       # режимы, обработка клавиш, командная строка
│   │   ├── model.nim     # чаты, сообщения, состояние приложения
│   │   ├── term.nim      # raw-режим (termios), размер экрана, ANSI, ввод
│   │   └── view.nim      # рендер трёх зон
│   ├── scheme/           # мост Nim ↔ Chicken
│   │   ├── bridge.nim    # C-API libchicken, вызов хуков, hot-reload
│   │   ├── sexp.nim      # парсер S-выражений (ответы плагинов)
│   │   └── bootstrap.scm # базовые хуки и помощники
│   └── mtproto/          # сетевой слой
│       ├── config.nim    # api_id/hash, транспорт (direct / ws-proxy)
│       ├── endpoints.nim # адреса продовых DC
│       ├── transport.nim # кодек кадров (abridged / intermediate)
│       ├── obfuscated.nim# обфускация AES-256-CTR (обход DPI)
│       ├── conn.nim      # менеджер соединения
│       ├── client.nim    # MTProto: рукопожатие auth_key + RPC
│       ├── session.nim   # msg_id/seq_no, контейнеры, msg_key
│       ├── secure.nim    # MTProto 2.0 конверт (AES-IGE)
│       ├── api.nim       # сборка вызовов API по TL-схеме
│       ├── wsproxy.nim   # MTProto поверх WSS (tg-ws-proxy)
│       ├── crypto/       # bn (OpenSSL BIGNUM), ige, rsa
│       └── schema/       # парсер TL, serial, api.tl, rsa_keys/
├── scripts/
│   └── user.scm          # пользовательские макросы/хоткеи
├── plugins/              # дополнительные плагины (*.scm, по алфавиту)
└── tests/                # unit-тесты + live_test (реальная сеть) + pty-драйвер
```

## Сборка и запуск

Нужно: `nim >= 2.0`, `libchicken-dev` (Chicken Scheme), `libssl-dev`,
`make`.

```sh
make        # build/tuigram
make run    # собрать и запустить
make test   # юнит-тесты (без сети)
```

Живой тест MTProto (реальная сеть до DC2 — рукопожатие auth_key):

```sh
nim c --hints:off --outdir:build -o:build/live_test -d:release --path:src tests/live_test.nim
./build/live_test
```

> Telegram ограничивает создание новых auth_key с одного IP: при частых
> прогонах сервер может ответить `-404` или молча закрыть соединение.
> Подождите пару минут и повторите.

Chicken подключается как библиотека (`-lchicken`), поэтому плагины
`.scm` выполняются прямо в рантайме: изменение плагина не требует
пересборки — есть горячая перезагрузка (`:reload`).

## Управление

| Клавиша | Действие |
|---------|----------|
| `j` / `k` | следующий / предыдущий чат |
| `Enter` | открыть чат (NORMAL) или отправить (INPUT) |
| `i` | режим ввода сообщения |
| `/` | поиск по чатам |
| `:` | командная строка (`:help`, `:scheme EXPR`, `:reload`, `:ghost`, `:quit`) |
| `?` | справка по хоткеям |
| `Esc` | назад / отмена |
| `q` | выход |

## Плагины (Scheme-only 🐔)

Вдохновлено Extergram (питон-плагины), но по-нашему: все плагины —
на Chicken Scheme, выполняются встроенным рантаймом прямо в бинарнике.
Внешнего интерпретатора в рантайме нет.

Хуки, которые видит плагин:

| Хук | Когда срабатывает | Аргументы |
|-----|-------------------|-----------|
| `on-boot` | при старте клиента | — |
| `on-key` | нажатие клавиши | `mode key keytext` |
| `on-message` | входящее сообщение | `chat-id from text` |
| `on-command` | пользовательская команда | `cmd args` |

Хук возвращает список действий:

```scheme
((status "текст в статус-баре") (chat-up) (send "привет") (quit))
```

| Действие | Что делает |
|----------|-----------|
| `(status "текст")` | текст в строке статуса |
| `(chat-up)` / `(chat-down)` | перемещение по списку чатов |
| `(focus 3)` | выбрать чат с индексом 3 |
| `(send "текст")` | отправить сообщение в текущий чат |
| `(message "id" "от кого" "текст")` | входящее сообщение |
| `(mode "normal")` | сменить режим |
| `(ghost)` | переключить ghost mode |
| `(reload)` | перечитать плагины |
| `(quit)` | выход |

Пример (`scripts/user.scm`):

```scheme
(define (on-boot)
  '((status "TuiGram запущен")))

(define (on-key mode key keytext)
  (if (and (equal? mode "normal") (equal? key "g"))
      '((status "переход наверх") (chat-up))
      '()))
```

> Ограничение Chicken 5: используется только core R5RS (в сборке
> `chicken.base` пустой — нет `hash-table`, `guard`, `string-search`).
> Хук резолвится по имени через `eval`, поэтому обычный `define`
> переопределяет хук сразу.

## Сеть и обход блокировок

| transport | Состояние | Как работает |
|-----------|-----------|--------------|
| `direct` | ✅ работает | intermediate-кадры напрямую TCP к DC |
| `obfuscated` | ✅ работает | тот же TCP, но поток шифруется AES-256-CTR (обфускация MTProto) |
| `ws-proxy` | 🟡 только `ws://` | MTProto внутри WebSocket через Cloudflare Worker; `wss://` ждёт TLS |

`tuigram.conf`:

```
api_id = 12345
api_hash = abcdef...
ws_proxy = wss://tuigram-proxy.<acc>.workers.dev
dc = 2
```

(`api_id`/`api_hash` берутся на my.telegram.org; WS-воркер можно
поднять из проекта tg-ws-proxy, эндпоинт нужно расшарить query-параметром dc.)

## Что уже работает / что нет

Проверено запуском, а не «на бумаге»:

- ✅ TUI рисуется в реальном терминале (pty-драйвер `tests/tui_drive.py`);
- ✅ Scheme-плагины: встроенный libchicken, хуки, `:reload`;
- ✅ TL-слой: `api.tl` (3000+ строк) парсится, `buildCall` собирает вызовы;
- ✅ обфускация транспорта (round-trip + живой `req_pq_multi` через неё);
- ✅ **полное рукопожатие MTProto до `auth_key` (256 байт)** на реальном DC2,
  с проверкой `new_nonce_hash` (доказывает совпадение ключа с серверным);
- ✅ официальные RSA-ключи Telegram (актуальные, не «старые»);
- ✅ **зашифрованные RPC-запросы**: `help.getConfig` живой DC2 отвечает
  `config` (gzip распаковывается, 19 dc_options), серверная соль
  обновляется, `bad_server_salt` обрабатывается ресендом;
- ✅ `initConnection` + `invokeWithLayer` для первого запроса;
- ✅ `rpc_error` парсится в исключение `RpcError` (код/текст);
- ✅ кросс-проверка конверта с эталонной реализацией Telethon
  (`tests/envelope_debug.nim` + `tests/envelope_check.py`);
- ✅ сохранение сессии `~/.config/tuigram/session.json` (0600,
  переменная `TUIGRAM_SESSION`);
- ✅ логин в TUI: `:login +7999…` → код → `:password` при 2FA;
  отправка сообщений и загрузка истории через MTProto;
- ❌ логин и диалоги ещё не проверены живым аккаунтом (нужны api_id/api_hash);
- ❌ приём апдейтов в фоне (сообщения появляются после обновления истории);
- ❌ TLS для `wss://` (в сборке Nim 2.2 нет `std/ssl`).

## Вход в аккаунт

Проще всего — QR (без кода из SMS и без 2FA-пароля):

1. `make login` (один раз), затем `./build/login qr`;
2. в Telegram на телефоне: Настройки → Устройства → «Подключить устройство»,
   отсканировать QR (или открыть напечатанную ссылку `tg://login?token=…`);
3. подтвердить вход на телефоне — сессия сохранится, дальше `./build/tuigram`.

Свой `api_id`/`api_hash` не обязателен: без них используется публичная пара
Telegram Desktop (2040). Если хочешь свои — положи их в `tuigram.conf`.

Вход по коду (если QR недоступен):

1. `./build/login` → телефон → код (код приходит в чат «Telegram» в приложении);
2. при 2FA — облачный пароль;
3. либо в TUI: `:login +79991234567` → `:code 12345` → `:password …`;
   `:status` — состояние, `:logout` — удалить сессию.

Первый auth_key создаётся рукопожатием и кэшируется; при повторном
запуске соединение поднимается мгновенно без рукопожатия.

## Планы

- [x] Скелет TUI (список чатов + окно сообщений + ввод)
- [x] Встроенный Chicken: eval схемок через `C_default_5fstub_toplevel`
- [x] REPL-команда внутри клиента: `:scheme (+ 1 2)`
- [x] Реестр хуков плагинов: `on-boot / on-key / on-message / on-command`
- [x] Hot-reload плагинов: `:reload`
- [x] Парсер TL-схемы + сборка вызовов API
- [x] Транспорт: intermediate + обфускация AES-CTR
- [x] MTProto: рукопожатие auth_key (проверено на живом DC)
- [x] MTProto: зашифрованные RPC-запросы (help.getConfig вживую, соль, gzip)
- [x] Логин: номер/код/2FA-SRP, хранение сессии, сетевые команды TUI
- [ ] Авторизация живым аккаунтом (нужны api_id/api_hash + телефон)
- [ ] Приём сообщений из MTProto в модель (фоновые апдейты)
- [ ] Ghost mode: не слать `readHistory` / `setTyping` / `updateStatus`
- [ ] TLS для `wss://` (tg-ws-proxy)
- [ ] Фильтры чатов через Scheme-хуки