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
│  MTProto core (Nim)                     │
│  abridged transport ◄─► TCP или WSS     │
│  (tg-ws-proxy Cloudflare Worker —       │
│   обход блокировок: TLS к Cloudflare,   │
│   дальше raw TCP к DC)                  │
└─────────────────────────────────────────┘
```

## Стек

| Слой | Язык | Зачем |
|------|------|-------|
| Ядро, TUI, MTProto | Nim | скорость C, маленький бинарник |
| Скрипты/конфиг | Chicken Scheme | встроен в бинарник как libchicken |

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
│       ├── transport.nim # abridged-кодек кадров
│       ├── conn.nim      # менеджер соединения
│       ├── wsproxy.nim   # MTProto поверх WSS (tg-ws-proxy)
│       └── auth.nim      # DH-рукопожатие → auth_key
├── scripts/
│   └── user.scm          # пользовательские макросы/хоткеи
├── plugins/              # дополнительные плагины (*.scm, по алфавиту)
└── tests/                # тесты: sexp / model / bridge + pty-драйвер TUI
```

## Сборка и запуск

Нужно: `nim`, `libchicken-dev` (Chicken Scheme), `make`.

```sh
make        # build/tuigram
make run    # собрать и запустить
make test   # тесты (sexp, model, bridge)
```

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

Два транспорта, переключаются в `tuigram.conf`:

| transport | Как работает |
|-----------|--------------|
| `direct` (по умолч.) | abridged MTProto напрямую TCP к DC |
| `ws-proxy` | тот же abridged, но внутри WSS-фреймов через наш Cloudflare Worker (tg-ws-proxy) — для сетей, где Telegram режут |

`tuigram.conf`:

```
api_id = 12345
api_hash = abcdef...
ws_proxy = wss://tuigram-proxy.<acc>.workers.dev
dc = 2
```

(`api_id`/`api_hash` берутся на my.telegram.org; WS-воркер можно
поднять из проекта tg-ws-proxy, эндпоинт нужно расшарить query-параметром dc.)

## Планы

- [x] Скелет TUI (список чатов + окно сообщений + ввод)
- [x] Встроенный Chicken: eval схемок через `CHICKEN_eval_string`
- [x] REPL-команда внутри клиента: `:scheme (+ 1 2)`
- [x] Реестр хуков плагинов: `on-boot / on-key / on-message / on-command`
- [x] Hot-reload плагинов: `:reload`
- [ ] Парсер TL-схемы → генерация Nim-типов
- [ ] MTProto-авторизация (номер телефона / код)
- [ ] Приём сообщений из MTProto в модель
- [ ] Ghost mode: не слать `readHistory` / `setTyping` / `updateStatus` (как у Extergram)
- [ ] Кэш отредактированных/удалённых сообщений локально
- [ ] Фильтры чатов через Scheme-хуки
