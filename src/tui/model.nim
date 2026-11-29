## Модель данных TuiGram: чаты, сообщения, состояние приложения.
##
## Здесь — единственный источник правды по `Mode`: и `app.nim`, и `view.nim`
## берут режим отсюда (раньше enum был продублирован в app.nim).

import std/[strutils]

type
  ChatKind* = enum
    ckPrivate, ckGroup, ckChannel, ckBot

  Chat* = ref object
    id*: int64
    title*: string
    kind*: ChatKind
    lastMessage*: string
    unread*: int
    pinned*: bool
    online*: bool
    peerKind*: string        ## "user" | "chat" | "channel" — для MTProto
    accessHash*: int64       ## нужен для InputPeer
    topMessageId*: int64     ## id последнего сообщения (для истории)

  Message* = ref object
    id*: int64
    chatId*: int64
    sender*: string          ## имя отправителя (`from` — ключевое слово Nim)
    text*: string
    ts*: int64              ## unix-время
    mine*: bool             ## наше сообщение (`out` — ключевое слово Nim)
    edited*: bool

  Mode* = enum
    mNormal      ## список чатов (j/k — навигация)
    mChat        ## окно переписки
    mInput       ## ввод сообщения
    mSearch      ## поиск
    mHelp        ## справка по хоткеям

  AppState* = object
    chats*: seq[Chat]
    messages*: seq[Message]
    cursor*: int          ## индекс выбранного чата
    scroll*: int          ## прокрутка в окне сообщений
    mode*: Mode
    input*: string        ## буфер ввода
    status*: string       ## строка статуса
    query*: string        ## поисковый запрос
    quit*: bool
    schemeRepl*: bool

  Filter* = proc(chat: Chat): bool {.closure.}

proc newChat*(id: int64, title: string, kind: ChatKind = ckPrivate): Chat =
  Chat(id: id, title: title, kind: kind, unread: 0)

proc newMessage*(chatId: int64, sender, text: string, mine = false): Message =
  Message(chatId: chatId, sender: sender, text: text, mine: mine, ts: 0)

proc currentChat*(s: AppState): Chat =
  if s.cursor >= 0 and s.cursor < s.chats.len:
    s.chats[s.cursor]
  else:
    nil

proc chatMessages*(s: AppState, chatId: int64): seq[Message] =
  result = @[]
  for m in s.messages:
    if m.chatId == chatId:
      result.add m

proc visibleChats*(s: AppState): seq[Chat] =
  ## Чаты, проходящие текущий поисковый запрос (без запроса — все).
  if s.query.len == 0:
    return s.chats
  let q = s.query.toLowerAscii
  result = @[]
  for c in s.chats:
    if c.title.toLowerAscii.contains(q):
      result.add c

proc addChat*(s: var AppState, chat: Chat) =
  s.chats.add chat

proc addMessage*(s: var AppState, msg: Message) =
  ## Добавляет сообщение и обновляет превью чата.
  s.messages.add msg
  for c in s.chats:
    if c.id == msg.chatId:
      c.lastMessage = msg.text
      if not msg.mine:
        c.unread += 1
      return

proc setMode*(s: var AppState, m: Mode) =
  if s.mode != m:
    s.mode = m
    s.scroll = 0

proc seedDemo*(s: var AppState) =
  ## Демо-данные, пока нет живого коннекта.
  let demo = @[
    ("Никита", "привет, ты уже видел схему?"),
    ("Работа / дизайн", "макеты готовы, скину после обеда"),
    ("Scheme-туториал", "s-expr — это просто Lisp"),
    ("Telegram", "Your login code: 48213"),
    ("Димка", "купи молоко плиз"),
    ("Rust-канал", "release 1.90 out"),
    ("Сенсей", "ты где пропал?"),
    ("Cloudflare", "workers deploy ok"),
    ("Мама", "как дела? позвони"),
    ("Кибер-гигиена", "не отдавай коды из переписки никогда"),
  ]
  s.chats = @[]
  for i, (title, preview) in demo:
    let c = newChat(int64(i + 1), title)
    c.lastMessage = preview
    c.unread = if i mod 3 == 0: 2 else: 0
    c.online = i mod 2 == 0
    s.chats.add c
    s.messages.add newMessage(c.id, title, preview, i mod 4 == 0)
    s.messages.add newMessage(c.id, "me", "ага, скоро гляну", i mod 4 == 0)
  s.cursor = 0
  s.status = "TuiGram — :help для хоткеев, q для выхода"
