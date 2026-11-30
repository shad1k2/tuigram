## Терминальный интерфейс TuiGram.
##
## Три зоны (чаты / сообщения / ввод), режимы (normal / chat / input /
## search / help), командная строка `:cmd` и мост к Scheme-плагинам.

import std/[strutils, asyncdispatch, asyncnet, os, times, tables, options]
import ./term
import ./view
import ./model
import ../scheme/bridge
import ../mtproto/client
import ../mtproto/api
import ../mtproto/config
import ../mtproto/endpoints
import ../mtproto/storage
import ../mtproto/login
import ../mtproto/dialogs
import ../mtproto/crypto/rsa
import ../mtproto/schema/loader
import ../mtproto/schema/tlparser

type
  LoginStage* = enum
    lgNone, lgWaitCode, lgWaitPassword

  App* = ref object
    state*: AppState
    term*: Term
    bridge*: Bridge
    ghost*: bool
    # --- сеть ---
    client*: Client
    schema*: TlSchema
    cfg*: AppConfig
    netReady*: bool          ## auth_key есть, соединение открыто
    authed*: bool            ## пользователь авторизован
    netErr*: string           ## последняя ошибка соединения (для :login)
    loginPhone*: string
    loginHash*: string
    loginStage*: LoginStage

proc runCommand(a: App, cmd: string) {.async.}

proc current*(a: App): AppState {.inline.} = a.state

proc setStatus(a: App, msg: string) =
  ## Обновляет строку статуса и сразу перерисовывает (если экран готов).
  a.state.status = msg
  if a.term.rows > 0:
    a.state.render(a.term)

proc closeSock(a: App) =
  if a.client != nil and a.client.sock != nil:
    try: a.client.sock.close()
    except CatchableError: discard
  a.client = nil
  a.netReady = false

proc within[T](a: App, fut: Future[T], ms: int, what: string): Future[bool] {.async.} =
  ## Ждёт future не дольше ms; при таймауте рвёт сокет и пишет статус.
  if await withTimeout(fut, ms):
    return true
  a.closeSock()
  a.netErr = "таймаут: " & what
  a.setStatus("сеть: " & a.netErr)
  false

proc newApp*(): App =
  new result
  result.state = AppState(mode: mNormal)
  result.ghost = false
  result.loginStage = lgNone

proc findSchemaDir*(): string =
  ## Ищем TL-схемы рядом с бинарником или в исходниках.
  for cand in [getAppDir() / "schema",
               getAppDir() / ".." / "src" / "mtproto" / "schema",
               "src/mtproto/schema",
               getAppDir() / ".." / ".." / "src" / "mtproto" / "schema"]:
    if fileExists(cand / "api.tl"):
      return cand
  ""

# --- сеть: подключение, диалоги, логин ---

proc loadDialogs(a: App) {.async.} =
  ## Загружает список диалогов и превращает его в модель TUI.
  try:
    let ds = await a.client.getDialogs(a.schema, 50)
    a.state.chats = @[]
    a.state.messages = @[]
    for d in ds:
      let kind =
        if d.peer.kind == "user": (if d.isBot: ckBot else: ckPrivate)
        elif d.peer.kind == "chat": ckGroup
        else: (if d.isMegagroup: ckGroup else: ckChannel)
      let chat = newChat(d.peer.id, d.title, kind)
      chat.lastMessage = d.lastText
      chat.unread = d.unread
      chat.pinned = d.pinned
      chat.peerKind = d.peer.kind
      chat.accessHash = d.peer.accessHash
      chat.topMessageId = d.topMessage.int64
      a.state.chats.add chat
      if d.lastText.len > 0:
        let m = newMessage(d.peer.id, d.title, d.lastText, d.lastOut)
        m.ts = d.lastDate
        a.state.messages.add m
    a.authed = true
    a.state.cursor = 0
    a.state.status = "диалогов: " & $ds.len
  except RpcError as e:
    a.state.status = "диалоги: RPC " & $e.code & " " & e.error
    if e.code == 401:
      a.authed = false
      a.state.status = "сессия недействительна (401) — :login <телефон>"
  except CatchableError as e:
    a.state.status = "диалоги: " & e.msg

proc connectNet(a: App) {.async.} =
  ## Подключение к DC: либо по сохранённому auth_key, либо рукопожатие.
  a.netErr = ""
  a.authed = false
  try:
    a.cfg = loadAppConfig()
    let dir = findSchemaDir()
    if dir.len == 0:
      a.netErr = "TL-схема не найдена (make schema)"
      a.setStatus("сеть: " & a.netErr)
      return
    a.schema = loadSchema(dir / "api.tl", dir / "mtproto.tl")
    let saved = loadAuth()
    let dc = if saved.dc in 1 .. 5: DcId(saved.dc) else: defaultDc
    let (ip, port) = endpoint(dc)
    a.client = newClient(dc.int, a.schema, wmObfuscated)
    a.client.apiId = a.cfg.apiId
    a.client.deviceModel = a.cfg.deviceModel
    a.client.systemVersion = a.cfg.systemVersion
    a.client.appVersion = a.cfg.appVersion
    if a.schema.layer.isSome:
      a.client.layer = a.schema.layer.get
    a.setStatus("подключаюсь к DC" & $dc.int & " (" & ip & ":" & $port & ")…")
    if saved.hasAuth:
      if not await a.within(a.client.openAuthorized(ip, port, saved.authKey),
                            12000, "TCP до DC" & $dc.int):
        return
      a.netReady = true
      a.setStatus("подключено к DC" & $dc.int & ", загружаю диалоги…")
      await a.loadDialogs()
    else:
      if not await a.within(a.client.openLink(ip, port),
                            12000, "TCP до DC" & $dc.int & " — порт 443 заблокирован?"):
        return
      a.setStatus("рукопожатие auth_key…")
      let keys = loadRsaKeysDir(dir / "rsa_keys")
      let hf = a.client.handshake(keys)
      if not await a.within(hf, 60000, "рукопожатие auth_key"):
        return
      let authKey = await hf
      saveAuth(AuthSession(dc: dc.int, authKey: authKey))
      a.netReady = true
      a.setStatus("auth_key получен; :login +79991234567")
  except CatchableError as e:
    a.netErr = e.msg
    a.setStatus("сеть: " & e.msg)

proc doSendCode(a: App, phone: string) {.async.} =
  try:
    let errs = a.cfg.validate()
    if errs.len > 0:
      a.state.status = errs[0]
      return
    a.loginPhone = phone
    a.setStatus("отправляю код на " & phone & "…")
    let r = await a.client.sendCode(a.schema, a.cfg.apiId, a.cfg.apiHash, phone)
    case r.state
    of lsCodeSent:
      a.loginHash = r.phoneCodeHash
      a.loginStage = lgWaitCode
      a.setStatus("код отправлен (" & r.codeType & ") — :code 12345")
    of lsAuthorized:
      a.loginStage = lgNone
      a.authed = true
      a.setStatus("вошли без кода")
      await a.loadDialogs()
    of lsPasswordNeeded:
      a.loginStage = lgWaitPassword
      a.setStatus("нужен облачный пароль: :password <текст>")
  except RpcError as e:
    a.setStatus("sendCode: RPC " & $e.code & " " & e.error)
  except CatchableError as e:
    a.setStatus("sendCode: " & e.msg)

proc saveUser(a: App, user: TlValue) =
  var s = loadAuth()
  if user != nil:
    s.userId = user.fieldInt("id")
    s.firstName = user.fieldStr("first_name")
    let ph = user.fieldStr("phone")
    if ph.len > 0: s.phone = ph
  if s.phone.len == 0: s.phone = a.loginPhone
  saveAuth(s)

proc doSignIn(a: App, code: string) {.async.} =
  try:
    a.setStatus("проверяю код…")
    let r = await a.client.signIn(a.schema, a.loginPhone, a.loginHash, code)
    case r.state
    of lsAuthorized:
      a.loginStage = lgNone
      a.authed = true
      a.saveUser(r.user)
      a.setStatus("вошли как " &
        (if r.user != nil: r.user.fieldStr("first_name", "user") else: "user"))
      await a.loadDialogs()
    of lsPasswordNeeded:
      a.loginStage = lgWaitPassword
      a.setStatus("включён 2FA: :password <текст>")
    of lsCodeSent:
      discard
  except RpcError as e:
    a.setStatus("signIn: RPC " & $e.code & " " & e.error)
  except CatchableError as e:
    a.setStatus("signIn: " & e.msg)

proc doCheckPassword(a: App, password: string) {.async.} =
  try:
    a.setStatus("проверяю облачный пароль…")
    let r = await a.client.checkPassword(a.schema, password)
    if r.state == lsAuthorized:
      a.loginStage = lgNone
      a.authed = true
      a.saveUser(r.user)
      a.setStatus("2FA пройден")
      await a.loadDialogs()
  except RpcError as e:
    a.setStatus("2FA: RPC " & $e.code & " " & e.error)
  except CatchableError as e:
    a.setStatus("2FA: " & e.msg)

proc sendMessageNet(a: App, chat: Chat, text: string) {.async.} =
  try:
    let peer = PeerRef(kind: chat.peerKind, id: chat.id,
                       accessHash: chat.accessHash)
    a.setStatus("отправляю…")
    discard await a.client.sendText(a.schema, peer, text)
    let m = newMessage(chat.id, "me", text, true)
    m.ts = getTime().toUnix
    a.state.addMessage(m)
    a.state.status = "отправлено"
  except RpcError as e:
    if e.code == 401:
      a.authed = false
      a.setStatus("сессия недействительна (401) — :login <телефон>")
    else:
      a.setStatus("отправка: RPC " & $e.code & " " & e.error)
  except CatchableError as e:
    a.setStatus("отправка: " & e.msg)

proc loadHistoryNet(a: App, chat: Chat) {.async.} =
  try:
    let peer = PeerRef(kind: chat.peerKind, id: chat.id,
                       accessHash: chat.accessHash)
    a.setStatus("загружаю историю: " & chat.title & "…")
    let hs = await a.client.getHistory(a.schema, peer, 50)
    # заменяем сообщения этого чата свежими
    var kept: seq[Message] = @[]
    for m in a.state.messages:
      if m.chatId != chat.id: kept.add m
    a.state.messages = kept
    for i in countdown(hs.len - 1, 0):
      let h = hs[i]
      let m = newMessage(chat.id, h.senderName, h.text, h.mine)
      m.id = h.id
      m.ts = h.date
      a.state.messages.add m
    a.state.scroll = 0
    a.state.status = chat.title & ": " & $hs.len & " сообщений"
  except RpcError as e:
    a.state.status = "история: RPC " & $e.code & " " & e.error
  except CatchableError as e:
    a.state.status = "история: " & e.msg

# --- применение действий из Scheme ---

proc applyAction(a: App, act: Action) =
  case act.kind
  of akStatus:
    a.state.status = act.arg
  of akChatUp:
    if a.state.cursor > 0: dec a.state.cursor
  of akChatDown:
    if a.state.cursor < a.state.chats.len - 1: inc a.state.cursor
  of akSend:
    # Если есть живое соединение — отправляем по сети, иначе локально.
    let chat = a.state.currentChat
    if chat != nil and act.arg.len > 0:
      if a.netReady and a.authed and chat.peerKind.len > 0:
        asyncCheck a.sendMessageNet(chat, act.arg)
      else:
        a.state.addMessage(newMessage(chat.id, "me", act.arg, true))
        a.state.status = "сообщение отправлено (локально, без MTProto)"
  of akQuit:
    a.state.quit = true
  of akGhostToggle:
    a.ghost = not a.ghost
    a.state.status = if a.ghost: "ghost mode: ВКЛ" else: "ghost mode: ВЫКЛ"
  of akReload:
    a.bridge.reload()
    a.state.status = "плагины перезагружены"
  of akSetMode:
    case act.arg
    of "normal": a.state.setMode(mNormal)
    of "chat": a.state.setMode(mChat)
    of "input": a.state.setMode(mInput)
    of "search": a.state.setMode(mSearch)
    of "help": a.state.setMode(mHelp)
    else: discard
  of akMessage:
    # Сообщение из плагина: (message "чат" "отправитель" "текст")
    let parts = act.arg.split(' ')
    if parts.len >= 3:
      let text = parts[2 .. ^1].join(" ")
      a.state.addMessage(newMessage(0, parts[1], text, false))
  of akFocus:
    # (focus 3) — перейти к чату с индексом 3
    try:
      let idx = parseInt(act.arg.strip())
      if idx >= 0 and idx < a.state.chats.len:
        a.state.cursor = idx
    except ValueError:
      discard
  of akNone:
    discard

proc applyActions(a: App, acts: seq[Action]) =
  for act in acts:
    a.applyAction(act)

proc callScheme(a: App, hook: string, args: varargs[string]) =
  ## Вызывает Scheme-хуки и применяет возвращённые действия.
  let raw = a.bridge.callHook(hook, args)
  if raw.len == 0:
    return
  a.applyActions(parseActions(raw))

# --- обработка клавиш ---

proc handleNormal(a: App, k: KeyEvent) {.async.} =
  case k.kind
  of kChar:
    case k.ch
    of 'j': a.state.cursor = min(a.state.cursor + 1, a.state.chats.len - 1)
    of 'k': a.state.cursor = max(a.state.cursor - 1, 0)
    of 'i':
      a.state.input = ""
      a.state.setMode(mInput)
    of '/':
      a.state.query = ""
      a.state.setMode(mSearch)
    of ':':
      a.state.input = ":"
      a.state.setMode(mInput)
    of '?':
      a.state.setMode(mHelp)
    of 'q':
      a.state.quit = true
    else: discard
  of kEnter:
    if a.state.chats.len > 0:
      let chat = a.state.currentChat
      a.state.setMode(mChat)
      # живой чат: подгружаем историю с сервера
      if chat != nil and a.netReady and a.authed and chat.peerKind.len > 0:
        await a.loadHistoryNet(chat)
  of kUp:
    a.state.cursor = max(a.state.cursor - 1, 0)
  of kDown:
    a.state.cursor = min(a.state.cursor + 1, a.state.chats.len - 1)
  of kCtrlC, kCtrlD:
    a.state.quit = true
  else: discard

proc handleChat(a: App, k: KeyEvent) =
  case k.kind
  of kChar:
    case k.ch
    of 'i':
      a.state.input = ""
      a.state.setMode(mInput)
    of 'j': a.state.scroll = max(0, a.state.scroll - 1)
    of 'k': a.state.scroll = a.state.scroll + 1
    of 'q': a.state.quit = true
    else: discard
  of kEsc:
    a.state.setMode(mNormal)
  of kEnter:
    a.state.setMode(mInput)
  of kCtrlC, kCtrlD:
    a.state.quit = true
  else: discard

proc handleInput(a: App, k: KeyEvent) {.async.} =
  case k.kind
  of kChar:
    a.state.input.add k.ch
  of kSpace:
    a.state.input.add ' '
  of kBackspace:
    if a.state.input.len > 0:
      a.state.input.setLen(a.state.input.len - 1)
  of kEnter:
    let text = a.state.input.strip()
    if text.startsWith(":"):
      await a.runCommand(text[1 .. ^1].strip())
    elif text.len > 0:
      let chat = a.state.currentChat
      if chat != nil:
        if a.netReady and a.authed and chat.peerKind.len > 0:
          await a.sendMessageNet(chat, text)
        else:
          a.state.addMessage(newMessage(chat.id, "me", text, true))
          a.state.status = "сообщение отправлено (локально, без MTProto)"
    a.state.input = ""
    a.state.setMode(if a.state.chats.len > 0: mChat else: mNormal)
  of kEsc:
    a.state.input = ""
    a.state.setMode(mNormal)
  of kCtrlC, kCtrlD:
    a.state.quit = true
  else: discard

proc handleSearch(a: App, k: KeyEvent) =
  case k.kind
  of kChar:
    a.state.query.add k.ch
  of kSpace:
    a.state.query.add ' '
  of kBackspace:
    if a.state.query.len > 0:
      a.state.query.setLen(a.state.query.len - 1)
  of kEnter:
    a.state.setMode(mNormal)
  of kEsc:
    a.state.query = ""
    a.state.setMode(mNormal)
  of kCtrlC, kCtrlD:
    a.state.quit = true
  else: discard

proc handleHelp(a: App, k: KeyEvent) =
  a.state.setMode(mNormal)

# --- командная строка ---

proc runCommand(a: App, cmd: string) {.async.} =
  ## Выполняет команду `:cmd`. Команды:
  ##   help             — справка
  ##   scheme EXPR      — вычислить Scheme-выражение
  ##   reload           — перечитать плагины
  ##   ghost            — переключить ghost mode
  ##   login <телефон>  — запросить код (+79991234567)
  ##   code <цифры>     — войти по коду
  ##   password <текст> — облачный пароль (2FA)
  ##   dialogs          — обновить список диалогов
  ##   logout           — удалить сохранённую сессию
  ##   status           — состояние подключения
  ##   reconnect        — переподключиться к DC
  ##   quit             — выход
  let parts = cmd.splitWhitespace()
  if parts.len == 0:
    a.state.status = "пустая команда"
    return
  let name = parts[0].toLowerAscii
  let rest = if parts.len > 1: cmd[cmd.find(parts[0]) + parts[0].len .. ^1].strip() else: ""
  case name
  of "help", "?":
    a.state.setMode(mHelp)
  of "scheme":
    if rest.len == 0:
      a.state.status = ":scheme нужен выражение"
    else:
      let res = a.bridge.evalStringSafe(rest)
      a.state.status = if res.len == 0: "→ (void)" else: "→ " & res
  of "reload":
    a.bridge.reload()
    a.state.status = "плагины перезагружены"
  of "ghost":
    a.ghost = not a.ghost
    a.state.status = if a.ghost: "ghost mode: ВКЛ" else: "ghost mode: ВЫКЛ"
  of "quit", "q":
    a.state.quit = true
  of "clear":
    a.state.messages = @[]
    a.state.status = "очищено"
  of "login":
    if rest.len == 0:
      a.state.status = ":login +79991234567 (номер в международном формате)"
    else:
      if a.client == nil or not a.netReady:
        await a.connectNet()
      if a.client != nil and a.netReady:
        await a.doSendCode(rest)
      elif a.netErr.len == 0:
        a.setStatus("нет соединения с DC — :reconnect")
  of "code":
    if a.loginStage != lgWaitCode:
      a.state.status = "код не запрашивался — сначала :login <телефон>"
    else:
      await a.doSignIn(rest)
  of "password":
    if a.loginStage != lgWaitPassword:
      a.state.status = "2FA сейчас не ожидается"
    elif rest.len == 0:
      a.state.status = ":password <текст>"
    else:
      await a.doCheckPassword(rest)
  of "dialogs":
    if a.client == nil or not a.netReady:
      a.state.status = "нет соединения с DC"
    elif not a.authed:
      a.state.status = "не авторизован: :login <телефон>"
    else:
      await a.loadDialogs()
  of "logout":
    deleteAuth()
    a.authed = false
    a.loginStage = lgNone
    a.loginPhone = ""
    a.loginHash = ""
    a.state.chats = @[]
    a.state.messages = @[]
    a.state.cursor = 0
    a.state.status = "сессия удалена; :login <телефон> для входа"
  of "status":
    let net = if a.netReady: "DC подключён" else: "нет соединения"
    let auth = if a.authed: "авторизован" else: "не авторизован"
    let stage = case a.loginStage
                of lgNone: ""
                of lgWaitCode: ", жду :code"
                of lgWaitPassword: ", жду :password"
    let api = if a.cfg.apiId > 0: "api_id ok" else: "api_id НЕ задан"
    a.state.status = net & "; " & auth & stage & "; " & api
  of "reconnect":
    a.closeSock()
    a.setStatus("переподключаюсь…")
    await a.connectNet()
  else:
    a.state.status = "неизвестная команда: " & name

# --- главный цикл ---

proc boot*(a: App) {.async.} =
  ## Вход в альтернативный экран, подключение к DC, настройка зон.
  a.term = enterRaw()
  a.term.refreshSize()
  a.state.status = "TuiGram — подключение к Telegram…"
  a.state.render(a.term)
  await a.connectNet()
  if not a.authed:
    # нет авторизации — показываем демо-данные, статус подключения сохраняем
    let netStatus = a.state.status
    a.state.seedDemo()
    a.state.status = netStatus & " | :help — хоткеи"
  a.callScheme("on-boot")
  a.state.render(a.term)

proc tick*(a: App) {.async.} =
  ## Один шаг: неблокирующий опрос клавиш, обработка, рендер.
  ## readKey(0) не блокирует цикл, поэтому asyncdispatch успевает
  ## обслуживать сокет между нажатиями (sleepAsync в run).
  let k = readKey(0)
  if k.kind == kNone:
    return
  case a.state.mode
  of mNormal: await a.handleNormal(k)
  of mChat: a.handleChat(k)
  of mInput: await a.handleInput(k)
  of mSearch: a.handleSearch(k)
  of mHelp: a.handleHelp(k)
  # хуки Scheme получают каждое нажатие
  let modeName = $a.state.mode
  let keyName = $k.kind
  let keyText = if k.kind == kChar: $k.ch else: k.raw
  a.callScheme("on-key", modeName, keyName, keyText)
  a.state.render(a.term)

proc shutdown*(a: App) =
  if a.client != nil and a.client.sock != nil:
    try: a.client.sock.close()
    except CatchableError: discard
  a.term.leaveRaw()
  a.state.status = "bye"

proc run*(a: App) {.async.} =
  while not a.state.quit:
    await a.tick()
    await sleepAsync(30)
