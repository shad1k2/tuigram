## Терминальный интерфейс TuiGram.
##
## Три зоны (чаты / сообщения / ввод), режимы (normal / chat / input /
## search / help), командная строка `:cmd` и мост к Scheme-плагинам.

import std/[strutils]
import ./term
import ./view
import ./model
import ../scheme/bridge

type
  App* = ref object
    state*: AppState
    term*: Term
    bridge*: Bridge
    ghost*: bool

proc runCommand(a: App, cmd: string)

proc current*(a: App): AppState {.inline.} = a.state

proc newApp*(): App =
  new result
  result.state = AppState(mode: mNormal)
  result.ghost = false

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
    # Без живого MTProto-коннекта просто добавляем сообщение локально.
    let chat = a.state.currentChat
    if chat != nil and act.arg.len > 0:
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

proc handleNormal(a: App, k: KeyEvent) =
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
      a.state.setMode(mChat)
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

proc handleInput(a: App, k: KeyEvent) =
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
      a.runCommand(text[1 .. ^1].strip())
    elif text.len > 0:
      let chat = a.state.currentChat
      if chat != nil:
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

proc runCommand(a: App, cmd: string) =
  ## Выполняет команду `:cmd`. Команды:
  ##   help        — справка
  ##   scheme EXPR — вычислить Scheme-выражение
  ##   reload      — перечитать плагины
  ##   ghost       — переключить ghost mode
  ##   quit        — выход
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
  else:
    a.state.status = "неизвестная команда: " & name

# --- главный цикл ---

proc boot*(a: App) =
  ## Вход в альтернативный экран, настройка зон.
  a.term = enterRaw()
  a.term.refreshSize()
  a.state.seedDemo()
  a.state.status = "TuiGram — :help для хоткеев, q для выхода"
  a.callScheme("on-boot")
  a.state.render(a.term)

proc tick*(a: App) =
  ## Один шаг: опрос клавиш, обработка, рендер.
  let k = readKey(120)
  if k.kind == kNone:
    return
  case a.state.mode
  of mNormal: a.handleNormal(k)
  of mChat: a.handleChat(k)
  of mInput: a.handleInput(k)
  of mSearch: a.handleSearch(k)
  of mHelp: a.handleHelp(k)
  # хуки Scheme получают каждое нажатие
  let modeName = $a.state.mode
  let keyName = $k.kind
  let keyText = if k.kind == kChar: $k.ch else: k.raw
  a.callScheme("on-key", modeName, keyName, keyText)
  a.state.render(a.term)

proc shutdown*(a: App) =
  a.term.leaveRaw()
  a.state.status = "bye"

proc run*(a: App) =
  while not a.state.quit:
    a.tick()
