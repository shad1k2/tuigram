## Рендер TuiGram: три зоны (список чатов, окно сообщений, ввод).
##
## Рисуем всегда полный экран: сначала стираем, потом выводим строки —
## так дешевле, чем точечно обновлять, и проще не ловить «шлейфы».

import std/[strformat]
import ./term
import ./model

const
  colorAccent* = 39      ## бирюзовый
  colorDim* = 244        ## серый
  colorWarn* = 208        ## оранжевый
  colorOk* = 114         ## зелёный
  colorChat* = 147       ## сиреневый
  colorSel* = 24         ## тёмно-синий (фон выделения)

proc writeStr(row, col: int, text: string) =
  stdout.write(text)

proc drawChatList*(s: AppState, t: Term, width: int, height: int) =
  ## Левая колонка: список чатов.
  writeStr(0, 0, " Чаты")
  setFg(colorDim)
  stdout.write(&" ({s.visibleChats().len})")
  reset()
  stdout.write("\r\n")

  var row = 1
  let chats = s.visibleChats()
  for i, c in chats:
    if row >= height - 1:
      break
    let selected = s.query.len == 0 and i == s.cursor
    if selected:
      setBg(colorSel)
      setFg(232)
    else:
      if c.unread > 0:
        setFg(colorAccent)
      elif c.online:
        setFg(colorOk)
      else:
        setFg(colorDim)

    var marker = "  "
    if c.pinned: marker = " *"
    elif c.online: marker = " o"
    var title = truncateTo(c.title, width - 8)
    stdout.write(marker & " " & padTo(title, width - 8))
    if c.unread > 0:
      setFg(colorWarn)
      stdout.write(&" {c.unread}")
    reset()
    stdout.write("\r\n")
    inc row

proc drawMessages*(s: AppState, t: Term, left: int, width: int, height: int) =
  ## Правая часть: переписка выбранного чата.
  let chat = s.currentChat
  stdout.write(&"\x1b[{1};{left + 1}H")
  if chat == nil:
    setFg(colorDim)
    stdout.write(" нет выбранного чата")
    reset()
    return

  stdout.write(" " & truncateTo(chat.title, width - 2))
  if chat.online:
    setFg(colorOk)
    stdout.write(" • online")
  reset()
  stdout.write("\r\n")

  let msgs = s.chatMessages(chat.id)
  let bodyHeight = height - 3   ## заголовок, ввод, статус
  let start = max(0, msgs.len - bodyHeight - s.scroll)

  var row = 1
  for i in start ..< msgs.len:
    if row >= height - 2:
      break
    let m = msgs[i]
    stdout.write(&"\x1b[{row + 1};{left + 1}H")
    if m.mine:
      setFg(colorAccent)
      stdout.write("  → ")
    else:
      setFg(colorChat)
      stdout.write(truncateTo(m.sender, 12) & ": ")
    reset()
    setFg(if m.mine: 252 else: 253)
    stdout.write(truncateTo(m.text, width - 16))
    reset()
    inc row

  if msgs.len == 0:
    stdout.write(&"\x1b[3;{left + 1}H")
    setFg(colorDim)
    stdout.write(" (пока нет сообщений)")
    reset()

proc drawInput*(s: AppState, t: Term, left: int, width: int) =
  ## Нижняя строка ввода.
  let row = t.rows - 2
  stdout.write(&"\x1b[{row};{left + 1}H")
  eraseLine()
  if s.mode == mInput:
    setFg(colorOk)
    stdout.write(" ▸ ")
    reset()
    stdout.write(s.input)
    # курсор в конце ввода
    stdout.write(&"\x1b[{row};{left + 5 + s.input.len}H\x1b[?25h")
  else:
    setFg(colorDim)
    stdout.write(" " & truncateTo(s.status, width - 2))
    reset()

proc drawStatus*(s: AppState, t: Term) =
  ## Нижняя полоса: режим + подсказка по клавишам.
  let row = t.rows - 1
  stdout.write(&"\x1b[{row};1H")
  eraseLine()
  setBg(236)
  setFg(colorDim)
  var modeName =
    case s.mode
    of mNormal: "NORMAL"
    of mChat: "CHAT"
    of mInput: "INPUT"
    of mSearch: "SEARCH"
    of mHelp: "HELP"
  stdout.write(" " & modeName & " ")
  reset()
  setBg(236)
  setFg(250)
  let hint =
    case s.mode
    of mNormal: "j/k — чаты   Enter — открыть   i — ввод   : — команда   ? — помощь   q — выход"
    of mChat: "i — ввод   Esc — назад   q — выход"
    of mInput: "Enter — отправить   Esc — отмена"
    of mSearch: "Esc — отмена"
    of mHelp: "любая клавиша — назад"
  stdout.write(truncateTo(hint, t.cols - 12))
  reset()
  setBg(236)
  setFg(colorDim)
  stdout.write(" v0.1 ")
  reset()

proc drawHelp*(s: AppState, t: Term) =
  ## Экран справки по хоткеям.
  clearScreen()
  let lines = @[
    ("TuiGram — хоткеи", ""),
    ("", ""),
    ("j / k", "следующий / предыдущий чат"),
    ("Enter", "открыть чат (в NORMAL) или отправить (в INPUT)"),
    ("i", "режим ввода сообщения"),
    ("/", "поиск по чатам"),
    (":", "командная строка (:help, :scheme, :reload)"),
    ("?", "эта справка"),
    ("Esc", "назад / отмена"),
    ("q", "выход"),
    ("", ""),
    ("Сеть:", ""),
    (":login <тел>", "запросить код (+79991234567)"),
    (":code <цифры>", "войти по коду из SMS/приложения"),
    (":password <т>", "облачный пароль, если включён 2FA"),
    (":dialogs", "обновить список диалогов"),
    (":status", "состояние подключения и авторизации"),
    (":reconnect", "переподключиться к DC"),
    (":logout", "удалить сохранённую сессию"),
    ("", ""),
    ("Плагины Scheme:", "scripts/user.scm, далее plugins/*.scm"),
    ("Хуки:", "on-boot, on-key, on-message, on-command"),
  ]
  var row = 1
  for (k, v) in lines:
    if row > t.rows - 2:
      break
    stdout.write(&"\x1b[{row};3H")
    setFg(if k.len > 0 and v.len > 0: colorAccent else: colorDim)
    stdout.write(padTo(k, 14))
    reset()
    setFg(252)
    stdout.write(v)
    reset()
    inc row

proc render*(s: AppState, t: Term) =
  ## Полная перерисовка экрана.
  if s.mode == mHelp:
    drawHelp(s, t)
    flush()
    return

  clearScreen()
  let leftWidth = min(30, max(18, t.cols div 3))
  drawChatList(s, t, leftWidth, t.rows)
  drawMessages(s, t, leftWidth, t.cols - leftWidth, t.rows)
  drawInput(s, t, leftWidth, t.cols - leftWidth)
  drawStatus(s, t)
  flush()
