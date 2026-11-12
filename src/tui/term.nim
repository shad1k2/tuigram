## Терминальный слой: raw-режим, размер экрана, ANSI-примитивы, ввод с клавиатуры.
##
## Raw-режим настраиваем напрямую через termios (std/posix/termios) —
## внешний `stty` через execCmdEx получил бы пайп вместо терминала
## и настройки не применились бы. Размер — через ioctl TIOCGWINSZ.
##
## Ввод читается через `read(2)` на fd 0: в raw-режиме приходит по одному
## байту (или escape-последовательность для стрелок).

import std/[strformat, strutils, unicode]
import std/posix
import posix/termios

type
  WinSize = object
    rows: uint16
    cols: uint16
    xpixel: uint16
    ypixel: uint16

  Term* = object
    rows*: int
    cols*: int
    rawEnabled*: bool
    saved*: Termios       ## исходные настройки терминала (для restore)

  Key* = enum
    kNone, kChar, kUp, kDown, kLeft, kRight,
    kEnter, kBackspace, kEsc, kTab, kCtrlC, kCtrlD, kSpace, kUnknown

  KeyEvent* = object
    kind*: Key
    ch*: char            ## для kChar — сама буква
    raw*: string         ## исходная escape-последовательность (для отладки)

proc ioctl(fd: cint, request: culong, argp: ptr WinSize): cint {.
    importc: "ioctl", header: "<sys/ioctl.h>".}

const tiocgwinsz = 0x5413'u32

proc enterRaw*(): Term =
  ## Raw-режим: терминал отдаёт байты сразу, без эха и канонических строк.
  var tio: Termios
  if tcGetAttr(STDIN_FILENO.cint, addr tio) != 0:
    return                      ## не терминал (например, pipe) — работаем как есть
  result.saved = tio
  var raw = tio
  raw.c_lflag = raw.c_lflag and not (ECHO or ECHONL or ICANON or ISIG or IEXTEN)
  raw.c_iflag = raw.c_iflag and not (IXON or ICRNL or INLCR or BRKINT or ISTRIP)
  raw.c_oflag = raw.c_oflag and not OPOST
  raw.c_cflag = raw.c_cflag or CS8
  # VMIN/VTIME — ИНДЕКСЫ в c_cc, а значения — числа байт/десятых секунды.
  raw.c_cc[VMIN] = char(1)   ## минимум 1 байт
  raw.c_cc[VTIME] = char(0)  ## без таймаута — ждём бесконечно
  if tcSetAttr(STDIN_FILENO.cint, TCSANOW, addr raw) != 0:
    return
  result.rawEnabled = true
  # альтернативный экран + мышь выкл + курсор выкл
  stdout.write("\x1b[?1049h\x1b[?25l\x1b[?1000l\x1b[2J\x1b[H")
  flushFile(stdout)

proc leaveRaw*(t: var Term) =
  stdout.write("\x1b[?25h\x1b[?1049l")
  flushFile(stdout)
  if t.rawEnabled:
    discard tcSetAttr(STDIN_FILENO.cint, TCSANOW, addr t.saved)
    t.rawEnabled = false

proc size*(t: var Term): Term =
  var ws: WinSize
  if ioctl(1, tiocgwinsz, addr ws) == 0 and ws.cols > 0:
    t.rows = ws.rows.int
    t.cols = ws.cols.int
  else:
    t.rows = 24
    t.cols = 80
  result = t

proc refreshSize*(t: var Term) =
  t = t.size()

# --- ANSI helpers ---

proc clearScreen*() =
  stdout.write("\x1b[2J\x1b[H")
  flushFile(stdout)

proc moveTo*(row, col: int) =
  stdout.write(&"\x1b[{row + 1};{col + 1}H")

proc eraseLine*() =
  stdout.write("\x1b[2K")

proc setFg*(code: int) =
  stdout.write(&"\x1b[38;5;{code}m")

proc setBg*(code: int) =
  stdout.write(&"\x1b[48;5;{code}m")

proc reset*() =
  stdout.write("\x1b[0m")

proc bold*() =
  stdout.write("\x1b[1m")

proc inverse*() =
  stdout.write("\x1b[7m")

proc dim*() =
  stdout.write("\x1b[2m")

proc flush*() =
  flushFile(stdout)

proc writeAt*(row, col: int, text: string) =
  moveTo(row, col)
  eraseLine()
  stdout.write(text)

proc truncateTo*(s: string, width: int): string =
  ## Обрезает по символам (не по байтам) + многоточие.
  let runes = toRunes(s)
  if runes.len <= width:
    return s
  if width <= 1:
    return "…"
  result = $runes[0 ..< width - 1] & "…"

proc padTo*(s: string, width: int): string =
  let len = toRunes(s).len
  if len >= width: s
  else: s & repeat(' ', width - len)

proc displayWidth*(s: string): int =
  ## Ширина строки в терминальных колонках.
  toRunes(s).len

# --- ввод с клавиатуры ---

proc readByte(timeoutMs: int): int =
  ## Читает один байт с fd 0; -1, если данных нет (таймаут) или EOF.
  var fds: TFdSet
  FD_ZERO(fds)
  FD_SET(STDIN_FILENO.cint, fds)
  var tv = Timeval(tv_sec: Time(timeoutMs div 1000),
                   tv_usec: Suseconds((timeoutMs mod 1000) * 1000))
  if select(STDIN_FILENO.cint + 1, addr fds, nil, nil, addr tv) <= 0:
    return -1
  var b: char
  let n = posix.read(STDIN_FILENO.cint, addr b, 1)
  if n <= 0:
    return -1
  result = int(b.byte)

proc readKey*(timeoutMs: int = 200): KeyEvent =
  ## Читает одну клавишу. Escape-последовательности разбираются вручную:
  ## ESC [ A/B/C/D — стрелки.
  result.kind = kNone
  let b = readByte(timeoutMs)
  if b < 0:
    return
  if b == 27: # ESC
    let b1 = readByte(40)
    if b1 < 0:
      result.kind = kEsc
      return
    if b1 == ord('[') or b1 == ord('O'):
      let b2 = readByte(40)
      if b2 < 0:
        result.kind = kEsc
        return
      case int(b2)
      of ord('A'): result.kind = kUp
      of ord('B'): result.kind = kDown
      of ord('C'): result.kind = kRight
      of ord('D'): result.kind = kLeft
      else: result.kind = kUnknown
      return
    result.kind = kEsc
    result.raw = $b1.char
    return

  result.raw = $b.char
  case int(b)
  of ord('\r'), ord('\n'): result.kind = kEnter
  of 127, 8: result.kind = kBackspace
  of 9: result.kind = kTab
  of 3: result.kind = kCtrlC
  of 4: result.kind = kCtrlD
  of 32: result.kind = kSpace
  else:
    result.kind = kChar
    result.ch = b.char
