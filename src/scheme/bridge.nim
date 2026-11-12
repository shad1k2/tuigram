## Мост Nim ↔ Chicken Scheme.
##
## Chicken встроен в бинарник (libchicken), поэтому:
##   * краш в плагине не уронит клиент (ошибку ловим через CHICKEN_get_error_message)
##   * hot-reload: файл перечитывается и пере-eval'ится на :reload
##   * латентность — прямой вызов, без IPC
##
## Протокол:
##   Nim → Scheme:  (tuigram-call "on-key" "normal" "kChar" "j")
##   Scheme → Nim:  список действий S-выражением:
##                   ((status "текст") (chat-up) (send "привет"))
##
## Схема живёт в `src/scheme/bootstrap.scm`, плагины — в `scripts/` и `plugins/`.
##
## Особенности Chicken 5 (учтены здесь):
##   * `CHICKEN_eval_string` выполняет ТОЛЬКО первое top-level выражение —
##     поэтому файл плагина режется на формы и грузится по одной;
##   * печать пустого списка `()` падает ("illegal non-atomic object"),
##     поэтому ответ хука всегда заворачивается в список: (list <actions>);
##   * `import` в этой сборке бесполезен (модуль chicken.base пустой) —
##     используется только core R5RS.

import std/[strutils, os, algorithm]
import ./sexp

{.passL: "-lchicken".}

type
  SchemeError* = object of CatchableError

  ActionKind* = enum
    akNone, akStatus, akChatUp, akChatDown, akSend, akQuit,
    akGhostToggle, akReload, akSetMode, akMessage, akFocus

  Action* = object
    kind*: ActionKind
    arg*: string
    args*: seq[string]

  Bridge* = object
    initialized*: bool
    loadedFiles*: seq[string]
    lastError*: string

const
  chickenHeap = 0        ## 0 = дефолтный размер
  chickenStack = 0
  chickenSymbols = 0
  maxResultLen = 65536
  maxErrorLen = 4096

# --- C API libchicken ---

proc CHICKEN_initialize(heap, stack, symbols: cint, toplevel: pointer): cint
    {.importc, cdecl.}
proc CHICKEN_run(toplevel: pointer): clong {.importc, cdecl.}
proc CHICKEN_eval_string(str: cstring, result: ptr clong): cint
    {.importc, cdecl.}
proc CHICKEN_eval_string_to_string(str: cstring, result: cstring,
                                   size: cint): cint {.importc, cdecl.}
proc CHICKEN_get_error_message(buf: cstring, size: cint) {.importc, cdecl.}
proc C_default_5fstub_toplevel() {.importc, cdecl.}

proc cut(s: string): string =
  ## C-буферы не NUL-терминированы в Nim — режем по первому NUL.
  let z = s.find('\0')
  if z >= 0: s[0 ..< z] else: s

proc schemeError(b: Bridge): string =
  ## Текст последней ошибки Scheme.
  var buf = newString(maxErrorLen)
  CHICKEN_get_error_message(buf.cstring, maxErrorLen.cint)
  let msg = cut(buf).strip()
  if msg.len == 0: "unknown scheme error"
  else: msg

proc init*(b: var Bridge): bool =
  ## Поднимает Scheme-рантайм внутри процесса.
  if b.initialized:
    return true
  let rc = CHICKEN_initialize(chickenHeap.cint, chickenStack.cint,
                               chickenSymbols.cint,
                               cast[pointer](C_default_5fstub_toplevel))
  if rc == 0:
    b.lastError = "CHICKEN_initialize не удался"
    return false
  discard CHICKEN_run(nil)
  b.initialized = true
  true

proc shutdown*(b: var Bridge) =
  ## Рантайм живёт до конца процесса — освобождать нечего.
  b.initialized = false
  b.loadedFiles = @[]

proc evalVoid*(b: var Bridge, code: string): bool =
  ## Вычисляет выражение, значение не интересует (загрузка файлов).
  ## false — если вычисление не удалось.
  if not b.initialized:
    b.lastError = "scheme runtime не инициализирован"
    return false
  var value: clong
  let rc = CHICKEN_eval_string(code.cstring, addr value)
  if rc == 0:
    b.lastError = b.schemeError()
    return false
  true

proc evalString*(b: var Bridge, code: string): string =
  ## Вычисляет Scheme-выражение, возвращает его значение строкой.
  ## Бросает SchemeError, если выражение не вычислилось.
  if not b.initialized:
    raise newException(SchemeError, "scheme runtime не инициализирован")
  var buf = newString(maxResultLen)
  let rc = CHICKEN_eval_string_to_string(code.cstring, buf.cstring,
                                         maxResultLen.cint)
  if rc == 0:
    let err = b.schemeError()
    b.lastError = err
    raise newException(SchemeError, err)
  result = cut(buf).strip()

proc evalStringSafe*(b: var Bridge, code: string): string =
  ## То же, но без исключения: при ошибке вернёт "".
  try:
    result = b.evalString(code)
  except CatchableError:
    result = ""

# --- загрузка файлов ---

proc evalFile*(b: var Bridge, path: string): bool =
  ## Загружает .scm: файл режется на top-level формы, каждая
  ## вычисляется отдельно (CHICKEN_eval_string берёт только первую форму).
  if not b.initialized:
    b.lastError = "scheme runtime не инициализирован"
    return false
  if not fileExists(path):
    b.lastError = path & ": файл не найден"
    return false
  var code: string
  try:
    code = readFile(path)
  except CatchableError as e:
    b.lastError = path & ": " & e.msg
    return false

  var forms: seq[Sexp]
  try:
    forms = parseSexp(code)
  except CatchableError as e:
    b.lastError = path & ": разбор не удался: " & e.msg
    return false

  for f in forms:
    if not b.evalVoid(f.toCode()):
      b.lastError = path & ": " & b.lastError
      return false
  b.loadedFiles.add path
  true

proc loadPluginDir*(b: var Bridge, dir: string) =
  ## Подгружает все *.scm из каталога (по алфавиту).
  if not dirExists(dir): return
  var files: seq[string] = @[]
  for f in walkFiles(dir & "/*.scm"):
    files.add f
  files.sort()
  for f in files:
    discard b.evalFile(f)

proc reload*(b: var Bridge) =
  ## Перечитывает все ранее загруженные файлы (hot-reload).
  let files = b.loadedFiles
  b.loadedFiles = @[]
  for f in files:
    discard b.evalFile(f)

# --- вызов хуков ---

proc quoteScheme(s: string): string =
  ## Экранирует строку для вставки в Scheme-литерал.
  result = "\"" & s.replace("\\", "\\\\").replace("\"", "\\\"") & "\""

proc callHook*(b: var Bridge, hook: string, args: varargs[string]): string =
  ## Вызывает Scheme-функцию хука и возвращает список действий.
  ## Пустой список в Chicken напечатать нельзя ("illegal non-atomic object"),
  ## поэтому схема отдаёт либо список действий, либо кавыченный '().
  var quoted = ""
  for a in args:
    quoted.add " " & quoteScheme(a)
  let expr = "(tuigram-call " & quoteScheme(hook) & quoted & ")"
  try:
    result = b.evalStringSafe(expr)
  except CatchableError:
    result = ""

# ---------------- разбор S-выражений в действия ----------------

proc actionKindOf(name: string): ActionKind =
  case name.toLowerAscii
  of "status": akStatus
  of "chat-up": akChatUp
  of "chat-down": akChatDown
  of "send": akSend
  of "quit": akQuit
  of "ghost": akGhostToggle
  of "reload": akReload
  of "mode": akSetMode
  of "message": akMessage
  of "focus": akFocus
  else: akNone

proc parseActions*(s: string): seq[Action] =
  ## Разбирает ответ хука — список действий вида
  ## `((status "текст") (chat-up))` — в seq[Action].
  ## Пустая/невалидная строка — пустой список (не ошибка).
  if s.len == 0:
    return
  var top: seq[Sexp]
  try:
    top = parseSexp(s)
  except CatchableError:
    return
  if top.len == 0:
    return
  # ответ — один список действий: ((status "текст") (chat-up))
  let actions = if top.len == 1 and top[0].isList: top[0].items else: top

  for item in actions:
    if not item.isList:
      continue
    let kind = actionKindOf(item.symbol())
    if kind == akNone:
      continue
    var args = item.argsOf()
    result.add Action(kind: kind,
                      arg: if args.len > 0: args[0] else: "",
                      args: args)

when isMainModule:
  var b: Bridge
  doAssert b.init()
  echo "eval: ", b.evalString("(+ 1 2)")
  let acts = parseActions("((status \"привет мир\") (chat-up))")
  doAssert acts.len == 2
  doAssert acts[0].kind == akStatus and acts[0].arg == "привет мир"
  doAssert acts[1].kind == akChatUp
  doAssert parseActions("()").len == 0
  doAssert parseActions("").len == 0
  echo "bridge ok"
