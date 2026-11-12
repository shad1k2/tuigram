## Минимальный парсер и сборщик S-выражений.
##
## Нужен для двух задач:
##   1. разрезать .scm-файл на top-level формы (Chicken выполняет только
##      первую форму за вызов);
##   2. разобрать ответ плагина вида `((status "привет мир") (chat-up))`.
##
## Квотирование (`'x`, `'()`) сохраняется: без него `(define (f) '())`
## превратился бы в `(define (f) ())` — это ошибка компиляции.

import std/[strutils]

type
  Sexp* = ref object
    atom*: string        ## если isList == false — символ или строка
    isString*: bool      ## строка (в кавычках) vs символ
    quoted*: bool        ## было закавычено: 'x
    items*: seq[Sexp]    ## если isList == true — элементы
    isList*: bool

  SexprError* = object of CatchableError

proc newAtom*(s: string, isString = false): Sexp =
  Sexp(atom: s, isString: isString)

proc newList*(items: seq[Sexp] = @[]): Sexp =
  Sexp(isList: true, items: items)

proc parseSexp*(src: string): seq[Sexp] =
  ## Разбирает строку в последовательность S-выражений.
  ## Пропускает комментарии `;` до конца строки.
  var i = 0
  let n = src.len

  proc skipSpace() =
    while i < n:
      if src[i] == ';':
        while i < n and src[i] != '\n': inc i
      elif src[i] in {' ', '\t', '\r', '\n'}:
        inc i
      else:
        break

  proc parseOne(): Sexp =
    skipSpace()
    if i >= n:
      raise newException(SexprError, "неожиданный конец входа")
    if src[i] == '(':
      inc i
      var items: seq[Sexp] = @[]
      while true:
        skipSpace()
        if i >= n:
          raise newException(SexprError, "незакрытая скобка")
        if src[i] == ')':
          inc i
          break
        items.add parseOne()
      return newList(items)
    if src[i] == '"':
      inc i
      var buf = ""
      while true:
        if i >= n:
          raise newException(SexprError, "незакрытая строка")
        if src[i] == '\\':
          inc i
          if i >= n:
            raise newException(SexprError, "незакрытая строка")
          case src[i]
          of 'n': buf.add '\n'
          of 't': buf.add '\t'
          of 'r': buf.add '\r'
          of '\\': buf.add '\\'
          of '"': buf.add '"'
          else:
            buf.add '\\'
            buf.add src[i]
          inc i
          continue
        if src[i] == '"':
          inc i
          break
        buf.add src[i]
        inc i
      return newAtom(buf, true)
    if src[i] == '\'':
      # закавыченная форма: помечаем, чтобы toCode восстановил кавычку
      inc i
      let inner = parseOne()
      inner.quoted = true
      return inner
    # атом
    let start = i
    while i < n and src[i] notin {' ', '\t', '\r', '\n', '(', ')', '"', ';', '\''}:
      inc i
    if i == start:
      let line = src[0 ..< start].count('\n') + 1
      raise newException(SexprError,
        "неожиданный символ: " & src[start] & " (позиция " & $start &
        ", строка " & $line & ")")
    return newAtom(src[start ..< i])

  while true:
    skipSpace()
    if i >= n: break
    result.add parseOne()

proc parseSexpOne*(src: string): Sexp =
  ## Разбирает ровно одно S-выражение (остальное игнорирует).
  let all = parseSexp(src)
  if all.len == 0:
    raise newException(SexprError, "пустой ввод")
  all[0]

proc toCode*(s: Sexp): string =
  ## Обратное преобразование в текст (для eval и отладки).
  if not s.isList:
    let body = if s.isString:
        "\"" & s.atom.replace("\\", "\\\\").replace("\"", "\\\"") & "\""
      else:
        s.atom
    return if s.quoted: "'" & body else: body
  var parts: seq[string] = @[]
  for it in s.items:
    parts.add it.toCode()
  let body = "(" & parts.join(" ") & ")"
  if s.quoted: "'" & body else: body

proc symbol*(s: Sexp): string =
  ## Имя символа (для списка-действия).
  if s.isList and s.items.len > 0:
    s.items[0].atom
  else:
    s.atom

proc argOf*(s: Sexp): string =
  ## Аргумент действия: первый непустой элемент после имени.
  if s.isList:
    for i in 1 ..< s.items.len:
      let it = s.items[i]
      if not it.isList and it.atom.len > 0:
        return it.atom
  ""

proc argsOf*(s: Sexp): seq[string] =
  ## Все аргументы действия (после имени).
  if s.isList:
    for i in 1 ..< s.items.len:
      let it = s.items[i]
      if not it.isList:
        result.add it.atom
