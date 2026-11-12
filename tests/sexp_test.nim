## Тесты парсера S-выражений: разбор ответов Scheme и файлов плагинов.
import ../src/scheme/sexp

var failed = 0

proc check(label: string, cond: bool) =
  if cond:
    echo "  ok  ", label
  else:
    echo "  FAIL ", label
    inc failed

echo "sexp:"

# 1. атомы
let one = parseSexp("(foo)")
check("один список", one.len == 1 and one[0].isList)
check("имя символа", one[0].symbol() == "foo")

# 2. строки
let s = parseSexp("""(status "привет мир")""")
check("строка разобрана", s[0].argsOf() == @["привет мир"])

# 3. экранирование
let esc = parseSexp("""(status "он сказал \"привет\"")""")
check("экранированные кавычки", esc[0].argsOf() == @["он сказал \"привет\""])

# 4. список действий
let acts = parseSexp("""((status "текст") (chat-up))""")
check("два действия", acts[0].items.len == 2)
check("первое — status", acts[0].items[0].symbol() == "status")
check("второе — chat-up", acts[0].items[1].symbol() == "chat-up")

# 5. вложенные аргументы
let msg = parseSexp("""((message "1" "vasya" "привет"))""")
check("message с тремя аргументами", msg[0].items[0].argsOf().len == 3)

# 6. комментарии игнорируются
let cm = parseSexp("; это комментарий\n(foo) ; и тут\n(bar)")
check("комментарии пропущены", cm.len == 2)
check("первая форма после комментария", cm[0].symbol() == "foo")

# 7. квотирование сохраняется
let q = parseSexp("""'()""")
check("кавыченный пустой список", q.len == 1 and q[0].isList and q[0].quoted)
check("toCode восстанавливает кавычку", q[0].toCode() == "'()")

# 8. round-trip: код → parse → toCode → parse
let src = """(define (f x) (list 'a "b" '()))"""
let rt = parseSexp(src)
check("round-trip формы совпадает", rt[0].toCode() == src)

# 9. несколько форм в файле
let multi = parseSexp("(a)\n(b)\n(c)")
check("три формы", multi.len == 3)

# 10. пустой ввод
check("пустой ввод -> пусто", parseSexp("").len == 0)
check("только комментарий -> пусто", parseSexp("; hello\n").len == 0)

# 11. ошибка на незакрытой скобке
try:
  discard parseSexp("(foo")
  check("незакрытая скобка -> ошибка", false)
except CatchableError:
  check("незакрытая скобка -> ошибка", true)

if failed > 0:
  echo "провалено: ", failed
  quit(1)
echo "готово"
