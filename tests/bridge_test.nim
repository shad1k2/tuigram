## Интеграционный тест моста: загрузка .scm, вызов хуков, разбор действий.
import ../src/scheme/bridge

var b: Bridge
doAssert b.init()

proc check(label: string, cond: bool) =
  if cond:
    echo "  ok  ", label
  else:
    echo "  FAIL ", label
    quit(1)

echo "bridge:"

# 1. bootstrap грузится
check("bootstrap.scm загружается",
      b.evalFile("src/scheme/bootstrap.scm"))
if b.lastError.len > 0:
  echo "    lastError: ", b.lastError

# 2. дефолтный хук on-boot молчит (пустой список действий)
let boot = b.callHook("on-boot")
check("дефолтный on-boot не падает", boot.len >= 0)
check("дефолтный on-boot без действий", parseActions(boot).len == 0)

# 3. несуществующий хук — не ошибка
let missing = b.callHook("no-such-hook")
check("несуществующий хук не роняет",
      missing.len == 0 or parseActions(missing).len == 0)

# 4. on-key с аргументами
let key = b.callHook("on-key", "normal", "kChar", "j")
check("on-key отвечает", key.len >= 0)

# 5. пользовательский скрипт даёт реальные действия
check("user.scm загружается", b.evalFile("scripts/user.scm"))
let bootUser = b.callHook("on-boot")
let userActions = parseActions(bootUser)
check("user.scm on-boot дал действие", userActions.len == 1)
if userActions.len == 1:
  check("это status", userActions[0].kind == akStatus)
  echo "    статус: ", userActions[0].arg

# 6. плагин переопределяет хук — и это видно
let plugin = """
(define (on-boot) '((status "из плагина") (ghost)))
"""
check("плагин выполнился", b.evalVoid(plugin))
let boot2 = b.callHook("on-boot")
let acts2 = parseActions(boot2)
check("переопределённый хук виден", acts2.len == 2)
if acts2.len == 2:
  check("первое действие из плагина", acts2[0].kind == akStatus and acts2[0].arg == "из плагина")
  check("второе действие — ghost", acts2[1].kind == akGhostToggle)

# 6. ошибка в плагине не роняет рантайм
check("плохой плагин ловится", not b.evalVoid("(undefined-proc 1)"))
check("рантайм жив после ошибки", b.evalString("(+ 2 2)") == "4")

# 7. eval произвольного выражения
check("eval работает", b.evalString("(* 6 7)") == "42")

# 8. parseActions разбирает вложенные формы
let nested = parseActions("""((message "1" "vasya" "привет") (focus 3))""")
check("вложенные действия разобраны", nested.len == 2)
if nested.len == 2:
  check("message с аргументами", nested[0].kind == akMessage and nested[0].args.len == 3)
  check("focus с индексом", nested[1].kind == akFocus and nested[1].arg == "3")

echo "готово"
