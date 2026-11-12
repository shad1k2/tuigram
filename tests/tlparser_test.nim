## Тесты TL-парсера: секции типов/функций, CRC, аргументы.
import std/options
import std/tables
import ../src/mtproto/schema/tlparser

var failed = 0

proc check(label: string, cond: bool) =
  if cond:
    echo "  ok  ", label
  else:
    echo "  FAIL ", label
    inc failed

echo "tlparser:"

# Реальный порядок секций в TL-схеме: сначала типы, потом
# ---functions--- (RPC-методы), потом снова ---types---.
let schemaText = """
// LAYER 145
boolFalse#bc799737 = Bool;
true#997275b5 = Bool;
vector#1cb5c415 {t:Type} # [ t ] = Vector t;
userEmpty#d91bc548 = User;
---functions---
messages.sendMessage#b1d68620 peer:InputPeer message:string random_id:long = Updates;
help.getConfig#a7b1e29c = Config;
---types---
messageEmpty#90a6ca84 = Message;
"""

let s = parseSchema(schemaText)
check("layer распарсен", s.layer == some(145))
check("конструкторов 7", s.constructors.len == 7)
check("функций 2", s.functions.len == 2)
check("функции по имени", s.functions.contains("messages.sendMessage"))
check("функции help.getConfig", s.functions.contains("help.getConfig"))

# секции
let sendMsg = s.get("messages.sendMessage")
check("сообщение найдено", sendMsg.isSome)
if sendMsg.isSome:
  check("это функция", sendMsg.get.section == tsFunctions)
  check("аргументов 3", sendMsg.get.args.len == 3)
  check("имя первого аргумента", sendMsg.get.args[0].name == "peer")
  check("тип первого аргумента", sendMsg.get.args[0].typ == "InputPeer")

let userEmpty = s.get("userEmpty")
check("тип найден", userEmpty.isSome)
if userEmpty.isSome:
  check("это тип (не функция)", userEmpty.get.section == tsTypes)

# конструктор без аргументов
let bf = s.get("boolFalse")
if bf.isSome:
  check("без аргументов", bf.get.args.len == 0)
  check("resultType разобран", bf.get.resultType == "Bool")

# CRC -> имя
check("byId содержит crc", s.byId.len == 7)
check("поиск по crc работает",
      s.byId.getOrDefault(0xbc799737'u32) == "boolFalse")

if failed > 0:
  echo "провалено: ", failed
  quit(1)
echo "готово"
