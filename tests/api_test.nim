## Тесты API-слоя: построение вызовов по схеме и разбор ответов.
import std/[tables]
import ../src/mtproto/api
import ../src/mtproto/schema/loader
import ../src/mtproto/schema/serial

var failed = 0

proc check(label: string, cond: bool) =
  if cond:
    echo "  ok  ", label
  else:
    echo "  FAIL ", label
    inc failed

echo "api:"

let schema = loadSchema("src/mtproto/schema/api.tl",
                        "src/mtproto/schema/mtproto.tl")

# 1) схема загрузилась
check("схема непустая", schema.constructors.len > 2000)
check("есть auth.sendCode", schema.constructors.hasKey("auth.sendCode"))
check("есть messages.sendMessage", schema.constructors.hasKey("messages.sendMessage"))
check("есть rpc_result (сервисный слой)", schema.constructors.hasKey("rpc_result"))
check("есть msg_container", schema.constructors.hasKey("msg_container"))

# 2) вызов auth.sendCode(phone_number, api_id, api_hash, settings)
var settings = newTable[string, TlValue]()
settings["allow_flashcall"] = newBool(true)
let call1 = schema.buildCall("auth.sendCode", [
  (value: newStr("+79999999999")),
  (value: newInt(12345)),
  (value: newStr("0123456789abcdef0123456789abcdef")),
  (value: newObject(settings)),
])
check("вызов собран", call1.len > 10)
var r: TlReader
r.buf = call1
let ctorId = r.readConstructor()
check("имя метода в схеме", schema.byId.getOrDefault(ctorId) == "auth.sendCode")
# далее: phone_number, api_id, api_hash, settings
check("phone_number записан", r.readString() == "+79999999999")
check("api_id записан", r.readInt() == 12345)
check("api_hash записан", r.readString() == "0123456789abcdef0123456789abcdef")
# settings: конструктор codeSettings + flags + (flashcall)
let settingsCtor = r.readConstructor()
check("settings — codeSettings", schema.byId.getOrDefault(settingsCtor) == "codeSettings")
let settingsFlags = r.readInt()
check("флаг allow_flashcall установлен", (settingsFlags and 1) != 0)

# 3) разбор ответа: rpc_result с vector'ом объектов
var w2: TlWriter
w2.writeConstructor 0xf35c6d01'u32   # rpc_result
w2.writeConstructor 0x1cb5c415'u32   # vector
w2.writeInt 1
w2.writeConstructor 0xcbd62cde'u32   # chat
w2.writeInt 0          # flags
w2.writeString "Мой чат"
w2.writeInt 3
let parsed = schema.parseResponse(w2.buf)
check("ответ разобран как объект", parsed.kind == tlObject)
check("в ответе есть поля", parsed.fields.len > 0)

# 4) разбор с вектором по схеме: config
check("в схеме есть config", schema.constructors.hasKey("config"))

# 5) fieldInt / fieldBool / fieldVec работают
var tbl = newTable[string, TlValue]()
tbl["a"] = newInt(42)
tbl["b"] = newBool(true)
tbl["c"] = newVector(@[newInt(1), newInt(2)])
let o = newObject(tbl)
check("fieldInt", o.fieldInt("a") == 42)
check("fieldBool", o.fieldBool("b"))
check("fieldVec", o.fieldVec("c").len == 2)
check("отсутствующее поле -> default", o.fieldInt("nope", 7) == 7)

# 6) неизвестный метод — понятная ошибка
try:
  discard schema.buildCall("no.suchMethod", [])
  check("неизвестный метод -> ошибка", false)
except ValueError:
  check("неизвестный метод -> ошибка", true)

# 7) вектор пишется и читается по схеме
let vec = newVector(@[newStr("a"), newStr("b")])
var w3: TlWriter
w3.writeTyped(schema, "Vector<string>", vec)
var r3: TlReader
r3.buf = w3.buf
# конструктор vector (0x1cb5c415) + count + элементы
check("записан конструктор vector", r3.readConstructor() == 0x1cb5c415'u32)
check("записан размер вектора", r3.readInt() == 2)
check("элементы на месте", r3.readString() == "a")
check("второй элемент на месте", r3.readString() == "b")

if failed > 0:
  echo "провалено: ", failed
  quit(1)
echo "готово"
