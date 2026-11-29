## Построение TL-вызовов по схеме api.tl и разбор ответов.
##
## Схема лежит в src/mtproto/schema/api.tl (качать: make schema).
## Типы генерировать не нужно: запросы строятся по описанию метода
## из схемы, а ответы разбираются в общий вид (TlValue) — этого хватает TUI.
##
## Поддерживается полный синтаксис аргументов TL:
##   flags:#                    — битовая маска
##   name:flags.N?type          — условный аргумент (ставит бит N)
##   name:type                  — обязательный
##   Vector<type>               — вектор
##
## Формат значений:
##   TlValue: kind + значение (int/long/string/bytes/bool/double/object/vector).

import std/[strutils, tables, options]
import schema/tlparser
import schema/serial

type
  TlKind* = enum
    tlInt, tlLong, tlString, tlBytes, tlBool, tlDouble, tlObject, tlVector,
    tlNothing

  TlValue* = ref object
    kind*: TlKind
    intVal*: int64
    strVal*: string
    boolVal*: bool
    dblVal*: float64
    fields*: TableRef[string, TlValue]  ## для tlObject
    vec*: seq[TlValue]                  ## для tlVector
    ctorName*: string                   ## конкретный конструктор tlObject

  TlArg* = tuple[value: TlValue]

const
  cVector* = 0x1cb5c415'u32
  cBoolFalse* = 0xbc799737'u32
  cBoolTrue* = 0x997275b5'u32

proc newInt*(v: int64): TlValue = TlValue(kind: tlInt, intVal: v)
proc newLong*(v: int64): TlValue = TlValue(kind: tlLong, intVal: v)
proc newStr*(v: string): TlValue = TlValue(kind: tlString, strVal: v)
proc newBytes*(v: string): TlValue = TlValue(kind: tlBytes, strVal: v)
proc newBool*(v: bool): TlValue = TlValue(kind: tlBool, boolVal: v)
proc newDouble*(v: float64): TlValue = TlValue(kind: tlDouble, dblVal: v)
proc newObject*(f: TableRef[string, TlValue]): TlValue =
  TlValue(kind: tlObject, fields: f)
proc newCtor*(name: string, f: TableRef[string, TlValue]): TlValue =
  ## Объект с явно указанным конструктором (важно, когда у типа
  ## несколько конструкторов: InputPeer, InputUser, ...).
  TlValue(kind: tlObject, ctorName: name, fields: f)
proc newVector*(v: seq[TlValue]): TlValue = TlValue(kind: tlVector, vec: v)
proc newNothing*(): TlValue = TlValue(kind: tlNothing)

proc `$`*(v: TlValue): string =
  ## Читаемое представление (для отладки и логов).
  if v == nil: return "nil"
  case v.kind
  of tlInt: return $v.intVal
  of tlLong: return $v.intVal
  of tlBool: return (if v.boolVal: "true" else: "false")
  of tlDouble: return $v.dblVal
  of tlString, tlBytes: return "\"" & v.strVal & "\""
  of tlNothing: return "()"
  of tlObject:
    var parts: seq[string] = @[]
    for k, val in v.fields:
      parts.add k & ":" & $val
    return "{" & parts.join(", ") & "}"
  of tlVector:
    var parts: seq[string] = @[]
    for e in v.vec: parts.add $e
    return "[" & parts.join(", ") & "]"

proc field*(v: TlValue, name: string): TlValue =
  ## Значение поля объекта (nil, если нет).
  if v == nil or v.kind != tlObject: return nil
  if v.fields.hasKey(name): v.fields[name] else: nil

proc fieldStr*(v: TlValue, name: string, default = ""): string =
  let f = v.field(name)
  if f == nil: return default
  case f.kind
  of tlString, tlBytes: f.strVal
  of tlInt, tlLong: $f.intVal
  of tlBool: (if f.boolVal: "true" else: "false")
  of tlDouble: $f.dblVal
  else: default

proc fieldInt*(v: TlValue, name: string, default: int64 = 0): int64 =
  let f = v.field(name)
  if f == nil: return default
  case f.kind
  of tlInt, tlLong: f.intVal
  of tlBool: (if f.boolVal: 1 else: 0)
  of tlDouble: f.dblVal.int64
  else: default

proc fieldBool*(v: TlValue, name: string, default = false): bool =
  let f = v.field(name)
  if f == nil: return default
  case f.kind
  of tlBool: f.boolVal
  of tlInt, tlLong: f.intVal != 0
  else: default

proc fieldVec*(v: TlValue, name: string): seq[TlValue] =
  let f = v.field(name)
  if f == nil or f.kind != tlVector: return @[]
  f.vec

# ---------------- построение запросов по схеме ----------------

proc parseFlagBit(typ: string): int =
  ## Из "flags.3?true" / "flags2.1?true" достаём номер бита.
  let start = typ.find('.')
  let q = typ.find('?')
  if start < 0 or q < 0: return -1
  try:
    result = parseInt(typ[start + 1 ..< q])
  except ValueError:
    result = -1

proc flagGroup(typ: string): string =
  ## "flags.1?string" -> "flags"; "flags2.3?true" -> "flags2".
  let dot = typ.find('.')
  if dot < 0: "" else: typ[0 ..< dot]

proc computeFlags(c: TlConstructor, vals: TableRef[string, TlValue],
                  group: string): int32 =
  ## Битовая маска для группы flags/flags2 по переданным полям.
  for a in c.args:
    if a.typ.startsWith("flags") and flagGroup(a.typ) == group and
       vals != nil and vals.hasKey(a.name):
      let bit = parseFlagBit(a.typ)
      if bit >= 0:
        result = result or (1'i32 shl bit)

proc writeValue*(w: var TlWriter, v: TlValue) =
  ## Записывает «простое» значение в TL-формате.
  case v.kind
  of tlInt: w.writeInt v.intVal.int32
  of tlLong: w.writeLong v.intVal
  of tlBool: w.writeConstructor (if v.boolVal: cBoolTrue else: cBoolFalse)
  of tlDouble:
    var raw: array[8, byte]
    copyMem(addr raw[0], unsafeAddr v.dblVal, 8)
    w.writeBytes raw
  of tlString: w.writeString v.strVal
  of tlBytes: w.writeString v.strVal
  of tlNothing: discard
  of tlObject, tlVector:
    raise newException(ValueError, "вложенные значения нужно писать по схеме")

proc findConstructor*(schema: TlSchema, typeName: string): Option[TlConstructor] =
  ## Ищет конструктор по имени типа: сначала по имени конструктора
  ## ("codeSettings"), затем по имени типа результата ("CodeSettings").
  let direct = schema.get(typeName)
  if direct.isSome:
    return direct
  for name, c in schema.constructors:
    if c.resultType == typeName:
      return some(c)
  none(TlConstructor)

proc boolIsBare(typ: string): bool =
  ## `flags.N?true` — бит без значения (ничего не пишется/не читается).
  typ.endsWith("?true")

proc flagBase(typ: string): string =
  ## "flags.1?string" -> "string"; "flags.0?true" -> "true".
  let q = typ.find('?')
  if q < 0: "" else: typ[q + 1 .. ^1]

proc writeTyped*(w: var TlWriter, schema: TlSchema, typeName: string,
                 v: TlValue) =
  ## Записывает значение с учётом объявленного типа (схема нужна для
  ## вложенных конструкторов и векторов).
  if v == nil:
    raise newException(ValueError, "значение для типа " & typeName & " не задано")
  # скалярные типы — без конструктора
  if typeName == "int" or typeName == "int?" or typeName == "Integer":
    w.writeInt v.intVal.int32
    return
  if typeName == "long" or typeName == "long?" or typeName == "Long":
    w.writeLong v.intVal
    return
  if typeName == "bool" or typeName == "Bool":
    w.writeConstructor (if v.boolVal: cBoolTrue else: cBoolFalse)
    return
  if typeName == "double" or typeName == "Double":
    var raw: array[8, byte]
    copyMem(addr raw[0], unsafeAddr v.dblVal, 8)
    w.writeBytes raw
    return
  if typeName == "string" or typeName == "string?" or typeName == "String":
    w.writeString v.strVal
    return
  if typeName == "bytes" or typeName == "Bytes":
    w.writeString v.strVal
    return
  if typeName == "true":
    # голый true: значения в потоке нет
    return
  # Vector<T>
  if typeName.startsWith("Vector<") and typeName.endsWith(">"):
    let inner = typeName[7 ..< typeName.len - 1]
    if v.kind != tlVector:
      raise newException(ValueError, "ожидался вектор для " & typeName)
    w.writeConstructor cVector
    w.writeInt v.vec.len.int32
    for e in v.vec:
      w.writeTyped(schema, inner, e)
    return
  # конструктор (объект)
  var c: TlConstructor
  if v.ctorName.len > 0:
    let named = schema.get(v.ctorName)
    if named.isNone:
      raise newException(ValueError, "конструктор не найден в схеме: " & v.ctorName)
    c = named.get
  else:
    let ctor = findConstructor(schema, typeName)
    if ctor.isNone:
      raise newException(ValueError, "тип не найден в схеме: " & typeName)
    c = ctor.get
  w.writeConstructor c.id
  # флаги: для каждой группы (flags, flags2, ...) — свой int в порядке
  # объявления; биты берём из переданных полей этой группы.
  for a in c.args:
    if a.typ == "#":
      w.writeInt computeFlags(c, v.fields, a.name)
      continue
    if a.typ.startsWith("flags"):
      if v.fields == nil or not v.fields.hasKey(a.name):
        continue
      let base = flagBase(a.typ)
      if base == "true": continue
      w.writeTyped(schema, base, v.fields[a.name])
      continue
    if v.fields == nil or not v.fields.hasKey(a.name):
      raise newException(ValueError,
        "в " & typeName & " не хватает обязательного поля " & a.name)
    w.writeTyped(schema, a.typ, v.fields[a.name])

proc buildNamed*(schema: TlSchema, methodName: string,
                 args: openArray[(string, TlValue)]): seq[byte] =
  ## Строит RPC-вызов по имени метода и именованным аргументам.
  ## Так безопаснее позиционного варианта: условные (flags.*) поля
  ## просто не указываются, если они не нужны.
  let ctor = schema.get(methodName)
  if ctor.isNone:
    raise newException(ValueError, "метод не найден в схеме: " & methodName)
  let c = ctor.get
  var vals = newTable[string, TlValue]()
  for (k, v) in args:
    vals[k] = v
  var w: TlWriter
  w.writeConstructor c.id

  for a in c.args:
    if a.typ == "#":
      w.writeInt computeFlags(c, vals, a.name)
      continue
    if a.typ.startsWith("flags"):
      if not vals.hasKey(a.name): continue
      let base = flagBase(a.typ)
      if base == "true": continue
      w.writeTyped(schema, base, vals[a.name])
      continue
    if not vals.hasKey(a.name):
      raise newException(ValueError,
        "метод " & methodName & ": не хватает аргумента " & a.name)
    w.writeTyped(schema, a.typ, vals[a.name])
  result = w.buf

proc buildCall*(schema: TlSchema, methodName: string,
                args: openArray[tuple[value: TlValue]]): seq[byte] =
  ## Строит RPC-вызов по описанию метода из схемы.
  ## args — значения по порядку аргументов метода (без полей flags:#).
  ## Для новых вызовов предпочтителен buildNamed.
  let ctor = schema.get(methodName)
  if ctor.isNone:
    raise newException(ValueError, "метод не найден в схеме: " & methodName)
  let c = ctor.get
  var w: TlWriter
  w.writeConstructor c.id

  # флаги: биты ставятся по наличию условных аргументов
  var flags = 0'i32
  var hasFlags = false
  for a in c.args:
    if a.typ == "#":
      hasFlags = true
      break
  if hasFlags:
    var idx = 0
    for a in c.args:
      if a.typ == "#": continue
      if a.typ.startsWith("flags."):
        if idx < args.len:
          let bit = parseFlagBit(a.typ)
          if bit >= 0:
            flags = flags or (1'i32 shl bit)
      inc idx
    w.writeInt flags

  var idx = 0
  for a in c.args:
    if a.typ == "#": continue
    if a.typ.startsWith("flags.") and boolIsBare(a.typ):
      inc idx
      continue
    if a.typ.startsWith("flags."):
      if idx < args.len:
        let base = flagBase(a.typ)
        if base != "true":
          w.writeTyped(schema, base, args[idx].value)
      inc idx
      continue
    if idx >= args.len:
      raise newException(ValueError,
        "метод " & methodName & ": не хватает аргументов (нужно " & $c.args.len &
        ", дано " & $idx & ")")
    w.writeTyped(schema, a.typ, args[idx].value)
    inc idx
  result = w.buf

proc call*(schema: TlSchema, methodName: string,
           args: openArray[tuple[value: TlValue]]): seq[byte] =
  buildCall(schema, methodName, args)

# ---------------- разбор ответов ----------------

proc parseValue*(r: var TlReader, schema: TlSchema,
                 expectedType: string = ""): TlValue

proc parseCtorArgs*(r: var TlReader, schema: TlSchema,
                    c: TlConstructor): TableRef[string, TlValue] =
  ## Читает поля конструктора с учётом flags: условные поля читаются,
  ## только если установлен их бит.
  result = newTable[string, TlValue]()
  var flagVals = initTable[string, int32]()
  for a in c.args:
    if a.typ == "#":
      let fv = r.readInt()
      flagVals[a.name] = fv
      result[a.name] = newInt(fv.int64)
      continue
    if a.typ.startsWith("flags"):
      let grp = flagGroup(a.typ)
      let flags = flagVals.getOrDefault(grp, 0'i32)
      let bit = parseFlagBit(a.typ)
      if bit < 0 or (flags and (1'i32 shl bit)) == 0:
        continue
      let base = flagBase(a.typ)
      if base == "true":
        result[a.name] = newBool(true)
      elif base.len > 0:
        result[a.name] = r.parseValue(schema, base)
      continue
    result[a.name] = r.parseValue(schema, a.typ)

proc parseValue*(r: var TlReader, schema: TlSchema,
                 expectedType: string = ""): TlValue =
  ## Разбирает одно значение. Тип берётся из схемы, если он известен,
  ## иначе — по значению конструктора.
  let t = expectedType
  if t.startsWith("Vector<") and t.endsWith(">"):
    let inner = t[7 ..< t.len - 1]
    var v = newVector(@[])
    if r.rem < 4:
      return v
    let save = r.pos
    let vc = r.readConstructor()
    if vc != cVector:
      # редкий случай «голого» вектора — откатываемся
      r.pos = save
    let cnt = r.readInt()
    for i in 0 ..< cnt:
      v.vec.add r.parseValue(schema, inner)
    return v
  if t == "int" or t == "int?" or t == "Integer":
    return newInt r.readInt().int64
  if t == "long" or t == "long?" or t == "Long":
    return newLong r.readLong()
  if t == "bool" or t == "Bool":
    if r.rem < 4:
      return newBool(false)
    return newBool(r.readConstructor() == cBoolTrue)
  if t == "true":
    return newBool(true)
  if t == "double" or t == "Double":
    var raw: array[8, byte]
    for i in 0 ..< 8: raw[i] = r.buf[r.pos + i].byte
    r.pos += 8
    var d: float64
    copyMem(addr d, addr raw[0], 8)
    return newDouble d
  if t == "string" or t == "string?" or t == "String":
    return newStr r.readString()
  if t == "bytes" or t == "Bytes":
    return newBytes r.readString()
  if t == "#" or t == "flags:#":
    return newInt r.readInt().int64
  # объект: читаем конструктор и ищем его в схеме
  if r.rem < 4:
    return newNothing()
  let ctorId = r.readConstructor()
  let name = schema.byId.getOrDefault(ctorId)
  if name.len == 0:
    return newInt ctorId.int64
  let ctor = schema.get(name)
  if ctor.isNone:
    return newNothing()
  let c = ctor.get
  result = newCtor(name, parseCtorArgs(r, schema, c))

proc parseResponse*(schema: TlSchema, data: seq[byte]): TlValue =
  ## Разбирает ответ сервера (обычно rpc_result / rpc_error / конструктор).
  var r: TlReader
  r.buf = data
  if r.rem < 4:
    return newNothing()
  let ctorId = r.readConstructor()
  let name = schema.byId.getOrDefault(ctorId)
  if name.len == 0:
    return newNothing()
  let ctor = schema.get(name)
  if ctor.isNone:
    return newNothing()
  let c = ctor.get
  result = newCtor(name, parseCtorArgs(r, schema, c))

proc errorMessage*(schema: TlSchema, v: TlValue): string =
  ## Текст ошибки из rpc_error.
  if v == nil or v.kind != tlObject: return ""
  let code = v.fieldInt("error_code", 0)
  let text = v.fieldStr("error_message")
  if text.len == 0: return "ошибка " & $code
  text
