## Загрузчик схем TL.
##
## Схемы две:
##   telegram_api.tl — методы и типы API (auth.sendCode, messages.getDialogs, ...)
##   mtproto.tl      — сервисный слой (rpc_result, rpc_error, msg_container, ...)
##
## Обе нужны: ответы сервера приходят в конструкциях из mtproto.tl,
## а полезная нагрузка внутри них — из telegram_api.tl.
##
## Скачать: make schema (или curl по путям из Makefile).

import std/[os, streams, strformat, tables, options]
import tlparser

proc schemaPath*(): string =
  ## Путь к схеме рядом с бинарником (getAppDir нельзя в const).
  getAppDir() / "schema" / "api.tl"

proc mtprotoSchemaPath*(): string =
  getAppDir() / "schema" / "mtproto.tl"

proc loadSchemaFile*(path: string): TlSchema =
  if not fileExists(path):
    raise newException(IOError, &"схема не найдена по {path}. Запусти: make schema")
  var f = open(path, fmRead)
  defer: f.close()
  result = parseSchema(f.readAll())

proc mergeSchemas*(a, b: TlSchema): TlSchema =
  ## Объединяет две схемы (конструкторы b дополняют a).
  result = a
  for name, c in b.constructors.pairs:
    if not result.constructors.hasKey(name):
      result.constructors[name] = c
  for crc, name in b.byId.pairs:
    if not result.byId.hasKey(crc):
      result.byId[crc] = name
  for f in b.functions:
    if f notin result.functions:
      result.functions.add f
  if result.layer.isNone:
    result.layer = b.layer

proc loadSchema*(path: string = schemaPath(),
                 mtprotoPath: string = mtprotoSchemaPath()): TlSchema =
  ## Загружает обе схемы и объединяет их.
  result = loadSchemaFile(path)
  if fileExists(mtprotoPath):
    result = mergeSchemas(result, loadSchemaFile(mtprotoPath))

when isMainModule:
  let s = loadSchema()
  echo &"схема загружена: {s.count} конструкторов, функций {s.functions.len}"
