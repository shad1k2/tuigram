## Сохранение авторизации между запусками.
##
## В файле лежит auth_key (256 байт) и DC — этого достаточно, чтобы
## подключиться без повторного рукопожатия (и без риска словить
## флуд-лимит на создание новых ключей).
##
## Путь по умолчанию: ~/.config/tuigram/session.json
## Переопределяется переменной TUIGRAM_SESSION.
## Права на файл: 0600.

import std/[json, os, strutils]

type
  AuthSession* = object
    dc*: int
    authKey*: seq[byte]
    userId*: int64
    phone*: string
    firstName*: string

proc defaultSessionPath*(): string =
  if existsEnv("TUIGRAM_SESSION"):
    return getEnv("TUIGRAM_SESSION")
  getConfigDir() / "tuigram" / "session.json"

proc toHex*(data: openArray[byte]): string =
  result = newStringOfCap(data.len * 2)
  for b in data:
    result.add toHex(b, 2)

proc fromHexBytes*(s: string): seq[byte] =
  if s.len mod 2 != 0:
    raise newException(ValueError, "нечётная длина hex")
  result = newSeq[byte](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(s[2 * i .. 2 * i + 1]))

proc saveAuth*(s: AuthSession, path = defaultSessionPath()) =
  ## Атомарно пишет сессию с правами 0600.
  let dir = parentDir(path)
  if dir.len > 0 and not dirExists(dir):
    createDir(dir)
  var j = %*{
    "dc": s.dc,
    "auth_key": toHex(s.authKey),
    "user_id": s.userId,
    "phone": s.phone,
    "first_name": s.firstName,
  }
  let tmp = path & ".tmp"
  writeFile(tmp, j.pretty & "\n")
  setFilePermissions(tmp, {fpUserRead, fpUserWrite})
  moveFile(tmp, path)

proc loadAuth*(path = defaultSessionPath()): AuthSession =
  ## Читает сессию; при отсутствии/битом файле возвращает пустую.
  if not fileExists(path):
    return AuthSession(dc: 0, authKey: @[])
  try:
    let j = parseFile(path)
    result.dc = j{"dc"}.getInt(0)
    result.authKey = fromHexBytes(j{"auth_key"}.getStr(""))
    result.userId = j{"user_id"}.getBiggestInt(0)
    result.phone = j{"phone"}.getStr("")
    result.firstName = j{"first_name"}.getStr("")
  except CatchableError:
    result = AuthSession(dc: 0, authKey: @[])

proc hasAuth*(s: AuthSession): bool =
  s.authKey.len == 256 and s.dc in 1 .. 5

proc deleteAuth*(path = defaultSessionPath()) =
  if fileExists(path):
    removeFile(path)

when isMainModule:
  let p = getTempDir() / "tuigram_session_test.json"
  var key = newSeq[byte](256)
  for i in 0 ..< 256: key[i] = byte(i)
  let s = AuthSession(dc: 2, authKey: key, userId: 42, phone: "+79990000000")
  saveAuth(s, p)
  let back = loadAuth(p)
  doAssert back.dc == 2
  doAssert back.authKey == key
  doAssert back.userId == 42
  doAssert back.phone == "+79990000000"
  doAssert hasAuth(back)
  deleteAuth(p)
  echo "storage ok"