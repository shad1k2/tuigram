## Живой логин без TUI.
##
## Просто (интерактивно):
##   ./build/login
##     -> спросит телефон, отправит код, спросит код, при 2FA — пароль.
##
## Скриптом (состояние между запусками в /tmp/opencode/login_state.json):
##   ./build/login send +79991234567
##   ./build/login code 12345
##   ./build/login password <облачный пароль>
##
## api_id/api_hash берутся из build/tuigram.conf (рядом с бинарником),
## TUIGRAM_API_ID/TUIGRAM_API_HASH имеют приоритет.
## auth_key — из TUIGRAM_SESSION (по умолчанию ~/.config/tuigram/session.json),
## при отсутствии создаётся рукопожатием и сохраняется туда же.

import std/[os, strutils, asyncdispatch, asyncnet, json, options]
import ../src/mtproto/client
import ../src/mtproto/api
import ../src/mtproto/config
import ../src/mtproto/schema/loader
import ../src/mtproto/schema/serial
import ../src/mtproto/schema/tlparser
import ../src/mtproto/login
import ../src/mtproto/dialogs
import ../src/mtproto/storage
import ../src/mtproto/endpoints
import ../src/mtproto/crypto/rsa

const statePath = "/tmp/opencode/login_state.json"

proc saveState(phone, hash, stage: string) =
  writeFile(statePath, $(%*{"phone": phone, "hash": hash, "stage": stage}))

proc loadState(): tuple[phone, hash, stage: string] =
  if fileExists(statePath):
    let j = parseFile(statePath)
    result.phone = j{"phone"}.getStr()
    result.hash = j{"hash"}.getStr()
    result.stage = j{"stage"}.getStr()

proc saveSession(dc: int, authKey: seq[byte]) =
  saveAuth(AuthSession(dc: dc, authKey: authKey))

proc saveUser(user: TlValue, phone: string) =
  var s = loadAuth()
  if user != nil:
    s.userId = user.fieldInt("id")
    s.firstName = user.fieldStr("first_name")
    let ph = user.fieldStr("phone")
    if ph.len > 0: s.phone = ph
  if s.phone.len == 0: s.phone = phone
  saveAuth(s)

proc findSchemaDir(): string =
  for cand in ["src/mtproto/schema",
               getAppDir() / ".." / "src" / "mtproto" / "schema",
               getAppDir() / ".." / ".." / "src" / "mtproto" / "schema"]:
    if fileExists(cand / "api.tl"):
      return cand
  ""

proc prompt(text: string): string =
  stdout.write(text)
  stdout.flushFile()
  try:
    stdin.readLine().strip()
  except IOError, EOFError:
    ""

proc connect(schema: TlSchema, dc, apiId: int):
    Future[tuple[c: Client, key: seq[byte]]] {.async.} =
  ## Соединение: по сохранённому auth_key, иначе рукопожатие.
  let (ip, port) = endpoint(DcId(dc))
  let saved = loadAuth()
  var c = newClient(dc, schema, wmObfuscated)
  c.apiId = apiId
  if saved.hasAuth and saved.dc == dc:
    await c.openAuthorized(ip, port, saved.authKey)
    return (c, saved.authKey)
  await c.openLink(ip, port)
  let keys = loadRsaKeysDir(findSchemaDir() / "rsa_keys")
  let key = await c.handshake(keys)
  saveSession(dc, key)
  return (c, key)

proc reportUser(u: TlValue) =
  echo "ГОТОВО: вошли как " & u.fieldStr("first_name") & " " &
       u.fieldStr("last_name") & " (id " & $u.fieldInt("id") & ")"
  echo "сессия сохранена — запускай ./build/tuigram"

proc interactive(c: Client, schema: TlSchema, cfg: AppConfig) {.async.} =
  let phone = prompt("Телефон (+79991234567): ")
  if phone.len == 0:
    echo "телефон пустой — отмена"
    return
  let r = await c.sendCode(schema, cfg.apiId, cfg.apiHash, phone)
  case r.state
  of lsAuthorized:
    echo "этот ключ уже авторизован"
    return
  of lsPasswordNeeded:
    saveState(phone, "", "password")
    let pw = prompt("Облачный пароль (2FA): ")
    let cp = await c.checkPassword(schema, pw)
    if cp.state == lsAuthorized:
      saveUser(cp.user, phone)
      reportUser(cp.user)
    else:
      echo "пароль не подошёл"
    return
  of lsCodeSent:
    saveState(phone, r.phoneCodeHash, "code")
    echo "код отправлен (" & r.codeType & ")."
    if r.codeType.contains("App"):
      echo "смотри чат «Telegram» в приложении Telegram (это не SMS)."
    let code = prompt("Код из Telegram: ")
    if code.len == 0:
      echo "кода нет — отмена"
      return
    let si = await c.signIn(schema, phone, r.phoneCodeHash, code)
    case si.state
    of lsAuthorized:
      saveUser(si.user, phone)
      removeFile(statePath)
      reportUser(si.user)
    of lsPasswordNeeded:
      saveState(phone, r.phoneCodeHash, "password")
      let pw = prompt("Включён 2FA. Облачный пароль: ")
      let cp = await c.checkPassword(schema, pw)
      if cp.state == lsAuthorized:
        saveUser(cp.user, phone)
        removeFile(statePath)
        reportUser(cp.user)
      else:
        echo "пароль не подошёл"
    of lsCodeSent:
      echo "код не подошёл — запусти ./build/login ещё раз"

proc run() {.async.} =
  let cfg = loadAppConfig()
  if cfg.apiId <= 0 or cfg.apiHash.len < 32:
    echo "api_id/api_hash не найдены."
    echo "положи строки api_id = ... и api_hash = ... в " &
         getAppDir() / "tuigram.conf"
    quit(1)
  let dir = findSchemaDir()
  if dir.len == 0:
    echo "TL-схема не найдена (src/mtproto/schema/api.tl)"
    quit(1)
  let schema = loadSchema(dir / "api.tl", dir / "mtproto.tl")
  let (c, authKey) = await connect(schema, cfg.dcId, cfg.apiId)
  echo "соединение открыто (auth_key " & $authKey.len & " байт)"

  try:
    if paramCount() < 1:
      await interactive(c, schema, cfg)
      return
    let cmd = paramStr(1).toLowerAscii
    let arg = if paramCount() > 2: commandLineParams()[1 .. ^1].join(" ")
              elif paramCount() > 1: paramStr(2)
              else: ""
    case cmd
    of "send":
      if arg.len == 0:
        echo "телефон не задан: ./build/login send +79991234567"
        quit(1)
      let r = await c.sendCode(schema, cfg.apiId, cfg.apiHash, arg)
      if r.state == lsCodeSent:
        saveState(arg, r.phoneCodeHash, "code")
        echo "код отправлен (" & r.codeType & "), телефон: " & arg
        if r.timeout > 0:
          echo "timeout: " & $r.timeout & " c"
        echo "следующий шаг: ./build/login code <цифры>"
      elif r.state == lsPasswordNeeded:
        saveState(arg, "", "password")
        echo "нужен облачный пароль: ./build/login password <текст>"
      elif r.state == lsAuthorized:
        echo "уже авторизованы"
    of "resend":
      let st = loadState()
      if st.hash.len == 0:
        echo "код не запрашивался (state пуст)"
        quit(1)
      let body = schema.buildNamed("auth.resendCode", [
        ("phone_number", newStr(st.phone)),
        ("phone_code_hash", newStr(st.hash)),
      ])
      let res = await c.request(body, 30000)
      let v = schema.parseResponse(res)
      echo "resend: " & (if v != nil: v.ctorName else: "?")
    of "code":
      let st = loadState()
      if st.hash.len == 0:
        echo "код не запрашивался (state пуст)"
        quit(1)
      let r = await c.signIn(schema, st.phone, st.hash, arg)
      case r.state
      of lsAuthorized:
        saveUser(r.user, st.phone)
        removeFile(statePath)
        reportUser(r.user)
      of lsPasswordNeeded:
        saveState(st.phone, st.hash, "password")
        echo "включён 2FA: ./build/login password <текст>"
      of lsCodeSent:
        echo "код не подошёл, попробуй ещё раз"
    of "password":
      let r = await c.checkPassword(schema, arg)
      if r.state == lsAuthorized:
        saveUser(r.user, loadState().phone)
        removeFile(statePath)
        reportUser(r.user)
      else:
        echo "пароль не подошёл"
    of "dialogs":
      let ds = await c.getDialogs(schema, 30)
      echo "диалогов: " & $ds.len
      for i, d in ds:
        echo "  " & $i & " [" & d.peer.kind & "] " & d.title &
             " — " & d.lastText
    else:
      echo "неизвестная команда: " & cmd
  except RpcError as e:
    echo "Telegram: RPC " & $e.code & " " & e.error
  except CatchableError as e:
    echo "ошибка: " & e.msg
  finally:
    try: c.sock.close()
    except CatchableError: discard

waitFor run()