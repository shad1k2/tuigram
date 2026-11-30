## Живой логин без TUI: sendCode → (код в телефону) → signIn → 2FA.
##
## Шаги (состояние между запусками в /tmp/opencode/login_state.json):
##   ./build/login_test send +79991234567
##     -> код уйдёт на телефон
##   ./build/login_test code 12345
##     -> вход; при 2FA попросит пароль
##   ./build/login_test password <облачный пароль>
##
## api_id/api_hash — из TUIGRAM_API_ID/TUIGRAM_API_HASH.
## auth_key берётся из TUIGRAM_SESSION (по умолчанию ~/.config/tuigram/session.json),
## при отсутствии — создаётся рукопожатием и сохраняется.

import std/[os, strutils, asyncdispatch, asyncnet, json, options]
import ../src/mtproto/client
import ../src/mtproto/api
import ../src/mtproto/schema/loader
import ../src/mtproto/schema/serial
import ../src/mtproto/schema/tlparser
import ../src/mtproto/login
import ../src/mtproto/dialogs
import ../src/mtproto/storage
import ../src/mtproto/endpoints
import ../src/mtproto/crypto/rsa

const statePath = "/tmp/opencode/login_state.json"

proc saveState(phone, hash: string, stage: string) =
  writeFile(statePath, $(%*{"phone": phone, "hash": hash, "stage": stage}))

proc loadState(): tuple[phone, hash, stage: string] =
  if fileExists(statePath):
    let j = parseFile(statePath)
    result.phone = j{"phone"}.getStr()
    result.hash = j{"hash"}.getStr()
    result.stage = j{"stage"}.getStr()

proc saveSession(dc: int, authKey: seq[byte]) =
  saveAuth(AuthSession(dc: dc, authKey: authKey))

proc connect(schema: TlSchema, dc: int):
    Future[tuple[c: Client, key: seq[byte]]] {.async.} =
  ## Соединение: по сохранённому auth_key, иначе рукопожатие.
  let (ip, port) = endpoint(DcId(dc))
  let saved = loadAuth()
  var c = newClient(dc, schema, wmObfuscated)
  c.apiId = if existsEnv("TUIGRAM_API_ID"): parseInt(getEnv("TUIGRAM_API_ID"))
            else: 2040
  if saved.hasAuth and saved.dc == dc:
    await c.openAuthorized(ip, port, saved.authKey)
    return (c, saved.authKey)
  await c.openLink(ip, port)
  let keys = loadRsaKeysDir("src/mtproto/schema/rsa_keys")
  let key = await c.handshake(keys)
  saveSession(dc, key)
  return (c, key)

proc run() {.async.} =
  if paramCount() < 1:
    echo "использование: login_test send <телефон> | code <цифры> | password <текст> | dialogs"
    quit(1)
  let cmd = paramStr(1)
  let arg = if paramCount() > 2: commandLineParams()[1 .. ^1].join(" ")
            elif paramCount() > 1: paramStr(2)
            else: ""

  if getEnv("TUIGRAM_API_ID") == "" or getEnv("TUIGRAM_API_HASH") == "":
    echo "нужно задать TUIGRAM_API_ID и TUIGRAM_API_HASH"
    quit(1)
  let apiId = parseInt(getEnv("TUIGRAM_API_ID"))
  let apiHash = getEnv("TUIGRAM_API_HASH")

  let schema = loadSchema("src/mtproto/schema/api.tl",
                          "src/mtproto/schema/mtproto.tl")
  let (c, authKey) = await connect(schema, 2)
  echo "соединение открыто (auth_key " & $authKey.len & " байт)"

  case cmd
  of "send":
    if arg.len == 0:
      echo "телефон не задан: login_test send +79991234567"
      quit(1)
    let r = await c.sendCode(schema, apiId, apiHash, arg)
    if r.state == lsCodeSent:
      saveState(arg, r.phoneCodeHash, "code")
      echo "код отправлен (" & r.codeType & "), телефон: " & arg
      if r.timeout > 0:
        echo "timeout: " & $r.timeout & " c"
      echo "следующий шаг: ./build/login_test code <цифры из SMS>"
    elif r.state == lsPasswordNeeded:
      saveState(arg, "", "password")
      echo "нужен облачный пароль: ./build/login_test password <текст>"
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
      echo "ВОШЛИ как " & r.user.fieldStr("first_name") & " " &
           r.user.fieldStr("last_name") & " (id " & $r.user.fieldInt("id") & ")"
      saveSession(2, authKey)
      removeFile(statePath)
    of lsPasswordNeeded:
      saveState(st.phone, st.hash, "password")
      echo "включён 2FA: ./build/login_test password <текст>"
    of lsCodeSent:
      echo "код не подошёл, попробуй ещё раз"
  of "password":
    let r = await c.checkPassword(schema, arg)
    if r.state == lsAuthorized:
      echo "ВОШЛИ (2FA) как " & r.user.fieldStr("first_name") & " (id " &
           $r.user.fieldInt("id") & ")"
      saveSession(2, authKey)
      removeFile(statePath)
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
  c.sock.close()

waitFor run()
