## Живой логин без TUI.
##
## Просто (интерактивно):
##   ./build/login
##     -> спросит телефон, отправит код, спросит код, при 2FA — пароль.
##
## Если код не приходит — вход по QR (сканировать с телефона):
##   ./build/login qr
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

import std/[os, osproc, strutils, asyncdispatch, asyncnet, json, options,
            base64, times]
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

proc base64url(data: string): string =
  ## base64url без паддинга — так токен кодируется в tg://login?token=…
  result = base64.encode(data)
  result = result.replace('+', '-').replace('/', '_')
  while result.len > 0 and result[^1] == '=':
    result.setLen(result.len - 1)

proc printQr(url: string) =
  ## QR в терминале, если есть qrencode; иначе просто ссылка.
  let (outp, code) = execCmdEx("qrencode -t ANSIUTF8 " & quoteShell(url))
  if code == 0 and outp.len > 0:
    stdout.write outp
    stdout.flushFile()
  else:
    echo "(qrencode не установлен — открой ссылку выше на телефоне)"

proc exportToken(c: Client, schema: TlSchema, cfg: AppConfig):
    Future[TlValue] {.async.} =
  let body = schema.buildNamed("auth.exportLoginToken", [
    ("api_id", newInt(cfg.apiId.int64)),
    ("api_hash", newStr(cfg.apiHash)),
    ("except_ids", newVector(newSeq[TlValue]())),
  ])
  let res = await c.request(body, 30000)
  result = schema.parseResponse(res)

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
    of "qr":
      var lastToken = ""
      let deadline = epochTime() + 180
      while epochTime() < deadline:
        try:
          let v = await exportToken(c, schema, cfg)
          case v.ctorName
          of "auth.loginToken":
            let tok = v.fieldStr("token")
            if tok.len > 0 and tok != lastToken:
              lastToken = tok
              let url = "tg://login?token=" & base64url(tok)
              echo ""
              echo "Сканируй QR в Telegram: Настройки → Устройства → Подключить устройство"
              printQr(url)
              echo "или открой на телефоне: " & url
          of "auth.loginTokenSuccess":
            let auth = v.field("authorization")
            let u = if auth != nil: auth.field("user") else: nil
            saveUser(u, "")
            removeFile(statePath)
            if u != nil:
              reportUser(u)
            else:
              echo "ГОТОВО: вошли (QR)"
            return
          of "auth.loginTokenMigrateTo":
            echo "нужна миграция на другой DC — пока не поддерживается"
            return
          else:
            echo "неожиданный ответ: " & v.ctorName
            return
        except RpcError as e:
          if e.error == "SESSION_PASSWORD_NEEDED":
            let pw = prompt("Включён 2FA. Облачный пароль: ")
            let r = await c.checkPassword(schema, pw)
            if r.state == lsAuthorized:
              saveUser(r.user, "")
              reportUser(r.user)
            else:
              echo "пароль не подошёл"
            return
          else:
            echo "Telegram: RPC " & $e.code & " " & e.error
            return
        await sleepAsync(3000)
      echo "время на QR истекло — запусти ./build/login qr ещё раз"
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