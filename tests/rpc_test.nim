## Живой тест зашифрованного RPC БЕЗ рукопожатия: берём кэшированный
## auth_key (от dump_frame) и прогоняем help.getConfig / updates.getState /
## account.getPassword. Проверяет весь путь: конверт, bad_server_salt-ресенд,
## контейнеры, rpc_result/rpc_error, разбор по схеме.
##
## Запуск: ./build/rpc_test [путь к authkey.json]

import std/[os, strutils, asyncdispatch, asyncnet, options]
import ../src/mtproto/client
import ../src/mtproto/api
import ../src/mtproto/schema/loader
import ../src/mtproto/schema/serial
import ../src/mtproto/schema/tlparser
import ../src/mtproto/storage
import ../src/mtproto/endpoints

var failed = 0

proc check(name: string, ok: bool) =
  if ok:
    echo "  ok  ", name
  else:
    echo "  FAIL ", name
    inc failed

proc run() {.async.} =
  let keyPath = if paramCount() > 0: paramStr(1) else: "/tmp/opencode/authkey.json"
  let schema = loadSchema("src/mtproto/schema/api.tl",
                          "src/mtproto/schema/mtproto.tl")
  let saved = loadAuth(keyPath)
  check("auth_key загружен из " & keyPath, saved.hasAuth)
  if not saved.hasAuth:
    return
  let (ip, port) = endpoint(DcId(saved.dc))
  var c = newClient(saved.dc, schema, wmObfuscated)
  # api_id для initConnection: из окружения, иначе публичный id открытого
  # Telegram Desktop (только для проверки связи; для логина — свой!).
  c.apiId = if existsEnv("TUIGRAM_API_ID"): parseInt(getEnv("TUIGRAM_API_ID"))
            else: 2040
  await c.openAuthorized(ip, port, saved.authKey)
  check("соединение с DC" & $saved.dc & " открыто", true)

  # --- help.getConfig: первое сообщение, соль 0 → ждём bad_server_salt-ресенд ---
  var w: TlWriter
  w.writeConstructor schema.get("help.getConfig").get.id
  try:
    let res = await c.request(w.buf, 25000)
    let cfg = schema.parseResponse(res)
    check("help.getConfig → config", cfg != nil and cfg.ctorName == "config")
    if cfg != nil:
      echo "  this_dc=", cfg.fieldInt("this_dc", -1),
           " date=", cfg.fieldInt("date"),
           " dc_options=", cfg.fieldVec("dc_options").len
    check("server_salt обновился (" & $c.session.salt & ")",
          c.session.salt != 0)
  except RpcError as e:
    check("help.getConfig: RPC " & $e.code & " " & e.error, false)
  except CatchableError as e:
    check("help.getConfig: " & e.msg, false)

  # --- updates.getState: не авторизованы → rpc_error 401 ---
  var w2: TlWriter
  w2.writeConstructor schema.get("updates.getState").get.id
  try:
    let res2 = await c.request(w2.buf, 25000)
    let st = schema.parseResponse(res2)
    # без user'а сервер обязан вернуть ошибку; если вдруг ответ — тоже ок
    check("updates.getState ответил (" &
          (if st != nil: st.ctorName else: "?") & ")", st != nil)
  except RpcError as e:
    check("updates.getState → RpcError " & $e.code & " " & e.error,
          e.code == 401)
  except CatchableError as e:
    check("updates.getState: " & e.msg, false)

  # --- account.getPassword: ещё один round-trip ---
  var w3: TlWriter
  w3.writeConstructor schema.get("account.getPassword").get.id
  try:
    let res3 = await c.request(w3.buf, 25000)
    let pw = schema.parseResponse(res3)
    check("account.getPassword ответил (" &
          (if pw != nil: pw.ctorName else: "?") & ")", pw != nil)
  except RpcError as e:
    check("account.getPassword → RpcError " & $e.code & " " & e.error,
          e.code == 401)
  except CatchableError as e:
    check("account.getPassword: " & e.msg, false)

  c.sock.close()

echo "rpc:"
waitFor run()
if failed > 0:
  echo "провалено: ", failed
  quit(1)
echo "все проверки пройдены"
