## Живой тест: подключение к Telegram DC и рукопожатие авторизации.
##
## Требует сеть до DC2 (149.154.167.51:443). Проверяет:
##   * обфускацию транспорта (init-пакет принимается сервером);
##   * req_pq_multi → факторизация pq → ResPQ;
##   * (если есть ключи) req_DH_params → set_client_DH_params → auth_key.
##
## Запуск: ./build/live_test

import std/[strutils, os, tables, asyncdispatch, options]
import nimcrypto/sysrand
import ../src/mtproto/client
import ../src/mtproto/api
import ../src/mtproto/schema/loader
import ../src/mtproto/schema/serial
import ../src/mtproto/schema/tlparser
import ../src/mtproto/crypto/rsa
import ../src/mtproto/endpoints

var failed = 0

proc check(label: string, cond: bool) =
  if cond:
    echo "  ok  ", label
  else:
    echo "  FAIL ", label
    inc failed

proc runLive() {.async.} =
  echo "live:"
  let schema = loadSchema("src/mtproto/schema/api.tl",
                          "src/mtproto/schema/mtproto.tl")
  check("схема загружена", schema.constructors.len > 2000)

  var (ip, port) = endpoint(DcId(2))
  if getEnv("TUIGRAM_HOST") != "":
    ip = getEnv("TUIGRAM_HOST")
    port = parseInt(getEnv("TUIGRAM_PORT"))
  echo "  DC2: ", ip, ":", port

  var c = newClient(2, schema, wmObfuscated)
  try:
    await c.openLink(ip, port)
    check("обфусцированное соединение с DC установлено", true)
  except CatchableError as e:
    check("обфусцированное соединение с DC: " & e.msg, false)
    return

  # req_pq_multi — проверяем, что сервер понял наш протокол
  var nonce: array[16, byte]
  discard sysrand.randomBytes(nonce)
  var w: TlWriter
  w.writeConstructor 0xbe7e8ef1'u32   # req_pq_multi
  w.writeBytes nonce
  try:
    let res = await c.requestPlain(w.buf, 10000)
    var r: TlReader
    r.buf = res
    let ctor = r.readConstructor()
    check("сервер ответил на req_pq_multi (ctor=" & $ctor & ")",
          ctor == 0x05162463'u32)
    discard r.readBytes(16)   # nonce
    discard r.readBytes(16)   # server_nonce
    if getEnv("TUIGRAM_DEBUG") != "":
      var hex = ""
      for b in res: hex.add b.toHex
      stderr.writeLine("[pq resp] " & $res.len & ": " & hex)
    let pqStr = r.readString()
    var pq: uint64
    for i in 0 ..< min(8, pqStr.len):
      pq = (pq shl 8) or uint64(pqStr[i].byte)
    echo "  pq = ", pq
    let (p, q) = factorizePq(pq)
    check("pq факторизовано", p * q == pq)
    echo "  p = ", p, ", q = ", q
  except CatchableError as e:
    check("req_pq_multi: " & e.msg, false)

  # полное рукопожатие с RSA-ключом + зашифрованные RPC
  let keyDir = "src/mtproto/schema/rsa_keys"
  let rsaKeys = loadRsaKeysDir(keyDir)
  check("RSA-ключи загружены (" & $rsaKeys.len & ")", rsaKeys.len > 0)
  if rsaKeys.len > 0:
    var c2 = newClient(2, schema)
    c2.apiId = if existsEnv("TUIGRAM_API_ID"): parseInt(getEnv("TUIGRAM_API_ID"))
               else: 2040
    try:
      await c2.openLink(ip, port)
      let authKey = await c2.handshake(rsaKeys)
      check("auth_key получен (" & $authKey.len & " байт)", authKey.len == 256)

      # --- зашифрованный RPC: help.getConfig ---
      var w6: TlWriter
      w6.writeConstructor 0xc4f9186b'u32   # help.getConfig
      try:
        let res = await c2.request(w6.buf, 20000)
        var rr: TlReader
        rr.buf = res
        let rctor = rr.readConstructor()
        let cfgId = schema.get("config").get.id
        check("help.getConfig ответил (ctor=" & $rctor & ")", rctor == cfgId)
        let cfg = schema.parseResponse(res)
        check("config разобран по схеме", cfg != nil and cfg.ctorName == "config")
        if cfg != nil and cfg.ctorName == "config":
          echo "  config: date=", cfg.fieldInt("date"),
               " dc_options=", cfg.fieldVec("dc_options").len,
               " this_dc=", cfg.fieldInt("this_dc", -1)
        check("server salt получен (" & $c2.session.salt & ")",
              c2.session.salt != 0)
      except RpcError as e:
        check("help.getConfig: RPC " & $e.code & " " & e.error, false)
      except CatchableError as e:
        check("help.getConfig: " & e.msg, false)

      # --- updates.getState: доказывает, что шифрование работает в обе стороны ---
      var w7: TlWriter
      w7.writeConstructor 0xedd4882a'u32   # updates.getState
      try:
        let res2 = await c2.request(w7.buf, 20000)
        var r2: TlReader
        r2.buf = res2
        let stateId = schema.get("updates.state").get.id
        check("updates.getState ответил (ctor=" & $r2.readConstructor() & ")",
              true)
        let st = schema.parseResponse(res2)
        check("updates.state разобран", st != nil and st.ctorName == "updates.state")
        if st != nil and st.ctorName == "updates.state":
          echo "  state: pts=", st.fieldInt("pts"), " qts=", st.fieldInt("qts"),
               " date=", st.fieldInt("date"), " seq=", st.fieldInt("seq")
        discard stateId
      except RpcError as e:
        # до логина updates.getState обязан вернуть 401 — это успех
        check("updates.getState: RPC " & $e.code & " " & e.error,
              e.code == 401)
      except CatchableError as e:
        check("updates.getState: " & e.msg, false)

      # --- rpc_error приходит как ошибка, а не как тело ответа ---
      var w8: TlWriter
      w8.writeConstructor schema.get("account.getPassword").get.id
      try:
        discard await c2.request(w8.buf, 20000)
        check("account.getPassword без логина -> rpc_error", false)
      except RpcError as e:
        check("account.getPassword -> RpcError " & $e.code & " " & e.error,
              e.code == 401)
      except CatchableError as e:
        check("account.getPassword: " & e.msg, false)
    except CatchableError as e:
      check("рукопожатие: " & e.msg, false)

waitFor runLive()

if failed > 0:
  echo "провалено: ", failed
  quit(1)
echo "готово"
