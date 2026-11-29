## Живой тест: подключение к Telegram DC и рукопожатие авторизации.
##
## Требует сеть до DC2 (149.154.167.51:443). Проверяет:
##   * обфускацию транспорта (init-пакет принимается сервером);
##   * req_pq_multi → факторизация pq → ResPQ;
##   * (если есть ключи) req_DH_params → set_client_DH_params → auth_key.
##
## Запуск: ./build/live_test

import std/[strutils, os, tables, asyncdispatch]
import nimcrypto/sysrand
import ../src/mtproto/client
import ../src/mtproto/schema/loader
import ../src/mtproto/schema/serial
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

  # полное рукопожатие с RSA-ключом
  let keyDir = "src/mtproto/schema/rsa_keys"
  let rsaKeys = loadRsaKeysDir(keyDir)
  check("RSA-ключи загружены (" & $rsaKeys.len & ")", rsaKeys.len > 0)
  if rsaKeys.len > 0:
    var c2 = newClient(2, schema)
    try:
      await c2.openLink(ip, port)
      let authKey = await c2.handshake(rsaKeys)
      check("auth_key получен (" & $authKey.len & " байт)", authKey.len == 256)
    except CatchableError as e:
      check("рукопожатие: " & e.msg, false)

waitFor runLive()

if failed > 0:
  echo "провалено: ", failed
  quit(1)
echo "готово"
