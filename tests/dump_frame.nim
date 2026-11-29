## Дамп: делает handshake, строит (но НЕ отправляет) зашифрованный кадр
## help.getConfig и пишет его в файл для проверки питоновским эталоном.
##
## Запуск: ./build/dump_frame /tmp/opencode/frame.txt

import std/[os, strutils, asyncdispatch, endians, options]
import ../src/mtproto/client
import ../src/mtproto/schema/loader
import ../src/mtproto/schema/serial
import ../src/mtproto/schema/tlparser
import ../src/mtproto/crypto/rsa
import ../src/mtproto/endpoints
import ../src/mtproto/storage

proc hexOf(data: openArray[byte]): string =
  for b in data: result.add b.toHex

proc run() {.async.} =
  let outPath = if paramCount() > 0: paramStr(1) else: "/tmp/opencode/frame.txt"
  let schema = loadSchema("src/mtproto/schema/api.tl",
                          "src/mtproto/schema/mtproto.tl")
  let (ip, port) = endpoint(DcId(2))
  let rsaKeys = loadRsaKeysDir("src/mtproto/schema/rsa_keys")
  let sessPath = "/tmp/opencode/authkey.json"
  var c = newClient(2, schema, wmObfuscated)
  await c.openLink(ip, port)
  var authKey: seq[byte]
  let saved = loadAuth(sessPath)
  if saved.hasAuth:
    authKey = saved.authKey
    c.session.authKey = authKey
    echo "auth_key из кэша: ", hexOf(authKey)
  else:
    authKey = await c.handshake(rsaKeys)
    saveAuth(AuthSession(dc: 2, authKey: authKey), sessPath)
    echo "auth_key получен: ", hexOf(authKey)

  var w: TlWriter
  w.writeConstructor schema.get("help.getConfig").get.id
  let (msgId, frame) = c.nextEncrypted(w.buf, true)
  echo "session_id: ", c.session.sessionId
  echo "msg_id: ", msgId
  echo "salt: ", c.session.salt
  var f = open(outPath, fmWrite)
  f.writeLine "key=" & hexOf(authKey)
  f.writeLine "session=" & $c.session.sessionId
  f.writeLine "msgid=" & $msgId
  f.writeLine "salt=" & $c.session.salt
  f.writeLine "frame=" & hexOf(frame)
  f.close()
  echo "записано: ", outPath

waitFor run()