## Сырой пробник: подключается к DC, шлёт init + req_pq_multi и
## печатает ВСЕ байты, которые приходят от сервера (без разбора).
import std/[strutils, os, asyncdispatch, asyncnet, net, times]
import nimcrypto/sysrand
import ../src/mtproto/obfuscated
import ../src/mtproto/transport
import ../src/mtproto/schema/serial

proc dump(label: string, data: seq[byte]) =
  var hex = ""
  for i in 0 ..< min(64, data.len):
    hex.add data[i].toHex
  echo label, " (", data.len, "): ", hex

proc run() {.async.} =
  let sock = newAsyncSocket(buffered = true)
  await sock.connect("149.154.167.51", Port(443))
  echo "соединено"

  # init-пакет (intermediate) — обфускатор и handshake из ОДНОГО init
  let (obf, hs) = newObfuscator(protoIntermediate)
  await sock.send(cast[string](hs))
  echo "init отправлен (", hs.len, " байт)"
  var hx = ""
  for i in 0 ..< 64:
    hx.add hs[i].toHex
  echo "init hex: ", hx

  # req_pq_multi: auth_key_id=0 + msg_id + len + data + pad
  var nonce: array[16, byte]
  discard sysrand.randomBytes(nonce)
  var w: TlWriter
  w.writeConstructor 0xbe7e8ef1'u32
  w.writeBytes nonce
  let body = w.buf
  var payload = newSeq[byte](20 + body.len)
  for i in 0 ..< 20: payload[i] = 0'u8
  var idVal = (epochTime().uint64 shl 32) and 0xfffffffffffffffcu64
  for i in 0 ..< 8:
    payload[8 + i] = ((idVal shr (8 * i)) and 0xff).byte
  let lenVal = body.len.uint32
  for i in 0 ..< 4:
    payload[16 + i] = ((lenVal shr (8 * i)) and 0xff).byte
  for i in 0 ..< body.len:
    payload[20 + i] = body[i]
  # padding 0..15 (как в tdlib: -len & 15 + случайные 16*k)
  let padLen = (-body.len) and 15
  for i in 0 ..< padLen:
    payload.add 0'u8

  let frame = transport.encodeFrame(payload, transport.tkIntermediate)
  let enc = obf.encrypt(frame)
  await sock.send(cast[string](enc))
  echo "req_pq_multi отправлен (", enc.len, " байт)"

  # читаем всё, что придёт
  var acc: seq[byte] = @[]
  for round in 0 ..< 6:
    let chunk = cast[seq[byte]](await sock.recv(65536))
    if chunk.len == 0:
      echo "соединение закрыто"
      break
    echo "получено ", chunk.len, " байт (сырые, зашифрованные)"
    acc.add chunk
    if acc.len >= 64:
      # пробуем расшифровать как intermediate-кадр
      let dec = obf.decrypt(acc)
      dump("расшифровано", dec)
      break
  dump("итого сырых", acc)

waitFor run()
