## Крипто-конверт MTProto 2.0 — шифрование сообщений auth_key'ем.
## Спека: core.telegram.org/mtproto/service_messages_about_messages
##        + "Encrypting and Decrypting messages"
##
## Формат исходящего:
##   auth_key_id (8) | msg_key (16) | IGE-шифрованный payload
## Внутри payload:
##   salt(8) | session_id(8) | msg_id(8 LE) | seq_no(4) | len(4) | тело | padding
## Длина шифруемого — кратна 16 (паддинг 12..1024 рандомных байт).
##
## ВНИМАНИЕ: константы выведения aes_key/aes_iv держим по спеке
## MTProto 2.0 (SHA-256), при первом живом handshake сверить с докой.

import std/[endians, sequtils]
import nimcrypto/[sha, sha2, sysrand]
import crypto/ige

type
  SecureError* = object of CatchableError

const
  keyXClient* = 0 ## x=0 клиент→сервер, x=8 сервер→клиент

proc msgKeyFor*(authKey: openArray[byte], plaintext: openArray[byte]): array[16, byte] =
  ## msg_key = SHA256(auth_key[88..120] ++ plaintext)[8..24]
  var m: seq[byte]
  m.add authKey[88 .. 120 - 1]
  m.add plaintext
  let h = sha256.digest(m)
  for i in 0 ..< 16:
    result[i] = h.data[8 + i]

proc deriveAesKeyIv*(authKey: openArray[byte], msgKey: openArray[byte],
                     x: int): tuple[key: array[32, byte], iv: array[32, byte]] =
  ## aes_key  = SHA256(msg_key ++ auth_key[x..x+36])   ++ SHA256(auth_key[x+40..x+76] ++ msg_key)
  ## aes_iv   = SHA256(msg_key ++ auth_key[x+8..x+44]) ++ SHA256(auth_key[x+48..x+84] ++ msg_key)
  let ak = @authKey
  let mk = @msgKey
  let h1 = sha256.digest(mk & ak[x ..< x + 36])
  let h2 = sha256.digest(ak[x + 40 ..< x + 76] & mk)
  let h3 = sha256.digest(mk & ak[x + 8 ..< x + 44])
  let h4 = sha256.digest(ak[x + 48 ..< x + 84] & mk)
  for i in 0 ..< 32:
    result.key[i] = h1.data[i]
    result.iv[i] = h3.data[i]
  # добор: key = (h1 ++ h2)[0:32], iv = (h3 ++ h4)[0:32] — первые 16 байт h4 достраивают iv
  for i in 0 ..< 16:
    result.iv[16 + i] = h4.data[i]

proc le64(v: uint64): array[8, byte] =
  littleEndian64(addr result[0], unsafeAddr v)

proc le32(v: uint32): array[4, byte] =
  littleEndian32(addr result[0], unsafeAddr v)

proc buildInner*(salt, sessionId: uint64, msgId: uint64, seqNo: uint32,
                 payload: seq[byte]): seq[byte] =
  ## salt ++ session ++ msg_id ++ seq_no ++ len ++ payload
  result.add le64(salt)
  result.add le64(sessionId)
  result.add le64(msgId)
  result.add le32(seqNo)
  result.add le32(payload.len.uint32)
  result.add payload

proc encryptEnvelope*(authKey: openArray[byte], salt, sessionId: uint64,
                      msgId: uint64, seqNo: uint32,
                      payload: seq[byte]): seq[byte] =
  ## auth_key_id ++ msg_key ++ IGE(внутренности)
  var inner = buildInner(salt, sessionId, msgId, seqNo, payload)
  # паддинг: 12+ рандомных байт, длина кратна 16
  let rem = (inner.len + 12) mod 16
  let padLen = 12 + (if rem == 0: 0 else: 16 - rem)
  var pad = newSeq[byte](padLen)
  discard randomBytes(pad)
  inner.add pad

  let authKeyId = sha1.digest(@authKey).data[12 .. 20 - 1]
  let mk = msgKeyFor(authKey, inner)
  let (key, iv) = deriveAesKeyIv(authKey, mk, keyXClient)

  result.add authKeyId
  result.add mk
  var enc = inner
  igeEncrypt(key, iv, enc)
  result.add enc

proc decryptEnvelope*(authKey: openArray[byte], data: openArray[byte]):
    tuple[salt, sessionId, msgId: uint64, seqNo: uint32, body: seq[byte]] =
  ## Обратное; проверяем auth_key_id, вычисляем msg_key заново (x=8).
  doAssert data.len >= 8 + 16 + 16
  let ak = @authKey
  let src = @data
  let authKeyId = sha1.digest(ak).data[12 .. 20 - 1]
  for i in 0 ..< 8:
    doAssert src[i] == authKeyId[i], "auth_key_id не совпал"

  var mk: array[16, byte]
  for i in 0 ..< 16:
    mk[i] = src[8 + i]

  var enc = src[24 .. ^1]
  doAssert enc.len mod 16 == 0
  let (key, iv) = deriveAesKeyIv(ak, mk, 8) # x=8 — сервер→клиент
  igeDecrypt(key, iv, enc)

  # msg_key должен совпасть с вычисленным из расшифрованного
  let check = msgKeyFor(ak, enc)
  for i in 0 ..< 16:
    doAssert check[i] == mk[i], "msg_key verification failed"

  var mid: array[8, byte]
  var sn: array[4, byte]
  var ln: array[4, byte]
  for i in 0 ..< 8: mid[i] = enc[16 + i]
  for i in 0 ..< 4: sn[i] = enc[24 + i]
  for i in 0 ..< 4: ln[i] = enc[28 + i]
  var msgId: uint64
  var seqNo: uint32
  var bodyLen: uint32
  littleEndian64(addr msgId, addr mid[0])
  littleEndian32(addr seqNo, addr sn[0])
  littleEndian32(addr bodyLen, addr ln[0])
  result.salt = cast[uint64](enc[0]) or (cast[uint64](enc[1]) shl 8)
  result.sessionId = cast[uint64](enc[8]) or (cast[uint64](enc[9]) shl 8)
  result.msgId = msgId
  result.seqNo = seqNo
  result.body = enc[32 ..< 32 + bodyLen.int]
