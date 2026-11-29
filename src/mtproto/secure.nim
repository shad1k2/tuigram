## Крипто-конверт MTProto 2.0 — шифрование сообщений auth_key'ем.
## Спека: core.telegram.org/mtproto/description
##        + core.telegram.org/mtproto/security_guidelines
##
## Формат исходящего:
##   auth_key_id (8) | msg_key (16) | IGE-шифрованный payload
## Внутри payload:
##   salt(8) | session_id(8) | msg_id(8 LE) | seq_no(4) | len(4) | тело | padding
##
## Ключи по спеке (x = 0 для client->server, x = 8 для server->client):
##   msg_key_large = SHA256(auth_key[88+x .. 88+x+32] + plaintext + padding)
##   msg_key      = msg_key_large[8 .. 8+16]
##   sha256_a     = SHA256(msg_key + auth_key[x .. x+36])
##   sha256_b     = SHA256(auth_key[40+x .. 40+x+36] + msg_key)
##   aes_key      = sha256_a[0:8]  ++ sha256_b[8:24] ++ sha256_a[24:32]
##   aes_iv       = sha256_b[0:8]  ++ sha256_a[8:24] ++ sha256_b[24:32]
##
## ВНИМАНИЕ: msg_key считается ПОСЛЕ добавления padding'а — это ключевое
## отличие MTProto 2.0 от 1.0 (в 1.0 padding не участвовал в хеше).

import std/[endians]
import nimcrypto/[sha, sha2, sysrand]
import crypto/ige

type
  SecureError* = object of CatchableError

const
  keyXClient* = 0        ## x=0 клиент→сервер
  keyXServer* = 8        ## x=8 сервер→клиент
  minPadding* = 12       ## MTProto 2.0: 12..1024 байт padding'а
  maxPadding* = 1024

proc msgKeyFor*(authKey: openArray[byte], plaintext: openArray[byte],
                x: int = keyXClient): array[16, byte] =
  ## msg_key = средние 128 бит SHA256(auth_key[88+x..] + plaintext).
  ## plaintext здесь — УЖЕ с padding'ом.
  var m: seq[byte]
  m.add authKey[88 + x .. 88 + x + 32 - 1]
  m.add plaintext
  let h = sha256.digest(m)
  for i in 0 ..< 16:
    result[i] = h.data[8 + i]

proc deriveAesKeyIv*(authKey: openArray[byte], msgKey: openArray[byte],
                     x: int = keyXClient):
                     tuple[key: array[32, byte], iv: array[32, byte]] =
  ## aes_key и aes_iv по формулам спеки (см. шапку файла).
  var mk: seq[byte]
  mk.add msgKey
  var partA: seq[byte]
  partA.add authKey[x .. x + 36 - 1]
  let shaA = sha256.digest(mk & partA)

  var partB: seq[byte]
  partB.add authKey[40 + x .. 40 + x + 36 - 1]
  partB.add msgKey
  let shaB = sha256.digest(partB)

  # aes_key = sha256_a[0:8] ++ sha256_b[8:24] ++ sha256_a[24:32]
  # ВНИМАНИЕ: средний кусок — 16 байт, раньше здесь копировалось только 8
  # и в ключе оставались нули (сервер не мог расшифровать сообщение).
  for i in 0 ..< 8:
    result.key[i] = shaA.data[i]
  for i in 0 ..< 16:
    result.key[8 + i] = shaB.data[8 + i]
  for i in 0 ..< 8:
    result.key[24 + i] = shaA.data[24 + i]
  # aes_iv = sha256_b[0:8] ++ sha256_a[8:24] ++ sha256_b[24:32]
  for i in 0 ..< 8:
    result.iv[i] = shaB.data[i]
  for i in 0 ..< 16:
    result.iv[8 + i] = shaA.data[8 + i]
  for i in 0 ..< 8:
    result.iv[24 + i] = shaB.data[24 + i]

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

proc addPadding*(data: var seq[byte]) =
  ## Добавляет 12..1024 байт padding'а так, чтобы длина стала кратна 16.
  ## Значения padding'а случайны (в MTProto 2.0 padding не обнулён).
  let rem = (data.len + minPadding) mod 16
  var padLen = minPadding
  if rem != 0:
    padLen += 16 - rem
  if padLen > maxPadding:
    padLen = minPadding
  var pad = newSeq[byte](padLen)
  discard randomBytes(pad)
  data.add pad

proc encryptEnvelope*(authKey: openArray[byte], salt, sessionId: uint64,
                      msgId: uint64, seqNo: uint32,
                      payload: seq[byte], x: int = keyXClient): seq[byte] =
  ## auth_key_id ++ msg_key ++ IGE(внутренности)
  ## x = keyXClient для исходящих, keyXServer — для серверных (тесты).
  var inner = buildInner(salt, sessionId, msgId, seqNo, payload)
  # padding добавляется ДО вычисления msg_key (MTProto 2.0)
  inner.addPadding()

  let authKeyId = sha1.digest(@authKey).data[12 .. 20 - 1]
  let mk = msgKeyFor(authKey, inner, x)
  let (key, iv) = deriveAesKeyIv(authKey, mk, x)

  result.add authKeyId
  result.add mk
  var enc = inner
  igeEncrypt(key, iv, enc)
  result.add enc

proc decryptEnvelope*(authKey: openArray[byte], data: openArray[byte],
                      x: int = keyXServer):
    tuple[salt, sessionId, msgId: uint64, seqNo: uint32, body: seq[byte]] =
  ## Обратное; проверяем auth_key_id и msg_key.
  ## x = keyXServer для входящих к клиенту, keyXClient — для исходящих.
  ## Ошибки — SecureError (CatchableError), а не AssertionDefect: неверный
  ## пакет не должен ронять процесс.
  if data.len < 8 + 16 + 16:
    raise newException(SecureError, "слишком короткий конверт")
  let ak = @authKey
  let src = @data
  let authKeyId = sha1.digest(ak).data[12 .. 20 - 1]
  for i in 0 ..< 8:
    if src[i] != authKeyId[i]:
      raise newException(SecureError, "auth_key_id не совпал")

  var mk: array[16, byte]
  for i in 0 ..< 16:
    mk[i] = src[8 + i]

  var enc = src[24 .. ^1]
  if enc.len mod 16 != 0:
    raise newException(SecureError, "длина шифротекста не кратна 16")
  let (key, iv) = deriveAesKeyIv(ak, mk, x)
  igeDecrypt(key, iv, enc)

  # msg_key должен совпасть с вычисленным из РАСШИФРОВАННЫХ данных
  let check = msgKeyFor(ak, enc, x)
  for i in 0 ..< 16:
    if check[i] != mk[i]:
      raise newException(SecureError, "msg_key verification failed")

  var mid: array[8, byte]
  var sid: array[8, byte]
  var slt: array[8, byte]
  var sn: array[4, byte]
  var ln: array[4, byte]
  for i in 0 ..< 8: slt[i] = enc[i]
  for i in 0 ..< 8: sid[i] = enc[8 + i]
  for i in 0 ..< 8: mid[i] = enc[16 + i]
  for i in 0 ..< 4: sn[i] = enc[24 + i]
  for i in 0 ..< 4: ln[i] = enc[28 + i]
  var msgId: uint64
  var seqNo: uint32
  var bodyLen: uint32
  littleEndian64(addr msgId, addr mid[0])
  littleEndian32(addr seqNo, addr sn[0])
  littleEndian32(addr bodyLen, addr ln[0])
  littleEndian64(addr result.salt, addr slt[0])
  littleEndian64(addr result.sessionId, addr sid[0])
  result.msgId = msgId
  result.seqNo = seqNo
  if 32 + bodyLen.int > enc.len:
    raise newException(SecureError, "длина тела больше конверта")
  result.body = enc[32 ..< 32 + bodyLen.int]

# --- тесты по векторам из спеки ---
when isMainModule:
  import nimcrypto/sysrand

  var key: array[256, byte]
  discard sysrand.randomBytes(key)

  # 1) msg_key: средние 128 бит SHA256(auth_key[88..120] + plaintext)
  let plain = "hello mtproto"
  var plainBytes: seq[byte]
  for ch in plain:
    plainBytes.add ch.byte
  let mk = msgKeyFor(key, plainBytes)
  var expect: seq[byte]
  expect.add key[88 .. 120 - 1]
  expect.add plainBytes
  let h = sha256.digest(expect)
  for i in 0 ..< 16:
    doAssert mk[i] == h.data[8 + i], "msg_key не совпадает со спекой"

  # 2) aes_key/aes_iv по формулам спеки — проверяем ВСЕ 32 байта
  # (раньше тест смотрел только i<8 и пропустил дыру в key[16:24])
  let (aesKey, aesIv) = deriveAesKeyIv(key, mk, keyXClient)
  var expA: seq[byte]
  expA.add mk
  expA.add key[0 .. 36 - 1]
  let shaA = sha256.digest(expA)
  var expB: seq[byte]
  expB.add key[40 .. 76 - 1]
  expB.add mk
  let shaB = sha256.digest(expB)
  var expKey: array[32, byte]
  var expIv: array[32, byte]
  for i in 0 ..< 8:
    expKey[i] = shaA.data[i]
    expIv[i] = shaB.data[i]
  for i in 0 ..< 16:
    expKey[8 + i] = shaB.data[8 + i]
    expIv[8 + i] = shaA.data[8 + i]
  for i in 0 ..< 8:
    expKey[24 + i] = shaA.data[24 + i]
    expIv[24 + i] = shaB.data[24 + i]
  for i in 0 ..< 32:
    doAssert aesKey[i] == expKey[i], "aes_key[" & $i & "] не совпадает со спекой"
    doAssert aesIv[i] == expIv[i], "aes_iv[" & $i & "] не совпадает со спекой"
  # в ключе не должно быть «дыр» из нулей на стыке кусков
  doAssert aesKey[16 .. 23] != [0'u8, 0, 0, 0, 0, 0, 0, 0]

  # 3) round-trip конверта (направление client→server: x=0 с обеих сторон)
  var payload: seq[byte]
  for ch in "payload body":
    payload.add ch.byte
  let enc = encryptEnvelope(key, 0x1122334455667788'u64, 0x99aabbccddeeff00'u64,
                             0x0102030405060708'u64, 7'u32, payload, keyXClient)
  let dec = decryptEnvelope(key, enc, keyXClient)
  doAssert dec.body == payload
  doAssert dec.seqNo == 7'u32
  doAssert dec.msgId == 0x0102030405060708'u64

  # 4) длина конверта кратна 16 (шифр) и payload попал в тело
  doAssert (enc.len - 24) mod 16 == 0

  # 5) серверное направление (x=8) — тоже самосогласовано
  let encS = encryptEnvelope(key, 1'u64, 2'u64, 3'u64, 1'u32, payload, keyXServer)
  let decS = decryptEnvelope(key, encS, keyXServer)
  doAssert decS.body == payload

  # 6) padding: 12..1024 байт, длина кратна 16
  var inner = buildInner(1'u64, 2'u64, 3'u64, 4'u32, payload)
  let beforeLen = inner.len
  inner.addPadding()
  doAssert inner.len > beforeLen
  doAssert inner.len - beforeLen >= 12
  doAssert inner.len - beforeLen <= 1024
  doAssert inner.len mod 16 == 0

  echo "mtproto secure ok"
