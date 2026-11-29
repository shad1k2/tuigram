## RSA-шифрование для req_DH_params (публичные ключи Telegram).
## Спека: core.telegram.org/mtproto/security_guidelines#rsa
##
## ВАЖНО: Telegram НЕ использует PKCS#1-паддинг OpenSSL.
## Блок готовится вручную (256 байт):
##   0x00 ++ data_with_hash(192) ++ random(63)
## где data_with_hash = SHA1(data) ++ data
## и шифруется «сырым» RSA: c = m^e mod n.
## Fingerprint = SHA1(DER-ключа)[12:20]

{.passL: "-lcrypto".}

import std/[os, strutils, base64, sequtils, algorithm]
import nimcrypto/[sha, sysrand]
import bn

type
  Bio = distinct pointer
  Rsa = distinct pointer

type
  RsaKey* = object
    rsa*: Rsa
    n*: Bn               ## модуль
    e*: Bn               ## публичная экспонента
    fingerprint*: array[8, byte]

  RsaError* = object of CatchableError

proc bioNewMemBuf(buf: ptr byte, len: cint): Bio {.
    importc: "BIO_new_mem_buf", header: "<openssl/bio.h>".}
proc bioFreeAll(b: Bio) {.importc: "BIO_free_all", header: "<openssl/bio.h>".}

proc pemReadRsaPublicKey(bp: Bio, x: pointer, cb: pointer, u: pointer): Rsa {.
    importc: "PEM_read_bio_RSAPublicKey", header: "<openssl/pem.h>".}

proc rsaGet0(r: Rsa, nOut: pointer, eOut: pointer, dOut: pointer) {.
    importc: "RSA_get0_key", header: "<openssl/rsa.h>".}

proc i2dRsaPublicKey(r: Rsa, outp: ptr ptr byte): cint {.
    importc: "i2d_RSAPublicKey", header: "<openssl/rsa.h>".}

proc derOf(r: Rsa): seq[byte] =
  var der: ptr byte
  let n = i2dRsaPublicKey(r, addr der)
  if n <= 0:
    raise newException(RsaError, "i2d_RSAPublicKey failed")
  result = newSeq[byte](n)
  copyMem(addr result[0], der, n)
  {.emit: "OPENSSL_free(`der`);".}

proc fingerprintOf(der: seq[byte]): array[8, byte] =
  let h = sha1.digest(der)
  for i in 0 ..< 8:
    result[i] = h.data[i + 12]

proc tlWriteString(buf: var seq[byte], s: seq[byte]) =
  ## TL-строка: 1 байт длины (или 254 + 3 байта) + данные + паддинг.
  let n = s.len
  var prefixLen = 1
  if n < 254:
    buf.add n.byte
  else:
    buf.add 254.byte
    buf.add (n and 0xff).byte
    buf.add ((n shr 8) and 0xff).byte
    buf.add ((n shr 16) and 0xff).byte
    prefixLen = 4
  buf.add s
  let pad = (4 - ((n + prefixLen) mod 4)) mod 4
  for i in 0 ..< pad:
    buf.add 0'u8

proc tlRsaPublicKey*(n, e: seq[byte]): seq[byte] =
  ## TL-сериализация rsa_public_key (n:string e:string) — именно она
  ## хешируется при вычислении fingerprint (как в tdlib: RSA::get_fingerprint).
  result = @[0x06'u8, 0xf9'u8, 0xe0'u8, 0xb9'u8]   # rsa_public_key, LE
  result.tlWriteString(n)
  result.tlWriteString(e)

proc bnToBytes*(a: Bn): seq[byte] =
  ## BIGNUM → минимальное представление без ведущих нулей.
  let n = bnNumBytes(a).int
  if n <= 0:
    return @[]
  result = newSeq[byte](n)
  discard bn2bin(a, addr result[0])

proc loadRsaKeyPem*(pem: string): RsaKey =
  ## Ключ приходит в PKCS#1 PEM ("-----BEGIN RSA PUBLIC KEY-----")
  let bio = bioNewMemBuf(cast[ptr byte](unsafeAddr pem[0]), pem.len.cint)
  defer: bioFreeAll(bio)
  let r = pemReadRsaPublicKey(bio, nil, nil, nil)
  if cast[pointer](r) == nil:
    raise newException(RsaError, "не удалось распарсить PEM RSA-ключа")
  var nPtr, ePtr, dPtr: Bn
  rsaGet0(r, cast[pointer](addr nPtr), cast[pointer](addr ePtr),
          cast[pointer](addr dPtr))
  result.n = nPtr
  result.e = ePtr
  # fingerprint = SHA1(TL(n) ++ TL(e))[12:20]  (последние 8 байт)
  # ВНИМАНИЕ: конструктор в хеш НЕ входит.
  var tlKey: seq[byte] = @[]
  tlKey.tlWriteString(bnToBytes(nPtr))
  tlKey.tlWriteString(bnToBytes(ePtr))
  let h = sha1.digest(tlKey)
  for i in 0 ..< 8:
    result.fingerprint[i] = h.data[i + 12]

proc loadRsaKeysDir*(dir: string): seq[RsaKey] =
  ## schema/rsa_keys/*.pem (или *.pub) — официальные ключи Telegram
  if dirExists dir:
    var files: seq[string] = @[]
    for ext in ["*.pem", "*.pub"]:
      for f in walkFiles(dir & "/" & ext):
        files.add f
    files.sort()
    for f in files:
      try:
        result.add loadRsaKeyPem(readFile(f))
      except CatchableError as e:
        stderr.writeLine("rsa: не удалось загрузить " & f & ": " & e.msg)

proc hasFingerprint*(key: RsaKey, fp: openArray[byte]): bool =
  for i in 0 ..< 8:
    if key.fingerprint[i] != fp[i]:
      return false
  true

proc encryptRaw*(key: RsaKey, blk: seq[byte]): seq[byte] =
  ## Сырое RSA: c = m^e mod n, результат — 256 байт.
  doAssert blk.len == 256
  let m = bn.fromBytes(blk)
  let c = m.modExp(key.e, key.n)
  result = c.toBytes(256)

proc encryptForMtproto*(key: RsaKey, data: seq[byte]): seq[byte] =
  ## data — сериализованный p_q_inner_data.
  ## Возвращает 256-байтовый блок, готовый к encryptRaw.
  var dataWithHash = newSeq[byte](20)
  let digest = sha1.digest(data)
  for i in 0 ..< 20:
    dataWithHash[i] = digest.data[i]
  dataWithHash.add data
  doAssert dataWithHash.len <= 192, "data_with_hash должен влезать в 192 байта"
  var blk = newSeq[byte](256)
  blk[0] = 0
  for i in 0 ..< dataWithHash.len:
    blk[1 + i] = dataWithHash[i]
  # остальное — случайный мусор (паддинг в стиле Telegram)
  var tail = newSeq[byte](256 - 1 - dataWithHash.len)
  discard randomBytes(tail)
  for i in 0 ..< tail.len:
    blk[1 + dataWithHash.len + i] = tail[i]
  result = key.encryptRaw(blk)

proc encryptPadded*(key: RsaKey, data: seq[byte]): string =
  ## То же, что encryptForMtproto, но строкой (для TL-сериализации).
  let enc = key.encryptForMtproto(data)
  result = newString(enc.len)
  for i in 0 ..< enc.len:
    result[i] = char(enc[i])
