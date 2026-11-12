## Auth key: рукопожатие Диффи-Хеллмана с Telegram.
## Спека: core.telegram.org/mtproto/security_guidelines
##        core.telegram.org/mtproto/auth_key
##
## req_pq_multi → factorize pq → req_DH_params (RSA) →
## server_DH_params_ok → set_client_DH_params → auth_key
##
## РЕФЕРЕНС CRC-конструкторов (сверить с mtproto.tl!):
##   req_pq_multi     #be7e8ef1
##   ResPQ            #05162463
##   p_q_inner_data   #83c95aec
##   req_DH_params    #d712e4be
##   server_DH_params_ok  #d0e8075c
##   server_DH_inner_data #b5890dba
##   client_DH_inner_data #a2173ded
##   set_client_DH_params #f5045f97
##   dh_gen_ok         #3bcbccae

import std/[os, strutils, sequtils, endians, asyncdispatch]
import nimcrypto/[sha, sha2, sysrand]
import conn, config, endpoints
import schema/serial
import crypto/[bn, ige, rsa]

type
  AuthKey* = object
    key*: seq[byte]       ## 256 байт DH-результата
    id*: array[8, byte]   ## auth_key_id = SHA1(key)[12:20]
    serverSalt*: uint64
    auxHash*: array[8, byte]

  AuthError* = object of CatchableError

const
  cReqPqMulti*     = 0xbe7e8ef1'u32
  cResPq*          = 0x05162463'u32
  cPqInnerData*    = 0x83c95aec'u32
  cReqDhParams*    = 0xd712e4be'u32
  cServerDhOk*     = 0xd0e8075c'u32
  cServerDhInner*  = 0xb5890dba'u32
  cClientDhInner*  = 0xa2173ded'u32
  cSetClientDh*    = 0xf5045f97'u32
  cDhGenOk*        = 0x3bcbccae'u32

# ---------- pq ----------

# Рабочая версия: rho с u64 gcd — надёжнее и проще.
proc factorizePqU64*(pq: uint64): tuple[p, q: uint64] =
  if pq mod 2 == 0:
    return (2'u64, pq div 2)
  proc mulmod(a, b, m: uint64): uint64 =
    # __uint128 есть в gcc — используем emit
    var r: uint64
    {.emit: "`r` = (unsigned long)(((unsigned __int128)`a` * (unsigned __int128)`b`) % (unsigned __int128)`m`);".}
    r
  proc gcd(a, b: uint64): uint64 =
    var (x, y) = (a, b)
    while y != 0:
      (x, y) = (y, x mod y)
    x
  var c = 1'u64
  while true:
    var x = 2'u64
    var y = 2'u64
    var d = 1'u64
    while d == 1:
      x = (mulmod(x, x, pq) + c) mod pq
      y = (mulmod(y, y, pq) + c) mod pq
      y = (mulmod(y, y, pq) + c) mod pq
      d = gcd(if x > y: x - y else: y - x, pq)
    if d != pq:
      return (d, pq div d)
    c.inc

# ---------- helpers ----------

proc leBytes(v: uint64): seq[byte] =
  var a: array[8, byte]
  littleEndian64(addr a[0], unsafeAddr v)
  @a

proc bytesToU64Le(b: openArray[byte]): uint64 =
  var a: array[8, byte]
  for i in 0 ..< min(8, b.len):
    a[i] = b[i]
  littleEndian64(addr result, addr a[0])

proc bytesToU64Le(s: string): uint64 =
  ## TL-строка — это те же байты, только char вместо byte.
  var a: array[8, byte]
  for i in 0 ..< min(8, s.len):
    a[i] = s[i].byte
  littleEndian64(addr result, addr a[0])

proc strToBytes(s: string): seq[byte] =
  ## TL-строка → байты.
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = s[i].byte

proc fingerprintMatch(fpLong: uint64, fp: array[8, byte]): bool =
  ## fingerprints в схеме — long (LE при сериализации).
  ## SHA1-slice байты сравниваем big-endian'ом с long'ом.
  let bytes = leBytes(fpLong)
  for i in 0 ..< 8:
    if bytes[7 - i] != fp[i]:
      return false
  true

proc tmpAesKeys(newNonce, serverNonce: openArray[byte]):
    tuple[key: array[32, byte], iv: array[32, byte]] =
  ## MTProto 2.0:
  ##   tmp_key = SHA256(new_nonce ++ server_nonce)
  ##   tmp_iv  = SHA256(server_nonce ++ new_nonce)
  ## TODO: сверить на живом handshake (1.0 брал SHA1, iv мог быть 32б с нулями)
  var m1, m2: seq[byte]
  m1.add newNonce; m1.add serverNonce
  m2.add serverNonce; m2.add newNonce
  let h1 = sha256.digest(m1)
  let h2 = sha256.digest(m2)
  for i in 0 ..< 32:
    result.key[i] = h1.data[i]
    result.iv[i] = h2.data[i]

# ---------- main flow ----------

proc createAuthKey*(c: Conn, keys: seq[RsaKey] = @[]): Future[AuthKey] {.async.} =
  var nonce: array[16, byte]
  var serverNonce: array[16, byte]
  var newNonce: array[32, byte]

  # --- 1. req_pq_multi ---
  discard randomBytes(nonce)
  var w: TlWriter
  w.writeConstructor cReqPqMulti
  w.writeBytes nonce
  await c.sendMsg(w.buf)

  let resFrame = await c.recvMsg()
  var r: TlReader
  r.buf = resFrame
  if r.readConstructor != cResPq:
    raise newException(AuthError, "ожидали ResPQ")
  let respNonce = r.readBytes(16)
  for i in 0 ..< 16: doAssert respNonce[i] == nonce[i]
  for i, b in r.readBytes(16): serverNonce[i] = b
  let pqBytes = r.readString()
  doAssert pqBytes.len == 8
  let pq = bytesToU64Le(pqBytes)

  # fingerprints: Vector<long>
  if r.readConstructor != 0x15c4b51c'u32:
    raise newException(AuthError, "ожидали Vector<long>")
  let fpCount = r.readInt()
  var fps: seq[uint64] = @[]
  for i in 0 ..< fpCount:
    let raw = r.readBytes(8)
    var v: uint64
    var a: array[8, byte]
    for j in 0 ..< 8: a[j] = raw[j]
    littleEndian64(addr v, addr a[0])
    fps.add v

  # --- 2. factorize ---
  let (p64, q64) = factorizePqU64(pq)
  doAssert p64 * q64 == pq and p64 <= q64
  let pBytes = leBytes(p64)
  let qBytes = leBytes(q64)

  # --- 3. RSA ключ по fingerprint ---
  if keys.len == 0:
    raise newException(AuthError,
      "нет RSA ключей: положи PEM в schema/rsa_keys/ (make rsa-keys)")
  var theKey: RsaKey
  var found = false
  for k in keys:
    for fp in fps:
      if fingerprintMatch(fp, k.fingerprint):
        theKey = k
        found = true
  if not found:
    raise newException(AuthError, "ключ по fingerprint не найден")

  # --- 4. p_q_inner_data → req_DH_params ---
  discard randomBytes(newNonce)
  var w2: TlWriter
  w2.writeConstructor cPqInnerData
  w2.writeString pqBytes
  w2.writeBytes pBytes
  w2.writeBytes qBytes
  w2.writeBytes nonce
  w2.writeBytes serverNonce
  w2.writeBytes newNonce
  let serialized = w2.buf
  let hashed = sha1.digest(serialized).data
  var payload: seq[byte] = @hashed
  payload.add serialized

  var w3: TlWriter
  w3.writeConstructor cReqDhParams
  w3.writeBytes nonce
  w3.writeBytes serverNonce
  w3.writeBytes pBytes
  w3.writeBytes qBytes
  w3.writeLong cast[int64](fps[0]) # fingerprint выбранного ключа
  w3.writeString theKey.encryptPadded(payload)
  await c.sendMsg(w3.buf)

  # --- 5. server_DH_params_ok → IGE(tmp) ---
  let dhFrame = await c.recvMsg()
  var r2: TlReader
  r2.buf = dhFrame
  let ctor2 = r2.readConstructor
  if ctor2 != cServerDhOk:
    raise newException(AuthError, "server_DH_params не ok: " & ctor2.toHex)
  let n2 = r2.readBytes(16)
  let sn2 = r2.readBytes(16)
  let encrypted = r2.readString()

  var dec = newSeq[byte](encrypted.len)
  for i in 0 ..< encrypted.len:
    dec[i] = encrypted[i].byte
  let (tkey, tiv) = tmpAesKeys(newNonce, serverNonce)
  igeDecrypt(tkey, tiv, dec)

  var r3: TlReader
  r3.buf = dec
  if r3.readConstructor != cServerDhInner:
    raise newException(AuthError, "ожидали server_DH_inner_data")
  discard r3.readBytes(16) # nonce
  discard r3.readBytes(16) # server_nonce
  let g = r3.readInt().uint
  let dhPrime = r3.readString()
  let gA = r3.readString()

  doAssert dhPrime.len == 256 and gA.len == 256

  let bnPrime = bn.fromBytes(strToBytes(dhPrime))
  let bnG = bn.fromU64(g.uint64)
  let bnGa = bn.fromBytes(strToBytes(gA))

  # --- 6. g_b → set_client_DH_params ---
  var bRaw: array[256, byte]
  discard randomBytes(bRaw)
  let bnB = bn.fromBytes(bRaw)
  let gb = bnG.modExp(bnB, bnPrime)

  var w4: TlWriter
  w4.writeConstructor cClientDhInner
  w4.writeBytes nonce
  w4.writeBytes serverNonce
  w4.writeBytes newNonce
  w4.writeLong 0 # retry_id
  w4.writeBytes gb.toBytes(256)
  let s2 = w4.buf
  var payload2: seq[byte] = @[]
  let sha1Digest = sha1.digest(s2)
  for i in 0 ..< 20:
    payload2.add sha1Digest.data[i]
  payload2.add s2
  # паддинг до кратности 16
  let pad2 = (16 - payload2.len mod 16) mod 16
  if pad2 > 0:
    var rnd = newSeq[byte](pad2)
    discard randomBytes(rnd)
    payload2.add rnd
  igeEncrypt(tkey, tiv, payload2)

  var w5: TlWriter
  w5.writeConstructor cSetClientDh
  w5.writeBytes nonce
  w5.writeBytes serverNonce
  w5.writeBytes payload2
  await c.sendMsg(w5.buf)

  let okFrame = await c.recvMsg()
  var r4: TlReader
  r4.buf = okFrame
  if r4.readConstructor != cDhGenOk:
    raise newException(AuthError, "DH не сгенерился")

  # --- 7. auth_key = g_a^b mod prime ---
  let authKeyBytes = bnGa.modExp(bnB, bnPrime).toBytes(256)
  var h = sha1.digest(authKeyBytes).data
  var ak = AuthKey(key: authKeyBytes)
  for i in 0 ..< 8:
    ak.id[i] = h[12 + i]
    ak.auxHash[i] = h[0 + i]
  # server_salt = new_nonce XOR server_nonce (первые 8 байт)
  var saltB: array[8, byte]
  for i in 0 ..< 8:
    saltB[i] = newNonce[i] xor serverNonce[i]
  var salt: uint64
  littleEndian64(addr salt, addr saltB[0])
  ak.serverSalt = salt
  return ak

proc bnFromBytes*(data: openArray[byte]): Bn = bn.fromBytes(data)
