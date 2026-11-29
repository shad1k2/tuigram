## Логин в Telegram: телефон → код → (2FA облачный пароль).
##
## Методы:
##   auth.sendCode      — запросить код
##   auth.signIn        — войти по коду
##   account.getPassword + auth.checkPassword — второй фактор (SRP)
##
## Всё поверх уже установленного auth_key (см. client.nim).

import std/[asyncdispatch, tables, strutils, options]
import nimcrypto/[sha2, sysrand]
import schema/serial
import schema/tlparser
import api
import client
import crypto/[bn, kdf]

type
  LoginState* = enum
    lsCodeSent, lsAuthorized, lsPasswordNeeded

  LoginResult* = object
    state*: LoginState
    phoneCodeHash*: string
    codeType*: string          ## auth.sentCodeTypeApp / ...Sms / ...Call
    timeout*: int
    authorization*: TlValue    ## auth.authorization (если уже вошли)
    user*: TlValue             ## User внутри authorization

proc strBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = s[i].byte

proc emptyArgs(): seq[(string, TlValue)] = @[]

proc parseAuthResult(v: TlValue): LoginResult =
  ## Разбирает auth.Authorization / auth.authorizationSignUpRequired.
  if v == nil or v.kind != tlObject:
    raise newException(MtprotoError, "пустой ответ авторизации")
  case v.ctorName
  of "auth.authorization":
    result.state = lsAuthorized
    result.authorization = v
    result.user = v.field("user")
  of "auth.authorizationSignUpRequired":
    raise newException(MtprotoError,
      "номер не зарегистрирован в Telegram (нужна регистрация)")
  else:
    raise newException(MtprotoError, "неожиданный ответ: " & v.ctorName)

proc sendCode*(c: Client, schema: TlSchema, apiId: int, apiHash,
               phone: string): Future[LoginResult] {.async.} =
  ## Запрашивает код подтверждения.
  var settings = newTable[string, TlValue]()
  let body = schema.buildNamed("auth.sendCode", [
    ("phone_number", newStr(phone)),
    ("api_id", newInt(apiId.int64)),
    ("api_hash", newStr(apiHash)),
    ("settings", newCtor("codeSettings", settings)),
  ])
  let res = await c.request(body, 30000)
  let v = schema.parseResponse(res)
  if v == nil or v.kind != tlObject:
    raise newException(MtprotoError, "auth.sendCode: пустой ответ")
  case v.ctorName
  of "auth.sentCode":
    result.state = lsCodeSent
    result.phoneCodeHash = v.fieldStr("phone_code_hash")
    let typ = v.field("type")
    if typ != nil:
      result.codeType = typ.ctorName
    result.timeout = int(v.fieldInt("timeout", 0))
  of "auth.sentCodeSuccess":
    return parseAuthResult(v.field("authorization"))
  else:
    raise newException(MtprotoError, "auth.sendCode: " & v.ctorName)

proc signIn*(c: Client, schema: TlSchema, phone, phoneCodeHash,
             code: string): Future[LoginResult] {.async.} =
  ## Вход по коду из SMS/приложения. Если включён 2FA — вернёт
  ## state=lsPasswordNeeded (без исключения).
  let body = schema.buildNamed("auth.signIn", [
    ("phone_number", newStr(phone)),
    ("phone_code_hash", newStr(phoneCodeHash)),
    ("phone_code", newStr(code)),
  ])
  try:
    let res = await c.request(body, 30000)
    let v = schema.parseResponse(res)
    result = parseAuthResult(v)
  except RpcError as e:
    if e.error == "SESSION_PASSWORD_NEEDED":
      result.state = lsPasswordNeeded
    else:
      raise

proc getPasswordInfo*(c: Client, schema: TlSchema): Future[TlValue] {.async.} =
  ## account.password: параметры SRP (p, g, salt1/2, srp_B, srp_id).
  let body = schema.buildNamed("account.getPassword", emptyArgs())
  let res = await c.request(body, 30000)
  result = schema.parseResponse(res)

proc cloudPasswordHash*(salt1, salt2: seq[byte],
                        password: string): seq[byte] =
  ## Алгоритм Telegram (см. telethon/password.py compute_hash):
  ##   h1 = SHA256(salt1 + password + salt1)
  ##   h2 = SHA256(salt2 + h1 + salt2)
  ##   h3 = PBKDF2-HMAC-SHA512(h2, salt1, 100000)
  ##   return SHA256(salt2 + h3 + salt2)
  let pw = strBytes(password)
  var in1 = salt1
  in1.add pw
  in1.add salt1
  let h1 = sha256.digest(in1)
  var in2 = salt2
  for b in h1.data: in2.add b
  in2.add salt2
  let h2 = sha256.digest(in2)
  let h3 = pbkdf2Sha512(h2.data, salt1, 100000, 64)
  var in4 = salt2
  in4.add h3
  in4.add salt2
  let h4 = sha256.digest(in4)
  result = newSeq[byte](32)
  for i in 0 ..< 32:
    result[i] = h4.data[i]

proc computeSrpCheck*(pBytes, salt1, salt2: seq[byte], gVal: int,
                      srpB: seq[byte], password: string):
    tuple[a: seq[byte], m1: seq[byte]] =
  ## SRP-доказательство для auth.checkPassword.
  let p = bn.fromBytes(pBytes)
  let g = bn.fromU64(gVal.uint64)
  let x = bn.fromBytes(cloudPasswordHash(salt1, salt2, password))

  let gx = g.modExp(x, p)
  let pForHash = p.toBytes(256)
  let gForHash = g.toBytes(256)
  let bForHash = srpB                 # уже 256 байт от сервера

  let kHash = sha256.digest(pForHash & gForHash)
  var kRaw = newSeq[byte](32)
  for i in 0 ..< 32: kRaw[i] = kHash.data[i]
  let k = bn.fromBytes(kRaw)
  let kgx = k.mulMod(gx, p)
  let B = bn.fromBytes(srpB)
  let gb = B.subMod(kgx, p)

  # случайное a (256 байт) и A = g^a mod p
  var aRaw = newSeq[byte](256)
  discard randomBytes(aRaw)
  let a = bn.fromBytes(aRaw)
  let A = g.modExp(a, p)
  let aForHash = A.toBytes(256)

  let uHash = sha256.digest(aForHash & bForHash)
  var uRaw = newSeq[byte](32)
  for i in 0 ..< 32: uRaw[i] = uHash.data[i]
  let u = bn.fromBytes(uRaw)

  let ux = u.mul(x)
  let aUx = a.add(ux)
  let S = gb.modExp(aUx, p)
  let sForHash = S.toBytes(256)
  let kSession = sha256.digest(sForHash)

  # M1 = SHA256( (SHA256(p) xor SHA256(g)) + SHA256(salt1) +
  #              SHA256(salt2) + A + B + K )
  let hP = sha256.digest(pForHash)
  let hG = sha256.digest(gForHash)
  var m1in = newSeq[byte](32)
  for i in 0 ..< 32:
    m1in[i] = hP.data[i] xor hG.data[i]
  let hS1 = sha256.digest(salt1)
  let hS2 = sha256.digest(salt2)
  for b in hS1.data: m1in.add b
  for b in hS2.data: m1in.add b
  m1in.add aForHash
  m1in.add bForHash
  for b in kSession.data: m1in.add b
  let m1 = sha256.digest(m1in)

  result.a = aForHash
  result.m1 = newSeq[byte](32)
  for i in 0 ..< 32:
    result.m1[i] = m1.data[i]

proc checkPassword*(c: Client, schema: TlSchema,
                    password: string): Future[LoginResult] {.async.} =
  ## Второй фактор: облачный пароль.
  let pw = await c.getPasswordInfo(schema)
  if pw == nil or pw.kind != tlObject:
    raise newException(MtprotoError, "account.getPassword: пустой ответ")
  if not pw.fieldBool("has_password"):
    raise newException(MtprotoError, "2FA не включён (has_password=false)")

  let algo = pw.field("current_algo")
  if algo == nil or algo.kind != tlObject or
     algo.ctorName != "passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow":
    raise newException(MtprotoError, "неподдерживаемый KDF пароля")

  proc fbytes(v: TlValue, name: string): seq[byte] =
    let f = v.field(name)
    if f == nil: return @[]
    strBytes(f.strVal)

  let pBytes = fbytes(algo, "p")
  let salt1 = fbytes(algo, "salt1")
  let salt2 = fbytes(algo, "salt2")
  let gVal = int(algo.fieldInt("g", 2))
  let srpB = fbytes(pw, "srp_B")
  let srpId = pw.fieldInt("srp_id", 0)
  if pBytes.len == 0 or salt1.len == 0 or srpB.len == 0:
    raise newException(MtprotoError, "SRP: неполные параметры от сервера")

  let (aBytes, m1) = computeSrpCheck(pBytes, salt1, salt2, gVal, srpB, password)

  var args = newTable[string, TlValue]()
  args["srp_id"] = newLong(srpId)
  args["A"] = newBytes(cast[string](aBytes))
  args["M1"] = newBytes(cast[string](m1))
  let body = schema.buildNamed("auth.checkPassword", [
    ("password", newCtor("inputCheckPasswordSRP", args)),
  ])
  let res = await c.request(body, 30000)
  let v = schema.parseResponse(res)
  result = parseAuthResult(v)