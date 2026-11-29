## Клиент MTProto 2.0: соединение, handshake авторизации, RPC-запросы.
##
## Поток:
##   1. TCP-соединение с DC. Транспорт по умолчанию — обычный intermediate
##      (4 байта длины + payload, в начале — магия 0xeeeeeeee).
##      Обфускация (AES-256-CTR) — опциональный режим: она нужна для
##      WebSocket-транспорта и для обхода блокировок ISP, но не обязательна
##      для прямого TCP (так делают tdlib и Pyrogram).
##   2. Рукопожатие авторизации идёт НЕЗАШИФРОВАННЫМ (auth_key_id = 0):
##      req_pq_multi → факторизация pq → req_DH_params → set_client_DH_params.
##   3. Дальше сообщения шифруются auth_key'ем, запросы идут контейнерами,
##      ответы разбираются по msg_id.
##
## Спека: core.telegram.org/mtproto/description, /auth_key, /mtproto-transports
## Формат незашифрованного сообщения — как в tdlib (NoCryptoStorer.h):
##   auth_key_id(8)=0 | msg_id(8) | size(4) | data | padding
## где size включает padding, а данные кратны 4.

import std/[asyncdispatch, asyncnet, net, strutils, times, endians, options,
            tables, os]
import nimcrypto/[sha, sha2, sysrand]
import schema/serial
import schema/loader
import schema/tlparser
import session
import secure
import obfuscated
import transport
import inflate
import crypto/[bn, rsa, ige]

type
  MtprotoError* = object of CatchableError
  RpcError* = object of MtprotoError
    code*: int
    error*: string

  WireMode* = enum
    ## wmPlain — обычный intermediate (по умолчанию для прямого TCP);
    ## wmObfuscated — с обфускацией (для WS и обхода блокировок).
    wmPlain, wmObfuscated

  Pending* = ref object
    fut*: Future[seq[byte]]
    body*: seq[byte]
    contentRelated*: bool
    msgId*: uint64
    wasInit*: bool           ## тело завёрнуто в initConnection

  Client* = ref object
    sock*: AsyncSocket
    obf*: Obfuscator
    session*: Session
    schema*: TlSchema
    decoder*: FrameDecoder
    dc*: int
    mode*: WireMode
    pendingMagic*: string   ## магия протокола, которую надо дослать
                            ## перед первым кадром (обычный intermediate)
    pending*: Table[int64, Pending]  ## msg_id -> ожидание ответа
    pendingAcks*: seq[uint64]        ## content-related msg_id, ждущие msgs_ack
    updates*: seq[seq[byte]]         ## входящие update-тела для TUI
    # --- initConnection (первый запрос на соединении) ---
    apiId*: int
    deviceModel*: string
    systemVersion*: string
    appVersion*: string
    langCode*: string
    layer*: int                    ## номер TL-слоя для invokeWithLayer
    inited*: bool                    ## соединение уже инициализировано

const
  cReqPqMulti* = 0xbe7e8ef1'u32
  cResPq* = 0x05162463'u32
  cReqDhParams* = 0xd712e4be'u32
  cServerDhOk* = 0xd0e8075c'u32
  cServerDhInner* = 0xb5890dba'u32
  cClientDhInner* = 0x6643b654'u32
  cSetClientDh* = 0xf5045f1f'u32
  cDhGenOk* = 0x3bcbf734'u32
  cDhGenRetry* = 0x46dc1fb9'u32
  cDhGenFail* = 0xa69dae02'u32
  cVectorLong* = 0x1cb5c415'u32
  cRpcResult* = 0xf35c6d01'u32
  cRpcError* = 0x2144ca19'u32
  cNewSessionCreated* = 0x9ec20908'u32
  cPong* = 0x347773c5'u32
  cMsgsAck* = 0x62d6b459'u32
  cMsgContainer* = 0x73f1f8dc'u32
  cGzipPacked* = 0x3072cfa1'u32
  cPing* = 0x7abe77ec'u32
  cBadServerSalt* = 0xedab447b'u32
  cBadMsgNotification* = 0xa7eff811'u32
  cMsgsStateReq* = 0xda69fb52'u32
  cInitConnection* = 0xc1cd5ea9'u32
  cInvokeWithLayer* = 0xda9b0d0d'u32
  defaultLayer* = 233   ## слой TL, как у Telethon 1.46 (схема совместима)

proc newClient*(dc: int, schema: TlSchema,
                mode: WireMode = wmPlain): Client =
  new result
  result.dc = dc
  result.schema = schema
  result.mode = mode
  result.session = newSession()
  result.pending = initTable[int64, Pending]()
  result.pendingAcks = @[]
  result.updates = @[]
  result.deviceModel = "tuigram"
  result.systemVersion = "posix"
  result.appVersion = "0.1.0"
  result.langCode = "en"
  result.layer = defaultLayer
  result.inited = false
  result.decoder = transport.initDecoder(transport.tkIntermediate)

proc openLink*(c: Client, ip: string, port: int): Future[void] {.async.} =
  ## Подключается к DC.
  c.sock = newAsyncSocket(buffered = false)
  await c.sock.connect(ip, Port(port))
  c.inited = false   # новое соединение — нужен initConnection
  if c.mode == wmObfuscated:
    # 64-байтный init-пакет; обфускатор и handshake — из ОДНОГО init,
    # иначе сервер не сможет расшифровать наш поток.
    let (obf, hs) = newObfuscator(protoIntermediate)
    c.obf = obf
    await c.sock.send(cast[string](hs))
  else:
    # обычный intermediate: магия протокола в начале соединения.
    # Отправляем её ОДНИМ пакетом вместе с первым кадром — сервер
    # ждёт заголовок протокола до первого сообщения.
    c.pendingMagic = "\xee\xee\xee\xee"

proc openAuthorized*(c: Client, ip: string, port: int,
                     authKey: seq[byte]): Future[void] {.async.} =
  ## Подключение с уже готовым auth_key (без рукопожатия).
  if authKey.len != 256:
    raise newException(MtprotoError, "auth_key должен быть 256 байт")
  c.session.authKey = authKey
  await c.openLink(ip, port)

proc sendRaw*(c: Client, data: seq[byte]): Future[void] {.async.} =
  ## Отправляет байты (с обфускацией, если она включена).
  ## ВАЖНО: при обфускации шифруется ВЕСЬ поток, включая 4-байтовый
  ## заголовок длины (иначе сервер не сможет разобрать кадр).
  var framed = transport.encodeFrame(data, transport.tkIntermediate)
  if c.mode == wmObfuscated:
    framed = c.obf.encrypt(framed)
  if getEnv("TUIGRAM_DEBUG") != "":
    var hex = ""
    for i in 0 ..< framed.len:
      hex.add framed[i].toHex
    stderr.writeLine("[send] " & $framed.len & " байт: " & hex)
  # магию протокола досылаем ОТДЕЛЬНЫМ пакетом перед первым кадром
  if c.pendingMagic.len > 0:
    await c.sock.send(c.pendingMagic)
    c.pendingMagic = ""
    await sleepAsync(30)
  await c.sock.send(cast[string](framed))

proc recvFrame*(c: Client): Future[seq[byte]] {.async.} =
  ## Читает один кадр (расшифровывает обфускацию, если она включена).
  while true:
    let ready = c.decoder.tryPop()
    if ready.len > 0:
      return ready
    var chunk = cast[seq[byte]](await c.sock.recv(65536))
    if chunk.len == 0:
      raise newException(MtprotoError, "соединение закрыто сервером")
    if c.mode == wmObfuscated:
      chunk = c.obf.decrypt(chunk)
    if getEnv("TUIGRAM_DEBUG") != "":
      var hex = ""
      for i in 0 ..< min(24, chunk.len):
        hex.add chunk[i].toHex
      stderr.writeLine("[chunk] " & $chunk.len & " байт: " & hex)
    c.decoder.feed chunk

proc encodePlain*(msgId: uint64, body: seq[byte]): seq[byte] =
  ## Незашифрованное сообщение (фаза рукопожатия):
  ##   auth_key_id (8) = 0 | msg_id (8) | size (4) | data
  ## По спеке (description#unencrypted-messages) паддинга НЕТ, а size —
  ## точная длина тела. msg_id здесь настоящий (время*2^32), не 0:
  ## Telethon/pyrogram шлют одинаково (MTProtoPlainSender).
  var buf = newSeq[byte](20 + body.len)
  for i in 0 ..< 8:
    buf[i] = 0'u8                      # auth_key_id = 0
  let idVal = msgId
  for i in 0 ..< 8:
    buf[8 + i] = ((idVal shr (8 * i)) and 0xff).byte
  let lenVal = body.len.uint32
  for i in 0 ..< 4:
    buf[16 + i] = ((lenVal shr (8 * i)) and 0xff).byte
  for i in 0 ..< body.len:
    buf[20 + i] = body[i]
  result = buf

proc decodePlain*(data: seq[byte]): tuple[msgId: uint64, body: seq[byte]] =
  ## Разбирает незашифрованное сообщение (auth_key_id = 0).
  if data.len < 20:
    raise newException(MtprotoError, "короткое незашифрованное сообщение")
  var msgId: uint64
  for i in 0 ..< 8:
    msgId = msgId or (uint64(data[8 + i]) shl (8 * i))
  var bodyLen: uint32
  for i in 0 ..< 4:
    bodyLen = bodyLen or (uint32(data[16 + i]) shl (8 * i))
  let realLen = min(int(bodyLen), data.len - 20)
  result.msgId = msgId
  result.body = data[20 ..< 20 + realLen]

proc requestPlain*(c: Client, body: seq[byte],
                   timeoutMs = 15000): Future[seq[byte]] {.async.} =
  ## Незашифрованный запрос (фаза рукопожатия).
  ## msg_id — обычный клиентский (время*2^32, кратен 4), как в Telethon.
  await c.sendRaw(encodePlain(c.session.nextMsgId(), body))
  let deadline = epochTime() + timeoutMs.float / 1000.0
  while true:
    if epochTime() > deadline:
      raise newException(MtprotoError, "таймаут ответа (plain)")
    let frame = await c.recvFrame()
    if getEnv("TUIGRAM_DEBUG") != "":
      var hex = ""
      for i in 0 ..< min(32, frame.len):
        hex.add frame[i].toHex
      stderr.writeLine("[recv] " & $frame.len & " байт: " & hex)
    if frame.len < 20:
      continue
    if getEnv("TUIGRAM_DEBUG") != "":
      var hex = ""
      for i in 0 ..< min(40, frame.len):
        hex.add frame[i].toHex
      stderr.writeLine("[frame] " & $frame.len & " байт: " & hex)
    # незашифрованный ответ: auth_key_id = 0 (8 нулевых байт)
    var isPlain = true
    for i in 0 ..< 8:
      if frame[i] != 0'u8:
        isPlain = false
        break
    if isPlain:
      let p = decodePlain(frame)
      return p.body
    # иначе — зашифрованное сообщение (после получения auth_key)
    var plain: seq[byte]
    try:
      plain = c.session.decryptMessage(frame)
    except CatchableError:
      continue
    if plain.len < 16: continue
    var r: TlReader
    r.buf = plain
    let innerId = r.readLong().uint64
    discard r.readInt()
    let innerLen = r.readInt()
    if innerLen < 0 or innerLen > r.rem: continue
    return r.readBytes(innerLen.int)

# ---------------- зашифрованные запросы ----------------

proc nextEncrypted*(c: Client, body: seq[byte], contentRelated: bool):
    tuple[msgId: uint64, frame: seq[byte]] =
  ## Готовит зашифрованный конверт (без отправки).
  let id = c.session.nextMsgId()
  let seqNo = if contentRelated: c.session.contentSeqNo()
              else: c.session.nonContentSeqNo()
  let frame = encryptEnvelope(c.session.authKey, c.session.salt,
                              c.session.sessionId, id, seqNo, body, keyXClient)
  (msgId: id, frame: frame)

proc sendBody*(c: Client, body: seq[byte],
               contentRelated = true): Future[uint64] {.async.} =
  ## Шлёт одно сообщение отдельным конвертом (без контейнера).
  ## Для одного запроса это валидный MTProto-пакет.
  let (msgId, frame) = c.nextEncrypted(body, contentRelated)
  await c.sendRaw(frame)
  result = msgId

proc flushAcks(c: Client) {.async.} =
  ## Отправляет msgs_ack на все полученные content-related сообщения.
  if c.pendingAcks.len == 0: return
  let ids = c.pendingAcks
  c.pendingAcks = @[]
  let ack = buildMsgsAck(ids)
  discard await c.sendBody(ack, false)

proc processBody(c: Client, msgId: uint64, seqNo: uint32,
                 body: seq[byte]): Future[void] {.async.} =
  ## Разбирает одно (уже расшифрованное) сообщение: контейнер, gzip,
  ## rpc_result, сервисные сообщения или update.
  if body.len < 4:
    return
  # content-related (нечётный seqno) надо подтверждать msgs_ack
  if seqNo mod 2 == 1 and msgId notin c.pendingAcks:
    c.pendingAcks.add msgId
  var r: TlReader
  r.buf = body
  let ctor = r.readConstructor()
  case ctor
  of cMsgContainer:
    let n = r.readInt()
    for i in 0 ..< n:
      if r.rem < 16: break
      let innerId = r.readLong().uint64
      let innerSeq = r.readInt().uint32
      let innerLen = r.readInt()
      if innerLen < 0 or innerLen > r.rem: break
      let innerBody = r.readBytes(innerLen.int)
      await c.processBody(innerId, innerSeq, innerBody)
  of cGzipPacked:
    let packed = r.readString()
    var raw: seq[byte]
    for ch in packed: raw.add ch.byte
    try:
      let inflated = inflateZlib(raw)
      await c.processBody(msgId, seqNo, inflated)
    except CatchableError:
      discard
  of cRpcResult:
    let reqMsgId = r.readLong()
    # rpc_result#f35c6d01 req_msg_id:long result:Object —
    # result это «голый» TL-объект (НЕ length-prefixed строка!),
    # занимает всё сообщение до конца.
    var res: seq[byte] = @[]
    if r.pos < r.buf.len:
      res = r.buf[r.pos ..< r.buf.len]
    # большие ответы (config, dialogs) сервер сжимает: gzip_packed
    # может лежать ПРЯМО внутри rpc_result — распаковываем здесь.
    if res.len >= 4:
      var gr: TlReader
      gr.buf = res
      if gr.readConstructor() == cGzipPacked:
        let packed = gr.readString()
        var raw: seq[byte]
        for ch in packed: raw.add ch.byte
        try:
          let inflated = inflateZlib(raw)
          if getEnv("TUIGRAM_DEBUG") != "":
            stderr.writeLine("[rpc] gzip_packed распакован: ",
                             res.len, " -> ", inflated.len)
          res = inflated
        except CatchableError as e:
          if getEnv("TUIGRAM_DEBUG") != "":
            var headHex = ""
            for i in 0 ..< min(8, raw.len):
              headHex.add toHex(raw[i], 2)
            stderr.writeLine("[rpc] gzip НЕ распакован: ", e.msg,
                             " raw.len=", raw.len, " head=", headHex)
      if getEnv("TUIGRAM_DEBUG") != "":
        var rr: TlReader
        rr.buf = res
        stderr.writeLine("[rpc] result ctor=0x", toHex(rr.readConstructor(), 8),
                         " len=", res.len)
    if c.pending.hasKey(reqMsgId):
      let p = c.pending[reqMsgId]
      c.pending.del reqMsgId
      var isError = false
      var errText = ""
      if res.len >= 4:
        var er: TlReader
        er.buf = res
        if er.readConstructor() == cRpcError:
          isError = true
          let code = er.readInt()
          errText = er.readString()
          var e = newException(RpcError, "RPC " & $code & ": " & errText)
          e.code = code.int
          e.error = errText
          p.fut.fail(e)
      if not isError:
        p.fut.complete(res)
      # соединение инициализировано, если завёрнутый запрос прошёл
      # (ошибки CONNECTION_* — обёртку не приняли, в следующий раз снова)
      if p.wasInit and not (isError and errText.startsWith("CONNECTION_")):
        c.inited = true
  of cRpcError:
    discard
  of cNewSessionCreated:
    discard r.readLong()          # first_msg_id
    discard r.readLong()          # unique_id
    let salt = r.readLong()
    c.session.salt = salt.uint64
  of cBadServerSalt:
    let badMsgId = r.readLong()
    discard r.readInt()           # bad_msg_seqno
    discard r.readInt()           # error_code
    let newSalt = r.readLong()
    c.session.salt = newSalt.uint64
    if c.pending.hasKey(badMsgId):
      let p = c.pending[badMsgId]
      c.pending.del badMsgId
      # переотправляем с новым msg_id и правильной солью
      let (newId, frame) = c.nextEncrypted(p.body, p.contentRelated)
      p.msgId = newId
      c.pending[newId.int64] = p
      await c.sendRaw(frame)
  of cPing:
    let pingId = r.readLong()
    var w: TlWriter
    w.writeConstructor cPong
    w.writeLong msgId.int64       # msg_id, на который отвечаем
    w.writeLong pingId
    discard await c.sendBody(w.buf, false)
  of cPong, cMsgsAck, cBadMsgNotification, cMsgsStateReq:
    discard
  else:
    # апдейты и прочее — складываем для TUI
    c.updates.add body

proc processFrame(c: Client, frame: seq[byte]): Future[void] {.async.} =
  ## Расшифровывает кадр и разбирает сообщение.
  if frame.len < 24:
    return
  var dec: tuple[msgId: uint64, seqNo: uint32, body: seq[byte]]
  try:
    dec = c.session.decryptMessageEx(frame)
  except CatchableError:
    return
  await c.processBody(dec.msgId, dec.seqNo, dec.body)

proc pumpOnce*(c: Client): Future[void] {.async.} =
  ## Читает один кадр и обрабатывает его (включая отправку ack'ов).
  let frame = await c.recvFrame()
  await c.processFrame(frame)
  await c.flushAcks()

proc wrapInitConnection*(c: Client, body: seq[byte]): seq[byte] =
  ## Первый запрос на соединении: invokeWithLayer(layer,
  ## initConnection(... query)). Без этого сервер отвечает
  ## CONNECTION_NOT_INITED / CONNECTION_LAYER_INVALID.
  ## query:!X кладётся «голыми» байтами внутреннего вызова.
  var w: TlWriter
  w.writeConstructor cInitConnection
  w.writeInt 0                      # flags: без proxy/params
  w.writeInt c.apiId.int32
  w.writeString c.deviceModel
  w.writeString c.systemVersion
  w.writeString c.appVersion
  w.writeString c.langCode          # system_lang_code
  w.writeString ""                  # lang_pack
  w.writeString c.langCode          # lang_code
  w.writeBytes body                 # query
  let inner = w.buf
  var w2: TlWriter
  w2.writeConstructor cInvokeWithLayer
  w2.writeInt c.layer.int32
  w2.writeBytes inner
  result = w2.buf

proc request*(c: Client, body: seq[byte],
              timeoutMs = 15000): Future[seq[byte]] {.async.} =
  ## Отправляет зашифрованный запрос и ждёт ответ с тем же msg_id.
  let payload = if c.inited: body else: c.wrapInitConnection(body)
  var p = Pending(body: payload, contentRelated: true,
                  wasInit: not c.inited,
                  fut: newFuture[seq[byte]]())
  let (msgId, frame) = c.nextEncrypted(payload, true)
  p.msgId = msgId
  c.pending[msgId.int64] = p
  await c.sendRaw(frame)
  let deadline = epochTime() + timeoutMs.float / 1000.0
  while not p.fut.finished:
    if epochTime() > deadline:
      if c.pending.hasKey(p.msgId.int64):
        c.pending.del p.msgId.int64
      raise newException(MtprotoError, "таймаут ответа на запрос")
    await c.pumpOnce()
  return p.fut.read()

# ---------------- рукопожатие авторизации ----------------

proc factorizePq*(pq: uint64): tuple[p, q: uint64] =
  ## Факторизация pq (Pollard rho, 64-бит).
  if pq mod 2 == 0:
    return (2'u64, pq div 2)
  proc mulmod(a, b, m: uint64): uint64 =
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

proc asBytes*(s: string): seq[byte] =
  ## string → seq[byte] без копирования логики в куче мест.
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = s[i].byte

proc tmpAesKeys(newNonce, serverNonce: openArray[byte]):
    tuple[key: array[32, byte], iv: array[32, byte]] =
  ## Временные ключи для AES-IGE на время создания auth_key.
  ## Используется именно SHA1 (не SHA256!), см.
  ## core.telegram.org/mtproto/auth_key, шаг 6:
  ##   tmp_key = SHA1(new_nonce ++ server_nonce)
  ##           ++ SHA1(server_nonce ++ new_nonce)[0:12]
  ##   tmp_iv  = SHA1(server_nonce ++ new_nonce)[12:20]
  ##           ++ SHA1(new_nonce ++ new_nonce) ++ new_nonce[0:4]
  var m1, m2, m3: seq[byte]
  m1.add newNonce; m1.add serverNonce
  m2.add serverNonce; m2.add newNonce
  m3.add newNonce; m3.add newNonce
  let h1 = sha1.digest(m1)
  let h2 = sha1.digest(m2)
  let h3 = sha1.digest(m3)
  for i in 0 ..< 20:
    result.key[i] = h1.data[i]
  for i in 0 ..< 12:
    result.key[20 + i] = h2.data[i]
  for i in 0 ..< 8:
    result.iv[i] = h2.data[12 + i]
  for i in 0 ..< 20:
    result.iv[8 + i] = h3.data[i]
  for i in 0 ..< 4:
    result.iv[28 + i] = newNonce[i]

proc handshake*(c: Client, rsaKeys: seq[RsaKey]): Future[seq[byte]] {.async.} =
  ## Полное рукопожатие авторизации; возвращает auth_key (256 байт).
  if rsaKeys.len == 0:
    raise newException(MtprotoError,
      "нет RSA-ключей сервера (положи в schema/rsa_keys/)")

  # --- 1. req_pq_multi (незашифрованный) ---
  var nonce: array[16, byte]
  discard randomBytes(nonce)
  var w: TlWriter
  w.writeConstructor cReqPqMulti
  w.writeBytes nonce
  let resFrame = await c.requestPlain(w.buf)
  var r: TlReader
  r.buf = resFrame
  if r.readConstructor() != cResPq:
    raise newException(MtprotoError, "ожидали ResPQ")
  let respNonce = r.readBytes(16)
  for i in 0 ..< 16:
    if respNonce[i] != nonce[i]:
      raise newException(MtprotoError, "nonce сервера не совпал")
  let serverNonce = r.readBytes(16)
  # pq — TL-string; число в нём БОЛЬШОЕ (big-endian), как в спеке:
  # "pq ... in binary big endian format"
  let pqStr = r.readString()
  var pq: uint64
  for i in 0 ..< min(8, pqStr.len):
    pq = (pq shl 8) or uint64(pqStr[i].byte)
  if r.readConstructor() != cVectorLong:
    let got = r.buf[max(0, r.pos - 4) ..< min(r.buf.len, r.pos + 4)]
    var hex = ""
    for b in got: hex.add b.toHex
    raise newException(MtprotoError,
      "ожидали вектор fingerprints, получили ctor=" & toHex(int(r.buf[r.pos - 4]), 8) &
      " (окрестности: " & hex & ")")
  let fpCount = r.readInt()
  var fps: seq[uint64] = @[]
  for i in 0 ..< fpCount:
    let raw = r.readBytes(8)
    var v: uint64
    for j in 0 ..< 8:
      v = v or (uint64(raw[j]) shl (8 * j))
    fps.add v

  # --- 2. факторизация ---
  let (p64, q64) = factorizePq(pq)
  if p64 * q64 != pq:
    raise newException(MtprotoError, "факторизация pq не сошлась")
  if getEnv("TUIGRAM_DEBUG") != "":
    stderr.writeLine("[hs] pq=" & $pq & " p=" & $p64 & " q=" & $q64)

  # --- 3. RSA-ключ по fingerprint ---
  var theKey: RsaKey
  var found = false
  var matchedFp: uint64
  for k in rsaKeys:
    for fp in fps:
      var fpBytes: array[8, byte]
      for i in 0 ..< 8:
        fpBytes[i] = (fp shr (8 * i)).byte
      if k.hasFingerprint(fpBytes):
        theKey = k
        matchedFp = fp
        found = true
        break
    if found: break
  if not found:
    var fpList = ""
    for fp in fps:
      var fb: array[8, byte]
      for i in 0 ..< 8:
        fb[i] = (fp shr (8 * i)).byte
      fpList.add "[" & toHex(int(fb[0]), 2) & toHex(int(fb[1]), 2) &
                toHex(int(fb[2]), 2) & toHex(int(fb[3]), 2) &
                toHex(int(fb[4]), 2) & toHex(int(fb[5]), 2) &
                toHex(int(fb[6]), 2) & toHex(int(fb[7]), 2) & "] "
    var keyList = ""
    for k in rsaKeys:
      keyList.add "[" & toHex(int(k.fingerprint[0]), 2) & toHex(int(k.fingerprint[1]), 2) &
                  toHex(int(k.fingerprint[2]), 2) & toHex(int(k.fingerprint[3]), 2) &
                  toHex(int(k.fingerprint[4]), 2) & toHex(int(k.fingerprint[5]), 2) &
                  toHex(int(k.fingerprint[6]), 2) & toHex(int(k.fingerprint[7]), 2) & "] "
    raise newException(MtprotoError,
      "RSA-ключ по fingerprint не найден; сервер: " & fpList & " наш: " & keyList)

  # --- 4. p_q_inner_data → req_DH_params ---
  var newNonce: array[32, byte]
  discard randomBytes(newNonce)
  # p и q — big-endian, минимальной длины (как в tdlib)
  proc beBytes(v: uint64): string =
    var n = 0
    var t = v
    while t > 0:
      inc n
      t = t shr 8
    if n == 0: n = 1
    result = newString(n)
    for i in 0 ..< n:
      result[i] = char((v shr (8 * (n - 1 - i))) and 0xff)
  let pBytes = beBytes(p64)
  let qBytes = beBytes(q64)
  if getEnv("TUIGRAM_DEBUG") != "":
    var pb, qb = ""
    for b in pBytes: pb.add b.ord.toHex(2)
    for b in qBytes: qb.add b.ord.toHex(2)
    stderr.writeLine("[hs] pBytes=" & pb & " qBytes=" & qb &
                     " fpWire=" & matchedFp.toHex)

  var w2: TlWriter
  w2.writeConstructor 0x83c95aec'u32   # p_q_inner_data
  w2.writeString pqStr
  w2.writeString pBytes
  w2.writeString qBytes
  w2.writeBytes nonce
  w2.writeBytes serverNonce
  w2.writeBytes newNonce
  let serialized = w2.buf

  var w3: TlWriter
  w3.writeConstructor cReqDhParams
  w3.writeBytes nonce
  w3.writeBytes serverNonce
  w3.writeString pBytes
  w3.writeString qBytes
  w3.writeLong cast[int64](matchedFp)   # fingerprint выбранного ключа
  let encData = theKey.encryptPadded(serialized)
  w3.writeString encData
  let dhFrame = await c.requestPlain(w3.buf)

  # --- 5. server_DH_params_ok → IGE(tmp) ---
  var r2: TlReader
  r2.buf = dhFrame
  if r2.readConstructor() != cServerDhOk:
    raise newException(MtprotoError, "server_DH_params не ok")
  discard r2.readBytes(16)   # nonce
  discard r2.readBytes(16)   # server_nonce
  let encryptedStr = r2.readString()
  var dec = newSeq[byte](encryptedStr.len)
  for i in 0 ..< encryptedStr.len:
    dec[i] = encryptedStr[i].byte
  let (tkey, tiv) = tmpAesKeys(newNonce, serverNonce)
  igeDecrypt(tkey, tiv, dec)

  # Расшифрованный ответ: SHA1(data) ++ data ++ padding
  var r3: TlReader
  r3.buf = dec
  if dec.len < 24:
    raise newException(MtprotoError, "server_DH_inner_data слишком короткий")
  r3.pos = 20   # пропускаем SHA1
  if r3.readConstructor() != cServerDhInner:
    raise newException(MtprotoError, "ожидали server_DH_inner_data")
  discard r3.readBytes(16)   # nonce
  discard r3.readBytes(16)   # server_nonce
  let g = r3.readInt().uint64
  let dhPrimeStr = r3.readString()
  let gAStr = r3.readString()
  discard r3.readInt()       # server_time
  # проверка SHA1 по фактически разобранной длине
  let body = dec[20 ..< r3.pos]
  let hCheck = sha1.digest(body)
  for i in 0 ..< 20:
    if hCheck.data[i] != dec[i]:
      raise newException(MtprotoError, "SHA1 server_DH_inner_data не совпал")
  let dhPrime = asBytes(dhPrimeStr)
  let gA = asBytes(gAStr)
  if dhPrime.len != 256 or gA.len != 256:
    raise newException(MtprotoError, "dh_prime/g_a неверной длины")

  # --- 6. g_b → set_client_DH_params ---
  var bRaw: array[256, byte]
  discard randomBytes(bRaw)
  let bnPrime = bn.fromBytes(dhPrime)
  let bnG = bn.fromU64(g)
  let bnGa = bn.fromBytes(gA)
  let bnB = bn.fromBytes(bRaw)
  let gb = bnG.modExp(bnB, bnPrime)

  var w4: TlWriter
  w4.writeConstructor cClientDhInner
  w4.writeBytes nonce
  w4.writeBytes serverNonce
  w4.writeLong 0        # retry_id
  let gbStr = cast[string](gb.toBytes(256))
  w4.writeString gbStr
  let s2 = w4.buf

  var payload2: seq[byte] = @[]
  let sha1Digest = sha1.digest(s2)
  for i in 0 ..< 20:
    payload2.add sha1Digest.data[i]
  payload2.add s2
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
  w5.writeString(cast[string](payload2))
  let okFrame = await c.requestPlain(w5.buf)

  var r4: TlReader
  r4.buf = okFrame
  let ctor4 = r4.readConstructor()
  if ctor4 notin [cDhGenOk, cDhGenRetry, cDhGenFail]:
    raise newException(MtprotoError, "DH не сгенерился (ctor=" & $ctor4 & ")")
  discard r4.readBytes(16)   # nonce
  discard r4.readBytes(16)   # server_nonce
  let hashField = r4.readBytes(16)   # new_nonce_hash1/2/3

  # --- 7. auth_key = g_a^b mod prime ---
  let authKeyBytes = bnGa.modExp(bnB, bnPrime).toBytes(256)
  c.session.authKey = authKeyBytes

  # проверка new_nonce_hash — доказывает, что ключ совпал с серверным
  # (security_guidelines: проверять обязательно)
  let number = if ctor4 == cDhGenOk: 1
               elif ctor4 == cDhGenRetry: 2
               else: 3
  let hKey = sha1.digest(authKeyBytes)
  var auxHash: seq[byte]
  for i in 0 ..< 8:
    auxHash.add hKey.data[i]          # 64 старших бита SHA1(auth_key)
  var nd: seq[byte]
  nd.add newNonce
  nd.add number.byte
  nd.add auxHash
  let hNonce = sha1.digest(nd)
  if getEnv("TUIGRAM_DEBUG") != "":
    var hf, he = ""
    for x in hashField: hf.add x.toHex
    for i in 0 ..< 16: he.add hNonce.data[4 + i].toHex
    stderr.writeLine("[hs] hashField=" & hf)
    stderr.writeLine("[hs] hashExpect=" & he)
  for i in 0 ..< 16:
    if hashField[i] != hNonce.data[4 + i]:
      raise newException(MtprotoError,
        "new_nonce_hash не совпал — сервер и клиент получили разные auth_key")
  if ctor4 == cDhGenRetry:
    raise newException(MtprotoError, "сервер попросил повторить DH (retry)")
  if ctor4 == cDhGenFail:
    raise newException(MtprotoError, "сервер отклонил DH-параметры")

  # salt оставляем 0: настоящий сервер пришлёт в new_session_created
  # (как в Telethon), либо в bad_server_salt — обработаем и переспросим.
  c.session.salt = 0
  result = authKeyBytes
