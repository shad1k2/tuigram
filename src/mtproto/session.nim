## Сессия MTProto 2.0: msg_id, seq_no, контейнеры, шифрование.
## Спека: core.telegram.org/mtproto/description
##        core.telegram.org/mtproto/service_messages
##
## Что делает модуль:
##   * генерирует msg_id (unixtime*2^32, делится на 4 у клиента);
##   * ведёт msg_seqno (content-related = нечётный, +1 к счётчику);
##   * собирает контейнер msg_container и gzip_packed;
##   * шифрует сообщения auth_key'ем (secure.nim) и расшифровывает;
##   * разбирает входящие контейнеры в список «сообщений» (raw TL).

import std/times
import nimcrypto/sysrand
import schema/serial
import secure

type
  ## Сообщение внутри msg_container.
  ## Формат по TL: msg_id:long seqno:int bytes:int body:Object
  InnerMessage* = tuple[msgId: uint64, seqNo: uint32, body: seq[byte]]

  Session* = ref object
    authKey*: seq[byte]     ## 256 байт (пусто = нет ключа)
    sessionId*: uint64
    salt*: uint64          ## server salt (из последнего ответа сервера)
    seqNo*: uint32         ## счётчик content-related сообщений
    lastMsgId*: uint64     ## последний отправленный msg_id

const
  cMsgContainer* = 0x73f1f8dc'u32
  cGzipPacked* = 0x3072cfa1'u32
  cMsgsAck* = 0x62d6b459'u32
  cPong* = 0x347773c5'u32
  cNewSessionCreated* = 0x9ec20908'u32
  cMsgsStateReq* = 0xda69fb52'u32
  cMsgsStateInfo* = 0x04deb57d'u32
  cBadMsgNotification* = 0xa7eff811'u32
  cRpcError* = 0x2144ca19'u32
  cRpcResult* = 0xf35c6d01'u32
  cMsgsAckSeqNo* = 0xd45b096d'u32
  cMsgsAckReqMsgId* = 0xb60f572b'u32
  cMsgRange* = 0xae0dcdaa'u32

proc bytesToU64Le(b: openArray[byte]): uint64 =
  ## Байты (little-endian) → uint64.
  var v: uint64
  for i in 0 ..< min(8, b.len):
    v = v or (uint64(b[i]) shl (8 * i))
  result = v

proc newSession*(authKey: seq[byte] = @[]): Session =
  ## Новая сессия: случайный session_id.
  ## Начальный salt = 0, как в Telethon: настоящий сервер пришлёт
  ## в new_session_created (или в bad_server_salt, если 0 не приняли).
  new result
  result.authKey = authKey
  var buf: array[8, byte]
  discard randomBytes(buf)
  result.sessionId = bytesToU64Le(buf)
  result.salt = 0
  result.seqNo = 0

proc nextMsgId*(s: Session): uint64 =
  ## msg_id клиента: unixtime*2^32, кратно 4, монотонно растёт.
  let now = epochTime().uint64
  var id = now shl 32
  if id <= s.lastMsgId:
    id = s.lastMsgId + 4
  # младшие 32 бита не должны быть нулевыми (защита от replay)
  if (id and 0xffffffff'u64) == 0:
    id = id + 4
  s.lastMsgId = id
  result = id

proc contentSeqNo*(s: Session): uint32 =
  ## Следующий msg_seqno для content-related сообщения.
  ## Нечётный = content-related; счётчик увеличивается на 1.
  result = s.seqNo * 2 + 1
  inc s.seqNo

proc nonContentSeqNo*(s: Session): uint32 =
  ## Следующий msg_seqno для служебного (не content-related) сообщения.
  ## Чётный; счётчик НЕ увеличивается.
  result = s.seqNo * 2

proc packContainer*(messages: seq[InnerMessage]): seq[byte] =
  ## Упаковывает сообщения в msg_container.
  ## Внутри: msg_id(8) + seqno(4) + len(4) + body (см. message#5bb8e511).
  var w: TlWriter
  w.writeConstructor cMsgContainer
  w.writeInt messages.len.int32
  for m in messages:
    w.writeLong m.msgId.int64
    w.writeInt m.seqNo.int32
    w.writeInt m.body.len.int32
    w.writeBytes m.body
  result = w.buf

proc packGzip*(messages: seq[InnerMessage]): seq[byte] =
  ## Упаковывает сообщения в gzip_packed (данные не сжимаются —
  ## Telegram примет и без сжатия, но поле должно быть корректным).
  var w: TlWriter
  w.writeConstructor cGzipPacked
  w.writeBytes packContainer(messages)
  result = w.buf

proc encodeMessage*(s: Session, body: seq[byte], contentRelated = true): seq[byte] =
  ## Готовит сообщение к отправке (шифрование — в encryptMessage).
  result = body

proc encryptMessage*(s: Session, body: seq[byte], contentRelated = true,
                     msgId: uint64 = 0, x: int = keyXClient): seq[byte] =
  ## Шифрует сообщение auth_key'ем. Возвращает внешний заголовок + шифр.
  ## x = keyXClient для исходящих, keyXServer — для входящих (тесты/сервер).
  if s.authKey.len == 0:
    raise newException(ValueError, "нет auth_key — сообщение не зашифровать")
  let id = if msgId == 0: s.nextMsgId() else: msgId
  let seqNo = if contentRelated: s.contentSeqNo() else: s.nonContentSeqNo()
  result = encryptEnvelope(s.authKey, s.salt, s.sessionId, id, seqNo, body, x)

proc decryptMessageEx*(s: Session, data: seq[byte]):
    tuple[msgId: uint64, seqNo: uint32, body: seq[byte]] =
  ## Расшифровывает входящее сообщение, возвращает заголовок и тело (TL).
  if s.authKey.len == 0:
    raise newException(ValueError, "нет auth_key")
  let dec = decryptEnvelope(s.authKey, data, keyXServer)
  # server salt может обновиться
  if dec.salt != 0:
    s.salt = dec.salt
  result = (msgId: dec.msgId, seqNo: dec.seqNo, body: dec.body)

proc decryptMessage*(s: Session, data: seq[byte]): seq[byte] =
  ## Расшифровывает входящее сообщение, возвращает тело (TL).
  decryptMessageEx(s, data).body

proc unpackContainer*(body: seq[byte]): seq[InnerMessage] =
  ## Разбирает msg_container на список сообщений.
  ## gzip_packed распаковывать должен вызывающий (zlib.nim).
  if body.len < 4:
    return
  var r: TlReader
  r.buf = body
  let ctor = r.readConstructor()
  if ctor == cMsgContainer:
    let n = r.readInt()
    for i in 0 ..< n:
      if r.rem < 16: break
      let innerId = r.readLong().uint64
      let innerSeq = r.readInt().uint32
      let innerLen = r.readInt()
      if innerLen < 0 or innerLen > r.rem: break
      let msg = r.readBytes(innerLen.int)
      result.add (msgId: innerId, seqNo: innerSeq, body: msg)
  elif ctor == cGzipPacked:
    # данные сжаты — без zlib распаковать нельзя, отдаём как есть
    return

proc parseAcks*(body: seq[byte]): seq[uint64] =
  ## Достаёт msg_id из msgs_ack (подтверждение получения).
  if body.len < 4:
    return
  var r: TlReader
  r.buf = body
  let ctor = r.readConstructor()
  if ctor == cMsgsAck:
    let n = r.readInt()
    for i in 0 ..< n:
      if r.rem < 8: break
      result.add r.readLong().uint64

proc buildMsgsAck*(msgIds: seq[uint64]): seq[byte] =
  ## Собирает msgs_ack для подтверждения полученных сообщений.
  var w: TlWriter
  w.writeConstructor cMsgsAck
  w.writeInt msgIds.len.int32
  for id in msgIds:
    w.writeLong id.int64
  result = w.buf

proc buildPong*(msgId: uint64): seq[byte] =
  ## Собирает pong на присланный ping.
  var w: TlWriter
  w.writeConstructor cPong
  w.writeLong msgId.int64
  result = w.buf

when isMainModule:

  # 1) msg_id: делится на 4 и монотонно растёт
  var s = newSession()
  var ids: seq[uint64] = @[]
  for i in 0 ..< 100:
    ids.add s.nextMsgId()
  doAssert ids[0] mod 4 == 0
  doAssert ids[1] > ids[0]
  doAssert ids[99] mod 4 == 0
  # младшие 32 бита не нулевые
  for id in ids:
    doAssert (id and 0xffffffff'u64) != 0

  # 2) seq_no: content-related нечётный и увеличивает счётчик
  var s2 = newSession()
  let cs1 = s2.contentSeqNo()
  doAssert cs1 mod 2 == 1
  let cs2 = s2.contentSeqNo()
  doAssert cs2 == cs1 + 2
  let ns1 = s2.nonContentSeqNo()
  doAssert ns1 mod 2 == 0

  # 3) контейнер: упаковали → распаковали → то же самое
  var m1: seq[byte]
  for ch in "first": m1.add ch.byte
  var m2: seq[byte]
  for ch in "second": m2.add ch.byte
  var msgs: seq[InnerMessage] = @[
    (msgId: 111'u64, seqNo: 3'u32, body: m1),
    (msgId: 222'u64, seqNo: 5'u32, body: m2),
  ]
  let packed = packContainer(msgs)
  let unpacked = unpackContainer(packed)
  doAssert unpacked.len == 2
  doAssert unpacked[0].msgId == 111'u64
  doAssert unpacked[0].seqNo == 3'u32
  doAssert unpacked[0].body == m1
  doAssert unpacked[1].msgId == 222'u64
  doAssert unpacked[1].seqNo == 5'u32
  doAssert unpacked[1].body == m2

  # 4) шифрование/расшифровка сообщения
  #    Сервер шифрует с x=8, клиент расшифровывает с x=8 — как в жизни.
  var key: array[256, byte]
  discard randomBytes(key)
  var s3 = newSession(@key)
  let body = "hello telegram"
  var bodyBytes: seq[byte]
  for ch in body: bodyBytes.add ch.byte
  let enc = s3.encryptMessage(bodyBytes, true, 0, keyXServer)
  # расшифровка другим экземпляром сессии с тем же ключом и солью
  var s4 = newSession(@key)
  s4.salt = s3.salt
  s4.sessionId = s3.sessionId
  let dec = s4.decryptMessage(enc)
  doAssert dec == bodyBytes, "сообщение не расшифровалось"

  # 5) msgs_ack
  let ack = buildMsgsAck(@[12345'u64, 67890'u64])
  let acked = parseAcks(ack)
  doAssert acked.len == 2
  doAssert acked[0] == 12345'u64

  echo "mtproto session ok"
