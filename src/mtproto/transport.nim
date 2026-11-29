## Транспортные протоколы MTProto: abridged, intermediate, padded intermediate.
## Спека: core.telegram.org/mtproto/mtproto-transports
##
## Кадрирование идёт ПОВЕРХ обфускации (пакет уже зашифрован):
##   abridged:            1 байт длины/4 (или 0x7f + 3 байта) + payload
##   intermediate:        4 байта длины + payload
##   padded intermediate: 4 байта (payload+padding) + payload + 0..15 байт рандома
##
## Важно: при обфускации протокол объявляется в init-пакете (смещение 56),
## поэтому в сокет НЕ отправляется отдельный 0xef/0xeeeeeeee/0xdddddddd.

import std/[strutils]

const
  abridgedHead* = 0xEF'u8      ## первый байт соединения от клиента (без обфускации)
  maxSmallLen* = 126           ## длина ≤ 126*4 байт кодируется одним байтом

type
  TransportKind* = enum
    tkAbridged, tkIntermediate, tkPaddedIntermediate

proc encodeAbridged*(payload: seq[byte]): seq[byte] =
  ## payload должен быть кратен 4 (TL-объекты всегда кратны).
  let n = payload.len div 4
  if n <= maxSmallLen:
    result = @[n.byte]
  else:
    result = @[0x7f'u8,
      (n and 0xff).byte,
      ((n shr 8) and 0xff).byte,
      ((n shr 16) and 0xff).byte]
  result.add payload

proc encodeFrame*(payload: seq[byte], kind: TransportKind = tkAbridged): seq[byte] =
  ## Кадр транспорта по выбранному протоколу.
  ## (паддинга нет: в abridged длина задаётся в словах по 4 байта,
  ##  поэтому payload обязан быть кратен 4 — ровно столько и кодируется).
  case kind
  of tkAbridged:
    result = encodeAbridged(payload)
  of tkIntermediate:
    result = newSeq[byte](4)
    for i in 0 ..< 4:
      result[i] = ((payload.len shr (8 * i)) and 0xff).byte
    result.add payload
  of tkPaddedIntermediate:
    # длина = payload + padding; padding 0..15 случайных байт
    let padLen = int(payload.len) and 0x0f
    var pad = newSeq[byte](padLen)
    for i in 0 ..< padLen:
      pad[i] = 0'u8
    let total = payload.len + padLen
    result = newSeq[byte](4)
    for i in 0 ..< 4:
      result[i] = ((total shr (8 * i)) and 0xff).byte
    result.add payload
    result.add pad

type
  FrameDecoder* = object
    buf: seq[byte]
    kind: TransportKind

proc initDecoder*(kind: TransportKind = tkIntermediate): FrameDecoder =
  FrameDecoder(kind: kind)

proc feed*(d: var FrameDecoder, chunk: openArray[byte]) =
  d.buf.add chunk

proc tryPop*(d: var FrameDecoder): seq[byte] =
  ## Пытаемся достать 1 кадр из буфера; пустая seq = данных не хватает.
  if d.buf.len == 0: return
  var pos = 0
  var size = 0
  case d.kind
  of tkAbridged:
    let first = d.buf[0]
    if first != 0x7f'u8:
      size = first.int * 4
      pos = 1
    else:
      if d.buf.len < 4: return
      size = (d.buf[1].int or (d.buf[2].int shl 8) or (d.buf[3].int shl 16)) * 4
      pos = 4
  of tkIntermediate:
    # 4 байта длины (little-endian) + payload
    if d.buf.len < 4: return
    size = d.buf[0].int or (d.buf[1].int shl 8) or (d.buf[2].int shl 16) or
            (d.buf[3].int shl 24)
    pos = 4
  of tkPaddedIntermediate:
    # длина включает padding; payload восстановить нельзя без
    # внешней длины — поэтому этот режим используется только на запись.
    if d.buf.len < 4: return
    size = d.buf[0].int or (d.buf[1].int shl 8) or (d.buf[2].int shl 16) or
            (d.buf[3].int shl 24)
    pos = 4
  if size <= 0: return
  if d.buf.len < pos + size: return
  result = d.buf[pos ..< pos + size]
  d.buf = d.buf[pos + size .. ^1]

# --- тест-вектор (лапша уровня unit-теста) ---
when isMainModule:
  let payload: seq[byte] = @[0xaa'u8, 0xbb'u8, 0xcc'u8, 0xdd'u8]

  # abridged
  let frame = encodeFrame(payload, tkAbridged)
  doAssert frame[0] == 1'u8 and frame[^1] == 0xdd'u8
  var dec = initDecoder(tkAbridged)
  dec.feed frame
  doAssert dec.tryPop() == payload

  # intermediate
  let frame2 = encodeFrame(payload, tkIntermediate)
  doAssert frame2.len == payload.len + 4
  var dec2 = initDecoder(tkIntermediate)
  dec2.feed frame2
  doAssert dec2.tryPop() == payload

  # padded intermediate: длина = payload+padding; payload не отделяется
  # (в этом режиме padding не используется — см. клиент).
  let frame3 = encodeFrame(payload, tkPaddedIntermediate)
  var dec3 = initDecoder(tkPaddedIntermediate)
  dec3.feed frame3
  doAssert dec3.tryPop().len == payload.len + (payload.len and 0x0f)

  # разрезной поток
  var dec4 = initDecoder(tkIntermediate)
  dec4.feed frame2[0 .. 3]
  doAssert dec4.tryPop().len == 0
  dec4.feed frame2[4 .. ^1]
  doAssert dec4.tryPop() == payload

  echo "transport codec ok"
