## WebSocket-клиент для транспорта через tg-ws-proxy.
## Полный RFC6455: TLS-коннект, Upgrade-хендшейк, маскированные фреймы.
##
## Схема: TuiGram ──WSS──► Cloudflare Worker ──raw TCP──► Telegram DC

import std/[asyncdispatch, asyncnet, net, uri, strutils, strformat, base64, endians, sequtils]
import nimcrypto/[sha, sha2, sysrand]

{.passC: "-I/usr/include/chicken".}

type
  WsChannel* = ref object
    url*: Uri
    sock*: AsyncSocket
    state*: WsState

  WsState* = enum
    wsNew, wsConnecting, wsOpen, wsClosed

  WsError* = object of CatchableError

const wsGuid* = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# TLS доступен не везде: std/ssl убран из stdlib в Nim 2.x, а в сборке
# без него и ws:// — единственный вариант. Подключаем SSL, только если
# модуль реально есть (иначе wss:// даст внятную ошибку).
const haveSsl* = compiles(std/ssl)
when haveSsl:
  import std/ssl
  type
    SslCtx* = SslContext

proc connect*(url: string): Future[WsChannel] {.async.} =
  new result
  result.url = parseUri url
  result.state = wsConnecting

  if result.url.scheme notin ["wss", "ws"]:
    raise newException(WsError, "схема должна быть ws:// или wss://, получено: " & result.url.scheme)

  let
    host = result.url.hostname
    port = Port(if result.url.port.len > 0: parseInt(result.url.port) else: 443)
    useTls = result.url.scheme == "wss"
    path = if result.url.path.len > 0: result.url.path else: "/"
    query = result.url.query

  # --- TCP (+ TLS) ---
  result.sock = newAsyncSocket(buffered = true)
  if useTls:
    when haveSsl:
      let ctx = newContext(verifyMode = CVerifyPeer)
      wrapSocket(ctx, result.sock)
    else:
      raise newException(WsError,
        "wss:// требует std/ssl (модуля нет в этой сборке Nim); " &
        "используй ws:// через прокси или поставь Nim со std/ssl")
  await result.sock.connect(host, port)

  # --- HTTP Upgrade ---
  var keyRaw: array[16, byte]
  discard randomBytes(keyRaw)
  let wsKey = base64.encode(keyRaw, safe = false)

  var req = &"GET {path}"
  if query.len > 0:
    req &= &"?{query}"
  req &= " HTTP/1.1\r\n"
  req &= &"Host: {host}\r\n"
  req &= "Upgrade: websocket\r\n"
  req &= "Connection: Upgrade\r\n"
  req &= &"Sec-WebSocket-Key: {wsKey}\r\n"
  req &= "Sec-WebSocket-Version: 13\r\n"
  req &= "User-Agent: tuigram/0.1.0\r\n"
  req &= "\r\n"
  await result.sock.send(req)

  # --- читаем ответ до пустой строки ---
  var resp = ""
  while true:
    let line = await result.sock.recvLine()
    if line == "":
      raise newException(WsError, "сервер закрыл соединение во время handshake")
    resp &= line
    if line == "\r\n" or line == "\n":
      break

  if "101" notin resp.splitLines()[0]:
    raise newException(WsError, "handshake отклонён: " & resp.splitLines()[0])

  # --- проверяем Sec-WebSocket-Accept (RFC 6455 §1.3) ---
  # accept = base64(SHA1(key + GUID)) — именно SHA-1, не SHA-256.
  var acceptBytes = newSeq[byte](20)
  let sha1Digest = sha1.digest(wsKey & wsGuid)
  for i in 0 ..< 20:
    acceptBytes[i] = sha1Digest.data[i]
  var acceptStr = newString(20)
  for i in 0 ..< 20:
    acceptStr[i] = char(acceptBytes[i])
  let acceptExpected = base64.encode(acceptStr, safe = false)
  var acceptFound = ""
  for line in resp.splitLines():
    let idx = line.find(":")
    if idx < 0: continue
    if toLowerAscii(line[0 ..< idx]).strip() == "sec-websocket-accept":
      acceptFound = line[idx + 1 .. ^1].strip()
  if acceptFound.len == 0:
    raise newException(WsError, "в ответе нет Sec-WebSocket-Accept")
  if acceptFound != acceptExpected:
    raise newException(WsError, "Sec-WebSocket-Accept не совпал: ожидали " &
      acceptExpected & ", получили " & acceptFound)

  result.state = wsOpen

proc httpUpgradeAcceptHash*(key: string): string =
  ## RFC 6455: base64(SHA1(key + GUID)).
  let digest = sha1.digest(key & wsGuid)
  var s = newString(20)
  for i in 0 ..< 20:
    s[i] = char(digest.data[i])
  base64.encode(s, safe = false)

# ---------------- framing ----------------

proc maskFrame(opcode: byte, payload: seq[byte]): seq[byte] =
  ## Клиентские фреймы обязаны быть замаскированы (RFC 6455 §5.3)
  result.add (0x80'u8 or opcode) # FIN + opcode
  let n = payload.len
  if n < 126:
    result.add (0x80'u8 or n.byte)
  elif n <= 0xffff:
    result.add (0x80'u8 or 126'u8)
    result.add ((n shr 8).byte)
    result.add (n.byte)
  else:
    result.add (0x80'u8 or 127'u8)
    var be: array[8, byte]
    bigEndian64(addr be[0], addr n)
    result.add be
  var mkey: array[4, byte]
  discard randomBytes(mkey)
  result.add mkey
  for i in 0 ..< n:
    result.add payload[i] xor mkey[i mod 4]

proc sendBinary*(c: WsChannel, data: seq[byte]) {.async.} =
  ## Бинарный WS-фрейм (opcode 0x2) — внутри абриджед MTProto
  if c.state != wsOpen:
    raise newException(WsError, "канал не открыт")
  await c.sock.send(cast[string](maskFrame(0x2, data)))

proc recvExact(c: WsChannel, n: int): Future[seq[byte]] {.async.} =
  result = newSeq[byte](n)
  var got = 0
  while got < n:
    let chunk = await c.sock.recv(n - got)
    if chunk.len == 0:
      c.state = wsClosed
      raise newException(WsError, "соединение закрыто удалённой стороной")
    for i in 0 ..< chunk.len:
      result[got + i] = chunk[i].byte
    got += chunk.len

proc recvBinary*(c: WsChannel): Future[seq[byte]] {.async.} =
  ## Читаем следующий фрейм; пинги отвечаем понгами,
  ## текстовые фреймы пропускаем, close = ошибка.
  while true:
    let hdr = await c.recvExact(2)
    let
      fin = (hdr[0] and 0x80) != 0
      opcode = hdr[0] and 0x0f
      masked = (hdr[1] and 0x80) != 0
      len0 = (hdr[1] and 0x7f).int

    var n = len0
    if len0 == 126:
      let e = await c.recvExact(2)
      n = (e[0].int shl 8) or e[1].int
    elif len0 == 127:
      let e = await c.recvExact(8)
      n = 0
      for i in 0 ..< 8:
        n = (n shl 8) or e[i].int

    var mask: array[4, byte]
    if masked:
      let m = await c.recvExact(4)
      for i in 0 ..< 4: mask[i] = m[i]

    var payload = await c.recvExact(n)
    if masked:
      for i in 0 ..< payload.len:
        payload[i] = payload[i] xor mask[i mod 4]

    case opcode
    of 0x2:  # binary — то что нам нужно
      if not fin: raise newException(WsError, "фрагментированные фреймы не поддержаны")
      return payload
    of 0x1:  # text — игнорируем
      continue
    of 0x9:  # ping → pong
      await c.sock.send(cast[string](maskFrame(0xA, payload)))
      continue
    of 0xA:  # pong — игнорируем
      continue
    of 0x8:  # close
      c.state = wsClosed
      raise newException(WsError, "сервер послал close")
    else:
      continue

proc close*(c: WsChannel) =
  ## Вежливый close-фрейм (opcode 0x8)
  if c.state == wsOpen and c.sock != nil:
    try:
      waitFor c.sock.send(cast[string](maskFrame(0x8, @[])))
    except CatchableError:
      discard
  c.state = wsClosed
  if c.sock != nil:
    c.sock.close()
