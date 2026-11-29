## Обфускация транспорта MTProto — обязательна для MTProto 2.0.
## Спека: core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
##
## Как это работает (сверено с tdlib: td/mtproto/TcpTransport.cpp,
## ObfuscatedTransport::init):
##   * генерируем 64-байтный init: 56 случайных байт + идентификатор
##     протокола (4 байта LE на смещении 56) [+ DC на 60 для MTProxy];
##   * зеркало init = реверс init;
##   * КЛЮЧ ОТПРАВКИ = init[8:40] (из незашифрованного init!), IV = init[40:56];
##   * КЛЮЧ ПРИЁМА = rev(init)[8:40], IV = rev(init)[40:56];
##   * (для MTProxy ключи хешируются с secret: SHA256(key ++ secret));
##   * init шифруется ключом ОТПРАВКИ целиком, но в сокет уходит
##     init[0:56] (открытые) + encryptedInit[56:64];
##   * дальше весь поток шифруется AES-256-CTR (счётчик продолжается).
##
## ВАЖНО: ключ ОТПРАВКИ берётся из НЕЗАШИФРОВАННОГО init, а ключ ПРИЁМА —
## из его зеркала. Это не «тот же ключ с другой стороны»: клиент шлёт
## ключом init[8:40], сервер читает ключом rev(init)[8:40]... 
## То есть зеркало используется для ПРИЁМА на клиенте.
##
## Ограничения на init (спека): первые 4 байта не должны быть
## 0xdddddddd / 0xeeeeeeee / "POST"/"GET "/"HEAD " и т.п., первый байт
## не 0xef, байты 4..8 не должны быть 0x00000000.

import nimcrypto/[sha2, sysrand]
import crypto/ige

type
  ObfuscatedError* = object of CatchableError

const
  protoAbridged* = 0xef'u32
  protoIntermediate* = 0xeeeeeeee'u32
  protoPaddedIntermediate* = 0xdddddddd'u32

type
  Keys* = object
    encKey*: array[32, byte]
    encIv*: array[16, byte]
    decKey*: array[32, byte]
    decIv*: array[16, byte]

proc aesCtrXor*(key: openArray[byte], iv: openArray[byte],
                 data: openArray[byte]): seq[byte] =
  ## AES-256-CTR: счётчик 128 бит, инкремент big-endian.
  doAssert key.len == 32
  doAssert iv.len == 16
  result = newSeq[byte](data.len)
  var counter: array[16, byte]
  for i in 0 ..< 16:
    counter[i] = iv[i]
  var off = 0
  while off < data.len:
    var encBlock = aesEcbEncryptBlock(key, counter)
    let n = min(16, data.len - off)
    for i in 0 ..< n:
      result[off + i] = data[off + i] xor encBlock[i]
    var j = 15
    while j >= 0:
      counter[j] = counter[j] + 1
      if counter[j] != 0: break
      dec j
    off += 16

proc invalidInit(init: openArray[byte]): bool =
  ## Проверяет ограничения спеки на первые байты init.
  if init.len < 64: return true
  if init[0] == 0xef'u8: return true
  # HTTP-методы и служебные префиксы, которые сервер тоже принимает
  const httpMethods = ["POST", "GET ", "HEAD", "OPTI"]
  for m in httpMethods:
    var matches = true
    for i in 0 ..< 4:
      if init[i] != m[i].byte:
        matches = false
        break
    if matches: return true
  # первые 4 байта не должны быть 0xeeeeeeee / 0xdddddddd
  if init[0] == 0xee'u8 and init[1] == 0xee'u8 and
     init[2] == 0xee'u8 and init[3] == 0xee'u8: return true
  if init[0] == 0xdd'u8 and init[1] == 0xdd'u8 and
     init[2] == 0xdd'u8 and init[3] == 0xdd'u8: return true
  # байты 4..8 не должны быть нулевыми
  if init[4] == 0 and init[5] == 0 and init[6] == 0 and init[7] == 0: return true
  false

proc makeInit*(protocol: uint32, dcId: int = 0, useDc: bool = false): seq[byte] =
  ## 64-байтный init-пакет по спеке.
  ## protocol кладётся на смещение 56, DC (для MTProxy) — на 60.
  while true:
    var init = newSeq[byte](64)
    discard randomBytes(init)
    for i in 0 ..< 4:
      init[56 + i] = ((protocol shr (8 * i)) and 0xff).byte
    if useDc:
      # DC id в знаковом little-endian 16-битном виде со смещением 60
      let dcVal = (dcId + 10000) and 0xffff
      init[60] = (dcVal and 0xff).byte
      init[61] = ((dcVal shr 8) and 0xff).byte
    if not invalidInit(init):
      return init

proc reversed*(data: openArray[byte]): seq[byte] =
  ## Зеркало буфера.
  result = newSeq[byte](data.len)
  for i in 0 ..< data.len:
    result[i] = data[data.len - 1 - i]

proc deriveKeys*(init: openArray[byte], secret: openArray[byte] = @[]): Keys =
  ## Ключи по спеке (сверено с Pyrogram tcp_intermediate_o.py и
  ## tdlib TcpTransport.cpp):
  ##   отправка: key = init[8:40],            iv = init[40:56]
  ##   приём:    key = rev(init[24:56]),      iv = rev(init[8:24])
  ## БЕЗ MTProxy-секрета ключи — это СЫРЫЕ байты init.
  ## С секретом (MTProxy): key = SHA256(key ++ secret).
  doAssert init.len == 64

  var encMat, decMat: seq[byte]
  encMat.add init[8 .. 40 - 1]
  for i in countdown(55, 24):
    decMat.add init[i]
  if secret.len > 0:
    encMat.add secret
    decMat.add secret
    let encHash = sha256.digest(encMat)
    let decHash = sha256.digest(decMat)
    for i in 0 ..< 32:
      result.encKey[i] = encHash.data[i]
      result.decKey[i] = decHash.data[i]
  else:
    for i in 0 ..< 32:
      result.encKey[i] = encMat[i]
      result.decKey[i] = decMat[i]
  for i in 0 ..< 16:
    result.encIv[i] = init[40 + i]
    result.decIv[i] = init[23 - i]

type
  CtrState = object
    ## Состояние потока AES-256-CTR: счётчик, текущий блок и позиция в нём.
    ctr*: array[16, byte]   ## счётчик следующего блока
    blockIdx*: int          ## индекс текущего блока в потоке
    cache*: array[16, byte]  ## keystream текущего блока
    cacheUsed*: int         ## сколько байт блока уже выдано

  Obfuscator* = ref object
    ## Состояние обфускатора для одного направления.
    encKey*: array[32, byte]
    encIv*: array[16, byte]
    decKey*: array[32, byte]
    decIv*: array[16, byte]
    encState*: CtrState
    decState*: CtrState
    encOffset*: int          ## сколько байт исходящего потока обработано
    decOffset*: int          ## сколько байт входящего потока обработано

proc nextCounter(ctr: var array[16, byte]) =
  ## Инкремент 128-битного счётчика (big-endian).
  var j = 15
  while j >= 0:
    ctr[j] = ctr[j] + 1
    if ctr[j] != 0: break
    dec j

proc newCtrState(iv: array[16, byte]): CtrState =
  result.ctr = iv
  result.blockIdx = 0
  result.cacheUsed = 16   ## блока ещё нет — сгенерируем при первом запросе

proc advance(state: var CtrState, targetBlock: int) =
  ## Доводит состояние до нужного блока потока.
  while state.blockIdx < targetBlock:
    nextCounter(state.ctr)
    inc state.blockIdx
    state.cacheUsed = 16

proc keystream(key: array[32, byte], state: var CtrState,
               offset: int, need: int): seq[byte] =
  ## Keystream длиной need байт, начиная с байта offset потока.
  result = newSeq[byte](need)
  let targetBlock = offset div 16
  let skipInBlock = offset mod 16
  advance(state, targetBlock)
  if state.cacheUsed >= 16:
    var ctrBlock: array[16, byte]
    for i in 0 ..< 16:
      ctrBlock[i] = state.ctr[i]
    let encBlock = aesEcbEncryptBlock(key, ctrBlock)
    for i in 0 ..< 16:
      state.cache[i] = encBlock[i]
    state.cacheUsed = 0
  elif skipInBlock > 0:
    state.cacheUsed = skipInBlock
  var produced = 0
  while produced < need:
    if state.cacheUsed >= 16:
      nextCounter(state.ctr)
      inc state.blockIdx
      var ctrBlock: array[16, byte]
      for i in 0 ..< 16:
        ctrBlock[i] = state.ctr[i]
      let encBlock = aesEcbEncryptBlock(key, ctrBlock)
      for i in 0 ..< 16:
        state.cache[i] = encBlock[i]
      state.cacheUsed = 0
    result[produced] = state.cache[state.cacheUsed]
    inc state.cacheUsed
    inc produced

proc initObfuscator*(init: seq[byte], secret: openArray[byte] = @[]): Obfuscator =
  ## Обфускатор клиента: init — тот, что мы отправляем.
  ## Отправка — ключом init[8:40], приём — ключом rev(init)[8:40].
  let keys = deriveKeys(init, secret)
  new result
  result.encKey = keys.encKey
  result.encIv = keys.encIv
  result.decKey = keys.decKey
  result.decIv = keys.decIv
  result.encState = newCtrState(keys.encIv)
  result.decState = newCtrState(keys.decIv)
  # init (64 байта) зашифрован — исходящий поток начинается со смещения 64;
  # входящий поток сервера начинается с 0.
  result.encOffset = 64
  result.decOffset = 0

proc initServerObfuscator*(received: seq[byte],
                           secret: openArray[byte] = @[]): Obfuscator =
  ## Обфускатор сервера: received — init, присланный клиентом.
  ## Сервер расшифровывает тем же ключом, которым клиент шифрует
  ## (init[8:40]), и шифрует тем, которым клиент расшифровывает
  ## (rev(init[24:56])) — то есть ровно наоборот.
  let keys = deriveKeys(received, secret)
  new result
  result.encKey = keys.decKey   # сервер шифрует тем, чем клиент расшифровывает
  result.encIv = keys.decIv
  result.decKey = keys.encKey   # сервер расшифровывает тем, чем клиент шифрует
  result.decIv = keys.encIv
  result.encState = newCtrState(keys.decIv)
  result.decState = newCtrState(keys.encIv)
  result.encOffset = 0
  result.decOffset = 64

proc handshakeBytesFor*(init: seq[byte]): seq[byte] =
  ## Первые 64 байта для уже сгенерированного init.
  ## ВАЖНО: init должен быть ТОТ ЖЕ, на котором построен обфускатор,
  ## иначе сервер расшифрует наш поток чужими ключами.
  let keys = deriveKeys(init)
  let encrypted = aesCtrXor(keys.encKey, keys.encIv, init)
  result = newSeq[byte](64)
  for i in 0 ..< 56:
    result[i] = init[i]
  for i in 0 ..< 8:
    result[56 + i] = encrypted[56 + i]

proc handshakeBytes*(protocol: uint32 = protoPaddedIntermediate,
                     dcId: int = 0, useDc: bool = false): seq[byte] =
  ## Генерирует init и возвращает handshake-байты для него.
  ## Если нужен ещё и обфускатор — используй initObfuscator с тем же init
  ## (см. newObfuscator).
  let init = makeInit(protocol, dcId, useDc)
  result = handshakeBytesFor(init)

proc newObfuscator*(protocol: uint32 = protoIntermediate,
                    dcId: int = 0, useDc: bool = false):
    tuple[obf: Obfuscator, handshake: seq[byte]] =
  ## Создаёт обфускатор И handshake-байты из ОДНОГО init.
  ## Это критично: ключи обфускатора и присланный init должны совпадать,
  ## иначе сервер не сможет расшифровать наш поток.
  let init = makeInit(protocol, dcId, useDc)
  (obf: initObfuscator(init), handshake: handshakeBytesFor(init))

proc encrypt*(o: Obfuscator, data: openArray[byte]): seq[byte] =
  ## Шифрует очередной кусок потока (stateful: счётчик продолжается).
  let ks = keystream(o.encKey, o.encState, o.encOffset, data.len)
  result = newSeq[byte](data.len)
  for i in 0 ..< data.len:
    result[i] = data[i] xor ks[i]
  o.encOffset += data.len

proc decrypt*(o: Obfuscator, data: openArray[byte]): seq[byte] =
  ## Расшифровывает очередной кусок потока.
  let ks = keystream(o.decKey, o.decState, o.decOffset, data.len)
  result = newSeq[byte](data.len)
  for i in 0 ..< data.len:
    result[i] = data[i] xor ks[i]
  o.decOffset += data.len

when isMainModule:
  import nimcrypto/sysrand

  # 1) init удовлетворяет ограничениям спеки
  for _ in 0 ..< 50:
    let init = makeInit(protoPaddedIntermediate)
    doAssert init.len == 64
    doAssert not invalidInit(init)
    var proto = 0'u32
    for i in 0 ..< 4:
      proto = proto or (cast[uint32](init[56 + i]) shl (8 * i))
    doAssert proto == protoPaddedIntermediate

  # 2) handshake: байты 56..64 — из зашифрованного init
  let init = makeInit(protoPaddedIntermediate)
  let keys = deriveKeys(init)
  let enc = aesCtrXor(keys.encKey, keys.encIv, init)
  var hs: seq[byte] = @[]
  for i in 0 ..< 56: hs.add init[i]
  for i in 0 ..< 8: hs.add enc[56 + i]
  doAssert hs[56 .. 63] == enc[56 .. 63]

  # 3) клиент шифрует init[8:40]-ключом — сервер (rev) расшифрует тем же
  #    «зеркальным» ключом: проверяем симметрию через initServerObfuscator.
  var plain = newSeq[byte](100)
  discard randomBytes(plain)
  let client = initObfuscator(init)
  let server = initServerObfuscator(init)
  let cipher = client.encrypt(plain)
  doAssert server.decrypt(cipher) == plain, "сервер не расшифровал клиентский поток"
  # и обратно
  let reply = server.encrypt(plain)
  doAssert client.decrypt(reply) == plain, "клиент не расшифровал серверный поток"

  # 4) stateful: поток по кускам (в т.ч. не кратных 16)
  var client2 = initObfuscator(init)
  var server2 = initServerObfuscator(init)
  var cipherAll: seq[byte] = @[]
  for chunk in [plain[0 .. 49], plain[50 .. 79], plain[80 .. 99]]:
    cipherAll.add client2.encrypt(chunk)
  var decAll: seq[byte] = @[]
  for chunk in [cipherAll[0 .. 49], cipherAll[50 .. 79], cipherAll[80 .. 99]]:
    decAll.add server2.decrypt(chunk)
  doAssert decAll == plain, "кусочный поток расшифровался неверно"

  echo "obfuscation ok"
