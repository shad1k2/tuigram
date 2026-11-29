## Кросс-проверка конверта: Nim против Python (tests/envelope_check.py).
##
## 1) Фиксированный вектор: ключ 0..255, детерминированный inner
##    (без случайного padding'а). Дампим inner, msg_key, aes_key, aes_iv,
##    frame, SHA256 и AES-ECB блок — Python пересчитывает и сравнивает.
## 2) Пытаемся расшифровать реальный frame.txt своим же decryptEnvelope.
##
## Запуск: ./build/envelope_debug [frame.txt]

import std/[os, strutils]
import nimcrypto/[sha, sha2]
import ../src/mtproto/secure
import ../src/mtproto/crypto/ige

proc hexOf(data: openArray[byte]): string =
  for b in data: result.add toHex(b, 2)

proc fromHexStr(s: string): seq[byte] =
  result = newSeq[byte](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = byte(parseHexInt(s[2 * i .. 2 * i + 1]))

# ---------- 1) фиксированный вектор ----------
var key: seq[byte] = @[]
for i in 0 ..< 256: key.add byte(i)

let payload = @[0x6b'u8, 0x18'u8, 0xf9'u8, 0xc4'u8]   # help.getConfig (LE)
var inner = buildInner(0'u64, 0x0102030405060708'u64,
                       0x1122334455667788'u64, 1'u32, payload)
# детерминированный «padding» 12 байт (вместо случайного)
for i in 0 ..< 12: inner.add byte(0xAA + i)

let mk = msgKeyFor(key, inner, keyXClient)
let (aesKey, aesIv) = deriveAesKeyIv(key, mk, keyXClient)
var enc = inner
igeEncrypt(aesKey, aesIv, enc)
var frame: seq[byte]
frame.add sha1.digest(key).data[12 .. 19]
frame.add mk
frame.add enc

# контрольные суммы примитивов
let sha256OfKey = sha256.digest(key)
let sha1OfKey = sha1.digest(key)
let ecbBlock = aesEcbEncryptBlock(aesKey, inner[0 .. 15])

echo "vector_key=", hexOf(key)
echo "vector_inner=", hexOf(inner)
echo "vector_msgkey=", hexOf(mk)
echo "vector_aeskey=", hexOf(aesKey)
echo "vector_aesiv=", hexOf(aesIv)
echo "vector_frame=", hexOf(frame)
echo "vector_sha256_key=", hexOf(sha256OfKey.data)
echo "vector_sha1_key=", hexOf(sha1OfKey.data)
echo "vector_ecb_first_block=", hexOf(ecbBlock)

# ---------- 2) реальный frame.txt ----------
let path = if paramCount() > 0: paramStr(1) else: "/tmp/opencode/frame.txt"
if fileExists(path):
  var vals: seq[(string, string)] = @[]
  for line in readFile(path).splitLines():
    let p = line.split('=', 1)
    if p.len == 2: vals.add (p[0], p[1])
  var keyHex, frameHex = ""
  var sessionId = 0'u64
  var msgId = 0'u64
  for (k, v) in vals:
    case k
    of "key": keyHex = v
    of "frame": frameHex = v
    of "session": sessionId = parseUInt(v).uint64
    of "msgid": msgId = parseUInt(v).uint64
    else: discard
  if keyHex.len > 0 and frameHex.len > 0:
    let k2 = fromHexStr(keyHex)
    let f2 = fromHexStr(frameHex)
    try:
      let dec = decryptEnvelope(k2, f2, keyXClient)
      echo "frame_decrypt=OK salt=", dec.salt, " session=", dec.sessionId,
           " msgid=", dec.msgId, " seq=", dec.seqNo,
           " body=", hexOf(dec.body)
      echo "frame_session_match=", dec.sessionId == sessionId
      echo "frame_msgid_match=", dec.msgId == msgId
    except SecureError as e:
      echo "frame_decrypt=FAIL ", e.msg
    except CatchableError as e:
      echo "frame_decrypt=ERR ", e.msg
else:
  echo "frame_decrypt=SKIP (нет ", path, ")"
