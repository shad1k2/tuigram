## AES-256-IGE — режим шифрования MTProto (транспортный слой).
## Спека: core.telegram.org/mtproto/security_guidelines (AES 256 IGE)
##
## IGE поверх "голых" AES-блоков:
##   encrypt: C_i = E(M_i XOR Y_{i-1}) XOR X_{i-1}
##   decrypt: M_i = D(C_i XOR Y_{i-1}) XOR X_{i-1}
## где iv = X_0(16 байт) ++ Y_0(16 байт), i.e. iv[0:16]=X, iv[16:32]=Y

import nimcrypto/rijndael

proc aesEcbEncryptBlock*(key: openArray[byte], block16: openArray[byte]): array[16, byte] =
  var ctx: rijndael.aes256
  ctx.init(key)
  var src = newSeq[byte](16)
  for i in 0 ..< 16:
    src[i] = block16[i]
  var dst = newSeq[byte](16)
  ctx.encrypt(src, dst)
  for i in 0 ..< 16:
    result[i] = dst[i]

proc aesEcbDecryptBlock*(key: openArray[byte], block16: openArray[byte]): array[16, byte] =
  var ctx: rijndael.aes256
  ctx.init(key)
  var src = newSeq[byte](16)
  for i in 0 ..< 16:
    src[i] = block16[i]
  var dst = newSeq[byte](16)
  ctx.decrypt(src, dst)
  for i in 0 ..< 16:
    result[i] = dst[i]

proc igeEncrypt*(key: openArray[byte], iv: openArray[byte], data: var seq[byte]) =
  doAssert data.len mod 16 == 0, "IGE: длина должна быть кратна 16"
  doAssert iv.len == 32, "IGE iv = 32 байта (X ++ Y)"
  var x: array[16, byte]
  var y: array[16, byte]
  for i in 0 ..< 16:
    x[i] = iv[i]
    y[i] = iv[16 + i]
  for off in countup(0, data.len - 1, 16):
    var m: array[16, byte]
    var c: array[16, byte]
    for i in 0 ..< 16:
      m[i] = data[off + i] xor x[i]        # P_i ⊕ X_{i-1}
    c = aesEcbEncryptBlock(key, m)
    for i in 0 ..< 16:
      c[i] = c[i] xor y[i]                 # ⊕ Y_{i-1}
      x[i] = c[i]                          # X_i = C_i
      y[i] = data[off + i]                 # Y_i = P_i
      data[off + i] = c[i]

proc igeDecrypt*(key: openArray[byte], iv: openArray[byte], data: var seq[byte]) =
  doAssert data.len mod 16 == 0
  doAssert iv.len == 32
  var x: array[16, byte]
  var y: array[16, byte]
  for i in 0 ..< 16:
    x[i] = iv[i]
    y[i] = iv[16 + i]
  for off in countup(0, data.len - 1, 16):
    var c: array[16, byte]
    var m: array[16, byte]
    for i in 0 ..< 16:
      c[i] = data[off + i] xor y[i]        # C_i ⊕ Y_{i-1} (Y = prev plaintext)
    m = aesEcbDecryptBlock(key, c)
    for i in 0 ..< 16:
      m[i] = m[i] xor x[i]                 # ⊕ X_{i-1} (X = prev ciphertext)
      x[i] = data[off + i]                 # X_i = C_i
      y[i] = m[i]                          # Y_i = P_i
      data[off + i] = m[i]

# --- тест: IGE(decrypt, encrypt(x)) == x ---
when isMainModule:
  import nimcrypto/sysrand
  var key, iv: array[32, byte]
  discard sysrand.randomBytes(key)
  discard sysrand.randomBytes(iv)
  var data = newSeq[byte](64)
  discard sysrand.randomBytes(data)
  let orig = data
  igeEncrypt(key, iv, data)
  doAssert data != orig
  igeDecrypt(key, iv, data)
  doAssert data == orig
  echo "ige roundtrip ok"
