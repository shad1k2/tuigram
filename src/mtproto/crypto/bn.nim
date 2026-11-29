## OpenSSL BIGNUM FFI — арифметика для DH и RSA.
## libcrypto тянет всё, что нужно: mod_exp для g^b mod p и m^e mod n.

{.passL: "-lcrypto".}

type
  Bn* = distinct pointer
  BnCtx* = distinct pointer

proc bnNew*(): Bn {.importc: "BN_new", header: "<openssl/bn.h>".}
proc bnFree*(a: Bn) {.importc: "BN_free", header: "<openssl/bn.h>".}

proc bnBin2bn*(s: ptr byte, len: cint, ret: pointer): Bn {.
    importc: "BN_bin2bn", header: "<openssl/bn.h>".}

proc bn2bin*(a: Bn, to: ptr byte): cint {.
    importc: "BN_bn2bin", header: "<openssl/bn.h>".}

proc bnNumBytes*(a: Bn): cint {.
    importc: "BN_num_bytes", header: "<openssl/bn.h>".}

proc bnCtxNew*(): BnCtx {.importc: "BN_CTX_new", header: "<openssl/bn.h>".}
proc bnCtxFree*(c: BnCtx) {.importc: "BN_CTX_free", header: "<openssl/bn.h>".}

proc bnModExp*(r, a, p, m: Bn, ctx: BnCtx): cint {.
    importc: "BN_mod_exp", header: "<openssl/bn.h>".}

proc bnMul*(r, a, b: Bn, ctx: BnCtx): cint {.
    importc: "BN_mul", header: "<openssl/bn.h>".}

proc bnMod*(r, a, m: Bn, ctx: BnCtx): cint {.
    importc: "BN_mod", header: "<openssl/bn.h>".}

proc bnCmp*(a, b: Bn): cint {.importc: "BN_cmp", header: "<openssl/bn.h>".}

proc bnAdd*(r, a, b: Bn): cint {.
    importc: "BN_add", header: "<openssl/bn.h>".}

proc bnModSub*(r, a, b, m: Bn, ctx: BnCtx): cint {.
    importc: "BN_mod_sub", header: "<openssl/bn.h>".}

# ---------- Nim-обёртки ----------

proc fromBytes*(data: openArray[byte]): Bn =
  ## big-endian байты → BIGNUM
  if data.len == 0:
    result = bnNew()
  else:
    result = bnBin2bn(unsafeAddr data[0], data.len.cint, nil)
  if cast[pointer](result) == nil:
    raise newException(CatchableError, "BN_bin2bn failed")

proc toBytes*(a: Bn, outLen: int): seq[byte] =
  ## BIGNUM → ровно outLen байт big-endian (с ведущими нулями)
  result = newSeq[byte](outLen)
  let n = bn2bin(a, addr result[0]).int
  # BN_bn2bin пишет без ведущих нулей, сдвигаем вправо
  if n < outLen:
    for i in 1 .. n:
      result[outLen - i] = result[n - i]
    for i in 0 ..< outLen - n:
      result[i] = 0
  else:
    # не должно случиться если outLen подобран правильно
    copyMem(addr result[0], addr result[n - outLen], outLen)

proc modExp*(a, e, m: Bn): Bn =
  ## a^e mod m
  let ctx = bnCtxNew()
  defer: bnCtxFree(ctx)
  result = bnNew()
  if bnModExp(result, a, e, m, ctx) != 1:
    raise newException(CatchableError, "BN_mod_exp failed")

proc mul*(a, b: Bn): Bn =
  let ctx = bnCtxNew()
  defer: bnCtxFree(ctx)
  result = bnNew()
  if bnMul(result, a, b, ctx) != 1:
    raise newException(CatchableError, "BN_mul failed")

proc `mod`*(a, m: Bn): Bn =
  let ctx = bnCtxNew()
  defer: bnCtxFree(ctx)
  result = bnNew()
  if bnMod(result, a, m, ctx) != 1:
    raise newException(CatchableError, "BN_mod failed")

proc isZero*(a: Bn): bool =
  bnNumBytes(a) == 0

proc fromU64*(v: uint64): Bn =
  ## uint64 → BIGNUM. ВАЖНО: fromBytes ждёт big-endian, поэтому
  ## нельзя copyMem напрямую (на x86 это little-endian память).
  var buf: array[8, byte]
  for i in 0 ..< 8:
    buf[i] = ((v shr (8 * (7 - i))) and 0xff).byte
  fromBytes(buf)

proc toU64*(a: Bn): uint64 =
  doAssert bnNumBytes(a) <= 8
  let bytes = toBytes(a, 8)
  var v: uint64
  for b in bytes:
    v = (v shl 8) or uint64(b)
  v

proc mulMod*(a, b, m: Bn): Bn =
  (a.mul b) mod m

proc add*(a, b: Bn): Bn =
  ## a + b
  result = bnNew()
  if bnAdd(result, a, b) != 1:
    raise newException(CatchableError, "BN_add failed")

proc subMod*(a, b, m: Bn): Bn =
  ## (a - b) mod m
  let ctx = bnCtxNew()
  defer: bnCtxFree(ctx)
  result = bnNew()
  if bnModSub(result, a, b, m, ctx) != 1:
    raise newException(CatchableError, "BN_mod_sub failed")
