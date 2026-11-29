## PBKDF2-HMAC-SHA512 через OpenSSL (для облачного пароля Telegram).
## Спека SRP: core.telegram.org/api/srp

{.passL: "-lcrypto".}

proc EVP_sha512(): pointer {.importc, header: "<openssl/evp.h>".}

proc PKCS5_PBKDF2_HMAC(password: ptr byte, passlen: cint,
                       salt: ptr byte, saltlen: cint,
                       iterations: cint, digest: pointer,
                       keylen: cint, output: ptr byte): cint {.
    importc, header: "<openssl/evp.h>".}

proc pbkdf2Sha512*(password, salt: openArray[byte], iterations: int,
                   keyLen: int): seq[byte] =
  result = newSeq[byte](keyLen)
  let pw = if password.len > 0: unsafeAddr password[0] else: nil
  let sl = if salt.len > 0: unsafeAddr salt[0] else: nil
  let rc = PKCS5_PBKDF2_HMAC(pw, password.len.cint,
                             sl, salt.len.cint,
                             iterations.cint, EVP_sha512(),
                             keyLen.cint, addr result[0])
  if rc != 1:
    raise newException(CatchableError, "PBKDF2-HMAC-SHA512 failed")