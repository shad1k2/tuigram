## Проверка: как считается fingerprint RSA-ключа Telegram.
## Сервер прислал fingerprints (как long, LE):
##   0xd09d1d85de64fd85, 0xb30fc3509f7b7a5, 0xc3b42b026ce86b21
import std/[strutils]
import ../src/mtproto/crypto/rsa
import ../src/mtproto/crypto/bn

let keys = loadRsaKeysDir("src/mtproto/schema/rsa_keys")
echo "ключей: ", keys.len
for k in keys:
  var hex = ""
  for i in 0 ..< 8:
    hex.add k.fingerprint[i].toHex
  let nb = bnToBytes(k.n)
  let eb = bnToBytes(k.e)
  echo "    n.len=", nb.len
  echo "    e.len=", eb.len
  var v: uint64
  for i in 0 ..< 8:
    v = v or (uint64(k.fingerprint[i]) shl (8 * i))
  echo "  fingerprint bytes = ", hex, "  long = 0x", toHex(v, 16)
echo "ожидаем от сервера: 0xd09d1d85de64fd85 0xb30fc3509f7b7a5 0xc3b42b026ce86b21"
