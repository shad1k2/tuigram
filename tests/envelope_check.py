#!/usr/bin/env python3
"""Вторая половина кросс-проверки: читает дамп envelope_debug и
пересчитывает всё по эталонным формулам MTProto 2.0 (Python/cryptography).

Использование:
  ./build/envelope_debug > /tmp/opencode/envelope.txt
  python3 tests/envelope_check.py /tmp/opencode/envelope.txt
"""
import hashlib
import struct
import sys

sys.path.insert(0, '/tmp/opencode/pylibs')
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_ecb_enc(key, block):
    c = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return c.update(block) + c.finalize()


def aes_ecb_dec(key, block):
    c = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return c.update(block) + c.finalize()


def ige_encrypt(key, iv, data):
    # Telethon aes.py: iv1 = iv[:16] (xor с plaintext), iv2 = iv[16:]
    iv1, iv2 = iv[:16], iv[16:]
    aes_e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = bytearray()
    for off in range(0, len(data), 16):
        p = data[off:off + 16]
        block = bytes(a ^ b for a, b in zip(p, iv1))
        c = aes_e.update(block)
        c = bytes(a ^ b for a, b in zip(c, iv2))
        iv1, iv2 = c, p
        out += c
    return bytes(out)


def ige_decrypt(key, iv, data):
    iv1, iv2 = iv[:16], iv[16:]
    aes_d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    out = bytearray()
    for off in range(0, len(data), 16):
        c = data[off:off + 16]
        block = bytes(a ^ b for a, b in zip(c, iv2))
        m = aes_d.update(block)
        m = bytes(a ^ b for a, b in zip(m, iv1))
        iv1, iv2 = c, m
        out += m
    return bytes(out)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else '/tmp/opencode/envelope.txt'
    vals = {}
    for line in open(path):
        k, _, v = line.strip().partition('=')
        if k:
            vals[k] = v

    key = bytes.fromhex(vals['vector_key'])
    inner = bytes.fromhex(vals['vector_inner'])
    nim_msgkey = vals['vector_msgkey']
    nim_aeskey = vals['vector_aeskey']
    nim_aesiv = vals['vector_aesiv']
    nim_frame = vals['vector_frame']

    ok = True

    def check(name, ours, theirs_hex):
        nonlocal ok
        if ours.hex() == theirs_hex.lower():
            print('ok  ', name)
        else:
            ok = False
            print('FAIL', name)
            print('     nim: ', theirs_hex)
            print('     python:', ours.hex())

    # SHA примитивы
    check('SHA256(key)', hashlib.sha256(key).digest(), vals['vector_sha256_key'])
    check('SHA1(key)', hashlib.sha1(key).digest(), vals['vector_sha1_key'])

    # msg_key (x=0: client->server)
    msg_key_large = hashlib.sha256(key[88:120] + inner).digest()
    msg_key = msg_key_large[8:24]
    check('msg_key', msg_key, nim_msgkey)

    # aes_key/iv
    sha_a = hashlib.sha256(msg_key + key[0:36]).digest()
    sha_b = hashlib.sha256(key[40:76] + msg_key).digest()
    aes_key = sha_a[:8] + sha_b[8:24] + sha_a[24:32]
    aes_iv = sha_b[:8] + sha_a[8:24] + sha_b[24:32]
    check('aes_key', aes_key, nim_aeskey)
    check('aes_iv', aes_iv, nim_aesiv)

    # AES-ECB первый блок
    check('AES-256-ECB(first block)', aes_ecb_enc(aes_key, inner[:16]),
          vals['vector_ecb_first_block'])

    # IGE всего inner
    ct = ige_encrypt(aes_key, aes_iv, inner)
    key_id = hashlib.sha1(key).digest()[-8:]
    frame = key_id + msg_key + ct
    check('frame (key_id+msg_key+IGE)', frame, nim_frame)

    # и обратно: расшифровка nim-кадра должна дать inner
    back = ige_decrypt(aes_key, aes_iv, bytes.fromhex(nim_frame)[24:])
    check('IGE decrypt(nim frame) == inner', back, inner.hex())

    # заголовок inner
    salt, sess, msgid, seq, mlen = struct.unpack('<QQQII', inner[:32])
    print('     inner header: salt=%d session=%d msgid=%d seq=%d len=%d'
          % (salt, sess, msgid, seq, mlen))

    print('ИТОГ:', 'все примитивы совпадают' if ok else 'ЕСТЬ РАСХОЖДЕНИЯ')
    sys.exit(0 if ok else 1)


main()
