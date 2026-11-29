#!/usr/bin/env python3
"""Офлайн-проверка НАШЕГО клиентского конверта (без сети!).

Берёт frame.txt от dump_frame (key=..., session=..., msgid=..., frame=...)
и расшифровывает кадр ровно так, как это сделал бы сервер Telegram:
  * key_id      = SHA1(auth_key)[12:20]
  * x = 0       (сообщение client->server)
  * aes_key/iv  — из msg_key по MTProto 2.0
  * msg_key     = SHA256(auth_key[88:120] + plain + padding)[8:24]

Если всё сходится — наш Nim-конверт криптографически корректен,
и -404 означает проблему на стороне сервера (ключ/IP/троттлинг),
а не ошибку в secure.nim.

Использование: python3 tests/decrypt_frame.py /tmp/opencode/frame.txt
"""
import hashlib
import struct
import sys

sys.path.insert(0, '/tmp/opencode/pylibs')
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_ecb_block(key, block, decrypt=False):
    c = Cipher(algorithms.AES(key),
               modes.ECB()).decryptor() if decrypt else \
        Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return c.update(block) + c.finalize()


def ige_decrypt(key, iv, data):
    x, y = iv[:16], iv[16:]
    out = bytearray()
    for off in range(0, len(data), 16):
        c = data[off:off + 16]
        t = bytes(a ^ b for a, b in zip(c, y))
        m = aes_ecb_block(key, t, decrypt=True)
        m = bytes(a ^ b for a, b in zip(m, x))
        out += m
        x, y = c, m
    return bytes(out)


def calc_key_client_to_server(auth_key, msg_key):
    """x = 0: клиентское сообщение (так его читает сервер)."""
    x = 0
    sha_a = hashlib.sha256(msg_key + auth_key[x:x + 36]).digest()
    sha_b = hashlib.sha256(auth_key[x + 40:x + 76] + msg_key).digest()
    aes_key = sha_a[:8] + sha_b[8:24] + sha_a[24:32]
    aes_iv = sha_b[:8] + sha_a[8:24] + sha_b[24:32]
    return aes_key, aes_iv


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else '/tmp/opencode/frame.txt'
    vals = {}
    for line in open(path):
        k, _, v = line.strip().partition('=')
        vals[k] = v
    auth_key = bytes.fromhex(vals['key'])
    frame = bytes.fromhex(vals['frame'])
    session_dump = int(vals['session'])
    msgid_dump = int(vals['msgid'])
    salt_dump = int(vals['salt'])

    ok = True

    # 1) key_id
    key_id = hashlib.sha1(auth_key).digest()[-8:]
    if frame[:8] == key_id:
        print('ok  key_id =', key_id.hex())
    else:
        ok = False
        print('FAIL key_id: в кадре', frame[:8].hex(), 'ожидался', key_id.hex())

    # 2) расшифровка IGE
    msg_key = frame[8:24]
    aes_key, aes_iv = calc_key_client_to_server(auth_key, msg_key)
    plain = ige_decrypt(aes_key, aes_iv, frame[24:])

    # 3) проверка msg_key (серверная сторона, x=0 → auth_key[88:120])
    check = hashlib.sha256(auth_key[88:120] + plain).digest()[8:24]
    if check == msg_key:
        print('ok  msg_key (SHA256 auth_key[88:120]+plain) совпал')
    else:
        ok = False
        print('FAIL msg_key: кадр', msg_key.hex(), 'пересчёт', check.hex())

    # 4) заголовок: salt | session_id | msg_id | seq_no | msg_len
    salt, sess, msgid, seq, mlen = struct.unpack('<QQqii', plain[:32])
    print('    salt=%d session=%d msg_id=%d seq=%d len=%d (plain=%d байт)'
          % (salt, sess, msgid, seq, mlen, len(plain)))
    if sess == session_dump:
        print('ok  session_id совпал с дампом')
    else:
        ok = False
        print('FAIL session_id: %d != %d' % (sess, session_dump))
    if msgid == msgid_dump:
        print('ok  msg_id совпал с дампом')
    else:
        ok = False
        print('FAIL msg_id: %d != %d' % (msgid, msgid_dump))
    if salt == salt_dump:
        print('ok  salt совпал с дампом')
    else:
        ok = False
        print('FAIL salt: %d != %d' % (salt, salt_dump))
    if msgid % 4 == 0:
        print('ok  msg_id кратен 4')
    else:
        ok = False
        print('FAIL msg_id не кратен 4')
    if seq % 2 == 1:
        print('ok  seq_no нечётный (content-related)')
    else:
        ok = False
        print('FAIL seq_no чётный для content-related')

    # 5) тело и padding
    body = plain[32:32 + mlen]
    pad = plain[32 + mlen:]
    if mlen == 4 and body[:4] == struct.pack('<I', 0xc4f9186b):
        print('ok  тело = help.getConfig (4 байта)')
    else:
        ok = False
        print('FAIL тело:', body.hex())
    if 12 <= len(pad) <= 1024 and (32 + mlen + len(pad)) % 16 == 0:
        print('ok  padding %d байт, кратен 16 в сумме' % len(pad))
    else:
        ok = False
        print('FAIL padding: %d байт' % len(pad))

    print('ИТОГ:', 'конверт корректен' if ok else 'ЕСТЬ ОШИБКИ')
    sys.exit(0 if ok else 1)


main()
