#!/usr/bin/env python3
"""Эталон: отправляет НАШ зашифрованный кадр (из dump_frame) на живой DC
и расшифровывает ответ по MTProto 2.0. Проверяет наш конверт независимо
от Nim-кода.

Использование: python3 tests/verify_frame.py /tmp/opencode/frame.txt
"""
import os, socket, struct, sys, hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_ctr_stream_enc(data, key, iv):
    c = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return c


def aes_ecb_enc_block(key, block):
    c = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return c.update(block) + c.finalize()


def aes_ecb_dec_block(key, block):
    c = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return c.update(block) + c.finalize()


def ige_encrypt(key, iv, data):
    x, y = iv[:16], iv[16:]
    out = bytearray()
    for off in range(0, len(data), 16):
        p = data[off:off + 16]
        m = bytes(a ^ b for a, b in zip(p, x))
        c = aes_ecb_enc_block(key, m)
        c = bytes(a ^ b for a, b in zip(c, y))
        out += c
        x, y = c, p
    return bytes(out)


def ige_decrypt(key, iv, data):
    x, y = iv[:16], iv[16:]
    out = bytearray()
    for off in range(0, len(data), 16):
        c = data[off:off + 16]
        t = bytes(a ^ b for a, b in zip(c, y))
        m = aes_ecb_dec_block(key, t)
        m = bytes(a ^ b for a, b in zip(m, x))
        out += m
        x, y = c, m
    return bytes(out)


def calc_key(auth_key, msg_key, client):
    x = 0 if client else 8
    sha_a = hashlib.sha256(msg_key + auth_key[x:x + 36]).digest()
    sha_b = hashlib.sha256(auth_key[x + 40:x + 76] + msg_key).digest()
    aes_key = sha_a[:8] + sha_b[8:24] + sha_a[24:32]
    aes_iv = sha_b[:8] + sha_a[8:24] + sha_b[24:32]
    return aes_key, aes_iv


def decrypt_envelope(auth_key, frame):
    key_id = auth_key and hashlib.sha1(auth_key).digest()[-8:]
    assert frame[:8] == key_id, (frame[:8].hex(), key_id.hex())
    msg_key = frame[8:24]
    aes_key, aes_iv = calc_key(auth_key, msg_key, client=False)
    plain = ige_decrypt(aes_key, aes_iv, frame[24:])
    check = hashlib.sha256(auth_key[96:128] + plain).digest()[8:24]
    assert check == msg_key, "msg_key mismatch on server reply"
    salt, sess, msgid, seq, length = struct.unpack('<qqqii', plain[:32])
    return salt, sess, msgid, seq, plain[32:32 + length]


def connect_obf(host, port):
    s = socket.create_connection((host, port), timeout=15)
    while True:
        nonce = bytearray(os.urandom(64))
        if nonce[0] != 0xef and nonce[:4] not in (
                b'HEAD', b'POST', b'GET ', b'OPTI', b'\xee' * 4) \
                and nonce[4:8] != b'\x00' * 4:
            nonce[56:60] = b'\xee\xee\xee\xee'
            break
    rev = bytes(nonce[55:7:-1])
    enc_key, enc_iv = bytes(nonce[8:40]), bytes(nonce[40:56])
    dec_key, dec_iv = rev[0:32], rev[32:48]
    enc = Cipher(algorithms.AES(enc_key), modes.CTR(enc_iv)).encryptor()
    dec = Cipher(algorithms.AES(dec_key), modes.CTR(dec_iv)).decryptor()
    enc_stream = enc.update(bytes(nonce))
    nonce[56:64] = enc_stream[56:64]
    s.sendall(bytes(nonce))
    return s, enc, dec


def recv_exact(s, n):
    buf = b''
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError("соединение закрыто")
        buf += chunk
    return buf


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else '/tmp/opencode/frame.txt'
    vals = {}
    for line in open(path):
        k, _, v = line.strip().partition('=')
        vals[k] = v
    auth_key = bytes.fromhex(vals['key'])
    frame = bytes.fromhex(vals['frame'])
    print("auth_key_id:", hashlib.sha1(auth_key).digest()[-8:].hex())
    print("session:", vals['session'], "msgid:", vals['msgid'], "salt:", vals['salt'])
    print("frame:", len(frame), "байт")

    host, port = '149.154.167.51', 443
    s, enc, dec = connect_obf(host, port)
    s.sendall(enc.update(struct.pack('<i', len(frame)) + frame))
    print("кадр отправлен, ждём ответ...")
    s.settimeout(15)
    try:
        hdr = dec.update(recv_exact(s, 4))
        length = struct.unpack('<i', hdr)[0]
        print("длина ответа:", length)
        data = dec.update(recv_exact(s, length))
        print("ответ:", len(data), "байт:", data[:32].hex())
        try:
            salt, sess, msgid, seq, body = decrypt_envelope(auth_key, data)
            print("РАСШИФРОВАНО: salt=%d session=%d msgid=%d seq=%d body=%s"
                  % (salt, sess, msgid, seq, body.hex()))
            if len(body) >= 4:
                print("ctor:", hex(struct.unpack('<I', body[:4])[0]))
            # сохраняем ответ для проверки Nim-дешифровки
            open('/tmp/opencode/server_reply.bin', 'wb').write(data)
        except Exception as e:
            print("ошибка расшифровки ответа:", repr(e))
    except Exception as e:
        print("ошибка/таймаут:", repr(e))
    s.close()


main()