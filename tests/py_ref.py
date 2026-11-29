#!/usr/bin/env python3
"""Эталонный клиент: обфускация + req_pq_multi, ровно по образцу Pyrogram.
Цель — отделить наши ошибки от проблемы сети/сервера."""
import os, socket, struct, hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def ctr256(data, key, iv):
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return cipher.update(data) + cipher.finalize()


def main():
    host, port = "149.154.167.51", 443
    s = socket.create_connection((host, port), timeout=10)

    # --- init (обфускация), как в Pyrogram tcp_intermediate_o.py ---
    while True:
        nonce = bytearray(os.urandom(64))
        if bytes([nonce[0]]) != b"\xef" and nonce[:4] not in (
            b"HEAD", b"POST", b"GET ", b"OPTI", b"\xee" * 4
        ) and nonce[4:8] != b"\x00" * 4:
            nonce[56] = nonce[57] = nonce[58] = nonce[59] = 0xEE
            break

    temp = bytearray(nonce[55:7:-1])
    enc_key, enc_iv = bytes(nonce[8:40]), bytes(nonce[40:56])
    dec_key, dec_iv = bytes(temp[0:32]), bytes(temp[32:48])

    nonce[56:64] = ctr256(bytes(nonce), enc_key, enc_iv)[56:64]
    s.sendall(bytes(nonce))
    print("init отправлен")

    # --- req_pq_multi (no-crypto) ---
    # auth_key_id=0 | msg_id=0 | len | data | padding
    inner = struct.pack("<I", 0xBE7E8EF1) + os.urandom(16)
    pad = (-len(inner)) % 16 + 16 * (os.urandom(1)[0] % 16)
    body = struct.pack("<QI", 0, len(inner) + pad) + inner + os.urandom(pad)
    payload = struct.pack("<Q", 0) + body

    s.sendall(ctr256(struct.pack("<i", len(payload)) + payload, enc_key, enc_iv))
    print("req_pq_multi отправлен:", len(payload))

    # --- читаем ответ ---
    try:
        s.settimeout(10)
        data = s.recv(4096)
        print("ответ сервера:", len(data), "байт:", data[:48].hex())
        # расшифровка: сначала 4 байта длины
        dec = ctr256(data, dec_key, dec_iv)
        length = struct.unpack("<i", dec[:4])[0]
        print("длина кадра:", length)
        rest = ctr256(dec[4:4 + length], dec_key, dec_iv)
        print("данные:", rest[:48].hex())
    except Exception as e:
        print("ошибка/таймаут:", e)


main()
