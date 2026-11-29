#!/usr/bin/env python3
"""Проверка: handshake без обфускации (обычный intermediate) vs с обфускацией."""
import os, socket, struct, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def ctr256(data, key, iv):
    c = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return c.update(data) + c.finalize()


def build_plain_req():
    inner = struct.pack("<I", 0xBE7E8EF1) + os.urandom(16)
    pad = (-len(inner)) % 16 + 16 * (os.urandom(1)[0] % 16)
    body = struct.pack("<QI", 0, len(inner) + pad) + inner + os.urandom(pad)
    return struct.pack("<Q", 0) + body


def try_plain(host, port):
    print(f"--- без обфускации: {host}:{port}")
    s = socket.create_connection((host, port), timeout=8)
    s.settimeout(8)
    s.sendall(b"\xee" * 4)                      # intermediate magic
    payload = build_plain_req()
    s.sendall(struct.pack("<i", len(payload)) + payload)
    try:
        data = s.recv(4096)
        print("  ответ:", len(data), "байт", data[:32].hex())
    except Exception as e:
        print("  нет ответа:", e)
    s.close()


def try_obf(host, port):
    print(f"--- с обфускацией: {host}:{port}")
    s = socket.create_connection((host, port), timeout=8)
    s.settimeout(8)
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
    payload = build_plain_req()
    s.sendall(ctr256(struct.pack("<i", len(payload)) + payload, enc_key, enc_iv))
    try:
        data = s.recv(4096)
        print("  ответ:", len(data), "байт", data[:32].hex())
    except Exception as e:
        print("  нет ответа:", e)
    s.close()


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "both"
    hosts = [("149.154.167.51", 443), ("149.154.167.50", 443),
             ("149.154.175.53", 443), ("91.108.56.130", 443)]
    for h, p in hosts:
        if mode in ("plain", "both"):
            try_plain(h, p)
        if mode in ("obf", "both"):
            try_obf(h, p)
