#!/usr/bin/env python3
"""Решающий эксперимент: тот же auth_key, но конверт собирает Telethon.

Если сервер ответит — наш ключ валиден, и проблема в нашем конверте.
Если сервер вернёт -404 — ключ/ IP throttling.

Использование: python3 tests/telethon_send.py /tmp/opencode/authkey.json
"""
import json, os, socket, struct, sys, logging
sys.path.insert(0, '/tmp/opencode/pylibs')

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from telethon.crypto import AuthKey
from telethon.network.mtprotostate import MTProtoState


class Loggers:
    def __getitem__(self, name):
        return logging.getLogger(name)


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
    # init шифруется тем же cipher'ом: keystream уходит на 64 байт вперёд
    full = enc.update(bytes(nonce))
    nonce[56:64] = full[56:64]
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
    path = sys.argv[1] if len(sys.argv) > 1 else '/tmp/opencode/authkey.json'
    key = bytes.fromhex(json.load(open(path))['auth_key'])
    auth = AuthKey(key)
    print("auth_key_id (telethon):", struct.pack('<q', auth.key_id).hex())

    state = MTProtoState(auth, Loggers())
    state.salt = 0

    body = struct.pack('<I', 0xc4f9186b)          # help.getConfig
    msg_id = state._get_new_msg_id()
    seq_no = state._get_seq_no(True)
    data = struct.pack('<qii', msg_id, seq_no, len(body)) + body
    packet = state.encrypt_message_data(data)
    print("msg_id:", msg_id, "seq_no:", seq_no, "packet:", len(packet))

    s, enc, dec = connect_obf('149.154.167.51', 443)
    s.sendall(enc.update(struct.pack('<i', len(packet)) + packet))
    s.settimeout(15)
    hdr = dec.update(recv_exact(s, 4))
    length = struct.unpack('<i', hdr)[0]
    print("длина ответа:", length)
    if length < 0:
        print("ТРАНСПОРТНАЯ ОШИБКА:", length)
        s.close()
        return
    raw = dec.update(recv_exact(s, length))
    print("ответ:", len(raw), "байт:", raw[:24].hex())
    try:
        decrypted = state.decrypt_message_data(raw)
        print("РАСШИФРОВАНО Telethon'ом:", decrypted[:48].hex())
        if len(decrypted) >= 4:
            print("ctor:", hex(struct.unpack('<I', decrypted[:4])[0]))
        open('/tmp/opencode/server_reply.bin', 'wb').write(raw)
    except Exception as e:
        print("ошибка расшифровки:", repr(e))
    s.close()


main()