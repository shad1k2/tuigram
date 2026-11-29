#!/usr/bin/env python3
"""Relay: принимает байты от Nim-клиента, отправляет их в реальный DC,
пересылает ответ обратно. Так видно, что именно уходит на провод."""
import socket, sys, threading

LISTEN = ("127.0.0.1", 8896)
DC = ("149.154.167.51", 443)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(LISTEN)
srv.listen(1)
print("relay слушает", LISTEN, "-> ", DC, flush=True)

client, _ = srv.accept()
up = socket.create_connection(DC, timeout=10)
print("соединение с DC установлено", flush=True)


def to_dc():
    try:
        while True:
            d = client.recv(65536)
            if not d:
                break
            print("-> DC", len(d), "байт:", d[:48].hex(), flush=True)
            up.sendall(d)
    except Exception as e:
        print("-> DC прервано:", e, flush=True)


def to_client():
    try:
        while True:
            d = up.recv(65536)
            if not d:
                break
            print("<- DC", len(d), "байт:", d[:48].hex(), flush=True)
            client.sendall(d)
    except Exception as e:
        print("<- DC прервано:", e, flush=True)


threading.Thread(target=to_dc, daemon=True).start()
threading.Thread(target=to_client, daemon=True).start()
try:
    while True:
        client.settimeout(15)
        d = client.recv(65536)
        if not d:
            break
        print("<- клиент", len(d), "байт:", d[:48].hex(), flush=True)
        up.sendall(d)
except Exception as e:
    print("итог:", e, flush=True)
