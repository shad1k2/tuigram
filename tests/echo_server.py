#!/usr/bin/env python3
"""Echo-сервер: читает и отправляет обратно те же байты."""
import socket, sys

HOST, PORT = "127.0.0.1", 8897
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((HOST, PORT))
srv.listen(5)
print("echo на", HOST, PORT, flush=True)
conn, _ = srv.accept()
conn.settimeout(8)
try:
    while True:
        d = conn.recv(65536)
        if not d:
            break
        print("получено", len(d), "байт:", d[:32].hex(), flush=True)
        conn.sendall(d)
except Exception as e:
    print("итог:", e, flush=True)
