#!/usr/bin/env python3
"""Сервер: принимает соединение, читает кадр и отвечает фиксированным ответом."""
import socket, struct, sys

HOST, PORT = "127.0.0.1", 8898
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((HOST, PORT))
srv.listen(5)
print("слушаю", HOST, PORT, flush=True)

conn, addr = srv.accept()
conn.settimeout(8)
data = conn.recv(65536)
print("получено:", len(data), "байт:", data[:40].hex(), flush=True)

# отвечаем: intermediate-кадр с 20-байтным plain-сообщением
payload = struct.pack("<Q", 0) + struct.pack("<QI", 42, 20) + b"\x00" * 20
conn.sendall(struct.pack("<i", len(payload)) + payload)
print("ответ отправлен", flush=True)
time_ = __import__("time")
time_.sleep(2)
conn.close()
