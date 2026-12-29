import socket
import sys
import time

host, port, pause = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
connection = socket.create_connection((host, port), timeout=30)
connection.sendall(b"GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
got = len(connection.recv(65536))
time.sleep(pause)
more = 0
end = time.time() + 5
while time.time() < end:
    chunk = connection.recv(1 << 20)
    if not chunk:
        break
    more += len(chunk)
print("pause=ok" if more > 1_000_000 else f"pause=cut after {got + more} bytes")
