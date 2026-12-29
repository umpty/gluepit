import socket
import sys
import time

host, port, kind = sys.argv[1], int(sys.argv[2]), sys.argv[3]
connection = socket.create_connection((host, port), timeout=10)
if kind == "ws":
    connection.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        data += connection.recv(4096)
    if not data.startswith(b"HTTP/1.1 101"):
        print("ws=no", data.split(b"\r\n")[0].decode())
        sys.exit(0)
    connection.sendall(b"ping")
    echoed = connection.recv(16)
    print("ws=ok" if echoed == b"ping" else "ws=no echo")
else:
    started = time.time()
    connection.sendall(b"GET /sse HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    first = None
    data = b""
    while True:
        chunk = connection.recv(4096)
        if not chunk:
            break
        data += chunk
        if first is None and b"data: 0" in data:
            first = time.time() - started
    total = time.time() - started
    events = data.count(b"data: ")
    ok = first is not None and first < 1.5 and total > 2.0 and events == 6
    print(f"sse={'ok' if ok else 'no'} first_event={first} total={total:.1f} events={events}")
