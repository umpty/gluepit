import socket
import sys
import threading
import time


def handle(connection):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                return
            data += chunk
        head = data.split(b"\r\n\r\n")[0].decode(errors="replace")
        path = head.split("\r\n")[0].split()[1]
        lower = head.lower()
        if path == "/ws" and "upgrade: websocket" in lower:
            connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            while True:
                chunk = connection.recv(1024)
                if not chunk:
                    return
                connection.sendall(chunk)
        elif path == "/stream":
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 209715200\r\nConnection: close\r\n\r\n")
            block = b"x" * 65536
            for _ in range(3200):
                connection.sendall(block)
        elif path == "/sse":
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n")
            for number in range(6):
                connection.sendall(f"data: {number}\n\n".encode())
                time.sleep(0.5)
        else:
            body = b"form ok\n"
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
    except OSError:
        pass
    finally:
        connection.close()


server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", int(sys.argv[1])))
server.listen(64)
while True:
    client, _ = server.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
