import asyncio
import collections
import sys

host, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
codes = collections.Counter()
echoed = 0


async def one(index):
    global echoed
    source = f"127.0.3.{index % 250 + 1}"
    try:
        reader, writer = await asyncio.open_connection(host, port, local_addr=(source, 0))
        writer.write(b"GET /slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(-1), 60)
        text = data.decode(errors="replace")
        code = text.split(" ")[1] if text.startswith("HTTP/") else "none"
        codes[code] += 1
        if f"xff={source}" in text:
            echoed += 1
        writer.close()
    except Exception:
        codes["error"] += 1


async def main():
    await asyncio.gather(*(one(i) for i in range(count)))
    print(f"visitors={count} codes={dict(codes)} site_saw_own_address={echoed}")


asyncio.run(main())
