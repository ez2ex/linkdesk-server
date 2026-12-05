"""LinkDesk relay server.

Каждый клиент держит постоянное управляющее соединение с сервером и
регистрируется под своим 9-значным ID. Сервер пересылает служебные
сообщения между ID (запрос, принятие, отказ...), а при старте сеанса
склеивает два "data"-соединения с одинаковым sid и просто гоняет байты
между ними. Так работает связь через NAT без проброса портов у клиентов.

Работает двумя способами на одном порту:
  * обычный TCP (локальная сеть, свой сервер с открытым портом);
  * WebSocket (ws:// / wss://) — для бесплатных хостингов вроде Render, которые
    пропускают только HTTP(S). Там же отвечает на обычный GET — проверка "жив ли".

Запуск:  python server.py --port 50070     (на хостинге порт берётся из $PORT)
"""
import argparse
import asyncio
import base64
import hashlib
import json
import logging
import os
import struct
import time

HDR = struct.Struct("!IB")
K_JSON = 0
MAX_CTRL = 1024 * 1024

log = logging.getLogger("relay")
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_MAX = 64 * 1024 * 1024


def ws_unmask(data, mask):
    n = len(data)
    if not n:
        return b""
    m = (mask * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(m, "little")).to_bytes(n, "little")


def ws_header(op, n):
    b1 = 0x80 | op
    if n < 126:
        return bytes([b1, n])
    if n < 65536:
        return bytes([b1, 126]) + struct.pack("!H", n)
    return bytes([b1, 127]) + struct.pack("!Q", n)


class PrefixReader:
    """Возвращает уже прочитанные байты, потом читает дальше из потока."""

    def __init__(self, reader, prefix):
        self.r = reader
        self.prefix = bytearray(prefix)

    async def readexactly(self, n):
        if not self.prefix:
            return await self.r.readexactly(n)
        take = bytes(self.prefix[:n])
        del self.prefix[:n]
        if len(take) < n:
            take += await self.r.readexactly(n - len(take))
        return take

    async def read(self, n):
        if self.prefix:
            take = bytes(self.prefix[:n])
            del self.prefix[:n]
            return take
        return await self.r.read(n)


class WSConn:
    """WebSocket-соединение, которое снаружи выглядит как обычный поток байт (reader + writer)."""

    def __init__(self, reader, writer):
        self.r = reader
        self.w = writer
        self.buf = bytearray()
        self.eof = False
        self.pinger = asyncio.create_task(self._ping_loop())

    async def _ping_loop(self):
        try:
            while not self.w.is_closing():
                await asyncio.sleep(20)
                self._send(0x9, b"ping")
                await self.w.drain()
        except Exception:
            pass

    def _send(self, op, data):
        if not self.w.is_closing():
            self.w.write(ws_header(op, len(data)) + data)

    async def _more(self):
        """Читает очередной кадр. False — соединение закрыто."""
        if self.eof:
            return False
        try:
            b1, b2 = await self.r.readexactly(2)
            op, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                (n,) = struct.unpack("!H", await self.r.readexactly(2))
            elif n == 127:
                (n,) = struct.unpack("!Q", await self.r.readexactly(8))
            if n > WS_MAX:
                raise ValueError("ws frame too big")
            mask = await self.r.readexactly(4) if b2 & 0x80 else None
            data = await self.r.readexactly(n) if n else b""
        except (asyncio.IncompleteReadError, ConnectionError, ValueError):
            self.eof = True
            return False
        if mask:
            data = ws_unmask(data, mask)
        if op in (0x0, 0x1, 0x2):
            self.buf += data
        elif op == 0x8:
            self._send(0x8, b"")
            self.eof = True
            return False
        elif op == 0x9:
            self._send(0xA, data)
        return True

    async def readexactly(self, n):
        while len(self.buf) < n:
            if not await self._more():
                raise asyncio.IncompleteReadError(bytes(self.buf), n)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    async def read(self, n):
        while not self.buf:
            if not await self._more():
                return b""
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def write(self, data):
        if data:
            self._send(0x2, bytes(data))

    async def drain(self):
        await self.w.drain()

    def is_closing(self):
        return self.w.is_closing()

    def close(self):
        self.pinger.cancel()
        try:
            self._send(0x8, b"")
        except Exception:
            pass
        self.w.close()

    def get_extra_info(self, name, default=None):
        return self.w.get_extra_info(name, default)


async def http_or_ws(first, reader, writer):
    """Разбирает HTTP-запрос. Возвращает WSConn при апгрейде, иначе отвечает сам и возвращает None."""
    head = first + await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if "websocket" in headers.get("upgrade", "").lower() and "sec-websocket-key" in headers:
        accept = base64.b64encode(hashlib.sha1((headers["sec-websocket-key"] + WS_GUID).encode()).digest())
        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        await writer.drain()
        return WSConn(reader, writer)
    body = f"LinkDesk relay OK. Online: {len(clients)}\n".encode()
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "
                 + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n"
                 + (b"" if lines[0].startswith("HEAD") else body))
    await writer.drain()
    writer.close()
    return None


class Client:
    def __init__(self, cid, name, writer):
        self.id = cid
        self.name = name
        self.writer = writer

    async def send(self, obj):
        data = json.dumps(obj).encode()
        self.writer.write(HDR.pack(len(data), K_JSON) + data)
        await self.writer.drain()


clients: dict[str, Client] = {}
owners: dict[str, str] = {}  # id -> секретный ключ клиента
sessions: dict[str, tuple[str, str, float]] = {}  # sid -> (viewer, host, ts)
waiting: dict[str, tuple] = {}  # sid -> (id, reader, writer, future)


async def read_frame(reader, limit=MAX_CTRL):
    n, kind = HDR.unpack(await reader.readexactly(HDR.size))
    if n > limit:
        raise ValueError("frame too big")
    return kind, await reader.readexactly(n)


def write_json(writer, obj):
    data = json.dumps(obj).encode()
    writer.write(HDR.pack(len(data), K_JSON) + data)


async def handle(reader, writer):
    peer = writer.get_extra_info("peername")
    try:
        first = await asyncio.wait_for(reader.readexactly(4), 15)
        if first in (b"GET ", b"HEAD"):
            ws = await http_or_ws(first, reader, writer)
            if ws is None:
                return
            reader = writer = ws
        else:
            reader = PrefixReader(reader, first)
    except Exception:
        writer.close()
        return
    try:
        kind, payload = await asyncio.wait_for(read_frame(reader), 30)
        msg = json.loads(payload)
    except Exception:
        writer.close()
        return
    t = msg.get("t")
    if t == "hello":
        await control_loop(msg, reader, writer, peer)
    elif t == "data":
        await data_conn(msg, reader, writer)
    else:
        writer.close()


async def control_loop(hello, reader, writer, peer):
    cid = str(hello.get("id", ""))
    name = str(hello.get("name", ""))[:64]
    if not (cid.isdigit() and len(cid) == 9):
        write_json(writer, {"t": "error", "reason": "bad_id"})
        await writer.drain()
        writer.close()
        return
    key = str(hello.get("key", ""))
    # ID принадлежит тому, кто первым зарегистрировал его со своим секретным ключом
    if not key or owners.setdefault(cid, key) != key:
        write_json(writer, {"t": "error", "reason": "id_taken"})
        await writer.drain()
        writer.close()
        return
    old = clients.get(cid)
    if old is not None:  # переподключение того же клиента — старое соединение выкидываем
        old.writer.close()
    me = Client(cid, name, writer)
    clients[cid] = me
    log.info("online %s (%s) from %s", cid, name, peer)
    await me.send({"t": "hello_ok", "online": len(clients)})
    try:
        while True:
            kind, payload = await asyncio.wait_for(read_frame(reader), 90)
            msg = json.loads(payload)
            t = msg.get("t")
            if t == "ping":
                await me.send({"t": "pong"})
            elif t == "relay":
                await relay(me, msg)
            elif t == "rename":
                me.name = str(msg.get("name", ""))[:64]
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError, json.JSONDecodeError):
        pass
    finally:
        if clients.get(cid) is me:
            del clients[cid]
        log.info("offline %s", cid)
        writer.close()


async def relay(me, msg):
    to = str(msg.get("to", ""))
    inner = msg.get("msg") or {}
    if to == me.id:
        await me.send({"t": "relay_err", "to": to, "reason": "self", "sid": inner.get("sid")})
        return
    target = clients.get(to)
    if target is None:
        await me.send({"t": "relay_err", "to": to, "reason": "offline", "sid": inner.get("sid")})
        return
    # Запоминаем пару участников сеанса, чтобы потом пустить только их data-соединения
    if inner.get("t") == "req" and isinstance(inner.get("sid"), str):
        sessions[inner["sid"]] = (me.id, to, time.time())
    try:
        await target.send({"t": "relay", "from": me.id, "from_name": me.name, "msg": inner})
    except ConnectionError:
        await me.send({"t": "relay_err", "to": to, "reason": "offline", "sid": inner.get("sid")})


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(256 * 1024)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def data_conn(msg, reader, writer):
    sid = str(msg.get("sid", ""))
    cid = str(msg.get("id", ""))
    pair = sessions.get(sid)
    if pair is None or cid not in pair[:2]:
        write_json(writer, {"t": "error", "reason": "bad_session"})
        await writer.drain()
        writer.close()
        return
    other = waiting.get(sid)
    if other is None:
        fut = asyncio.get_running_loop().create_future()
        waiting[sid] = (cid, reader, writer, fut)
        try:
            await asyncio.wait_for(asyncio.shield(fut), 40)
        except asyncio.TimeoutError:
            waiting.pop(sid, None)
            writer.close()
        return
    if other[0] == cid:
        writer.close()
        return
    del waiting[sid]
    sessions.pop(sid, None)
    _, r2, w2, fut = other
    for w in (writer, w2):
        write_json(w, {"t": "paired"})
    await writer.drain()
    await w2.drain()
    fut.set_result(True)
    log.info("session %s started", sid[:8])
    await asyncio.gather(pipe(reader, w2), pipe(r2, writer))
    log.info("session %s ended", sid[:8])


async def cleanup():
    while True:
        await asyncio.sleep(60)
        now = time.time()
        for sid, (_, _, ts) in list(sessions.items()):
            if now - ts > 300:
                sessions.pop(sid, None)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 50070)))
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    server = await asyncio.start_server(handle, args.host, args.port)
    log.info("LinkDesk relay listening on %s:%d", args.host, args.port)
    asyncio.create_task(cleanup())
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
