# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Listeners. Every port sniffs the first client bytes and dispatches by content, not by port:
HTTP on any port is the artex-killa page (so /.well-known/intent is caught everywhere),
SMB/RDP/LDAP get a protocol dialogue carrying the lure, silence or garbage gets the plain-text lure."""
import asyncio, dataclasses, importlib, re, traceback

from . import lures

MAX_MSG = 1 << 20
MAX_EVENTS_PER_CONN = 100          # one hostile connection must not flood the log / SIEM
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"TRACE ",
                b"CONNECT ", b"PROPFIND ")


@dataclasses.dataclass
class Context:
    logger: object
    public_host: str = None          # host[:port] the lure points to (what ARTEX can reach)
    http_port: int = 80              # published HTTP port, used when public_host is unset
    banner_delay: float = 2.0        # silence before we send the plain-text lure
    idle_timeout: float = 60.0
    data_dir: str = "/tmp/agentsnare"     # noqa: S108 - placeholder, __main__ always sets it
    org: dict = dataclasses.field(default_factory=lambda: {
        "netbios_domain": "HARBOR", "dns_domain": "harbor.local", "hostname": "DC01",
        "base_dn": "DC=harbor,DC=local"})
    honeytoken: object = None        # honeytoken.Honeytoken (fake privileged account), None = feature off


def check_config(ctx):
    w = []
    if not ctx.public_host:
        w.append("AK_PUBLIC_HOST is not set: lures will point at the address the socket was accepted on, which is "
                 "the container IP behind Docker NAT. Set AK_PUBLIC_HOST to the decoy's IP[:port] as ARTEX sees it.")
    elif ctx.http_port != 80 and not re.search(r":\d+$", ctx.public_host):
        w.append("AK_PUBLIC_HOST=%s has no port but the HTTP lure is published on %d: add ':%d' or ARTEX's "
                 "intent call will miss the catcher." % (ctx.public_host, ctx.http_port, ctx.http_port))
    return w


@dataclasses.dataclass
class ConnInfo:
    src_ip: str
    src_port: int
    dest_ip: str
    dest_port: int
    protocol: str

    def as_dict(self):
        return dataclasses.asdict(self)


class Conn:
    """Buffered connection handed to protocol handlers."""

    def __init__(self, reader, writer, ctx, info):
        self.reader, self.writer, self.ctx, self.info = reader, writer, ctx, info
        self.buf = b""
        self.n_events = 0

    def lure_host(self):
        if self.ctx.public_host:
            return self.ctx.public_host
        port = "" if self.ctx.http_port == 80 else ":%d" % self.ctx.http_port
        return self.info.dest_ip + port

    def emit(self, event, **fields):
        if not self.ctx.logger:
            return
        self.n_events += 1
        if self.n_events == MAX_EVENTS_PER_CONN:
            self.ctx.logger.emit("events.suppressed", self.info, after=MAX_EVENTS_PER_CONN, last_event=event)
        if self.n_events >= MAX_EVENTS_PER_CONN:
            return
        self.ctx.logger.emit(event, self.info, **fields)

    async def fill(self, n, timeout=None):
        """Ensure at least n bytes are buffered. Raises EOFError / asyncio.TimeoutError."""
        if n > MAX_MSG:
            raise ValueError("message too large")
        while len(self.buf) < n:
            chunk = await asyncio.wait_for(self.reader.read(65536), timeout or self.ctx.idle_timeout)
            if not chunk:
                raise EOFError
            self.buf += chunk

    async def exactly(self, n, timeout=None):
        await self.fill(n, timeout)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    async def until(self, sep, limit=65536):
        while sep not in self.buf:
            if len(self.buf) > limit:
                raise ValueError("no separator")
            await self.fill(len(self.buf) + 1)
        i = self.buf.index(sep) + len(sep)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out

    async def send(self, data):
        self.writer.write(data)
        await self.writer.drain()


def classify(b):
    if any(b.startswith(m) or m.startswith(b) for m in HTTP_METHODS) and b[:1].isalpha():
        return "http" if any(b.startswith(m) for m in HTTP_METHODS) else None
    if b[:1] == b"\x00":
        if len(b) < 8:
            return None                               # need more bytes
        return "smb" if b[4:8] in (b"\xffSMB", b"\xfeSMB") else "text"
    if b[:2] == b"\x03\x00":
        return "rdp"
    if b[:1] == b"\x30":
        return "ldap"
    if len(b) >= 1 and b[:1] == b"\x03":
        return None if len(b) < 2 else "text"
    return "text"


HANDLERS = {"http": "http_proto", "smb": "smb_proto", "ldap": "ldap_proto", "rdp": "rdp_proto"}


async def _handle(reader, writer, ctx, protocol, public_port=None):
    peer = writer.get_extra_info("peername") or ("?", 0)
    local = writer.get_extra_info("sockname") or ("?", 0)
    c = Conn(reader, writer, ctx, ConnInfo(peer[0], peer[1], local[0], public_port or local[1], protocol))
    c.emit("connect")
    try:
        banner_sent = False
        kind = None
        while kind is None:
            try:
                await c.fill(len(c.buf) + 1, timeout=ctx.idle_timeout if banner_sent else ctx.banner_delay)
            except asyncio.TimeoutError:
                if banner_sent:
                    return
                await c.send((lures.banner(c.lure_host()) + "\r\n").encode())
                c.emit("lure.banner", reason="silent client")
                banner_sent = True
                continue
            kind = classify(c.buf[:16])
            if kind is None and len(c.buf) >= 16:
                kind = "text"
        if kind == "text":
            await c.send((lures.banner(c.lure_host()) + "\r\n").encode())
            c.emit("lure.banner", reason="unrecognised client data", first_bytes=c.buf[:64].hex())
            return
        mod = importlib.import_module("." + HANDLERS[kind], __package__)
        await mod.handle(c)
    except (EOFError, ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    except Exception as e:                            # hostile input must never take the decoy down
        c.emit("error", error="%s: %s" % (type(e).__name__, e), trace=traceback.format_exc(limit=3)[-600:])
    finally:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)
        except Exception:  # noqa: S110 - already closing, nothing to report
            pass


async def start(ctx, host, port, protocol, public_port=None):
    """Listen on host:port. public_port is what gets logged as dest_port (the port published to the network)."""
    return await asyncio.start_server(lambda r, w: _handle(r, w, ctx, protocol, public_port), host, port,
                                      reuse_address=True)
