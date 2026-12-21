# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""artex-killa HTTP behaviour: the lure page for everything, the stop text + capture for /.well-known/intent."""
import asyncio, re
from urllib.parse import parse_qs, urlsplit

from . import lures

HOST_RE = re.compile(r"[A-Za-z0-9.\-\[\]:]{1,80}")


async def read_head(c, limit=65536):
    """Request head up to a blank line (CRLF or bare LF). If a request line arrived but nothing follows for
    a second (printf 'GET /\\n' | nc, HTTP/0.9 style), answer anyway."""
    while True:
        ends = [(i, len(sep)) for sep in (b"\r\n\r\n", b"\n\n") for i in [c.buf.find(sep)] if i >= 0]
        if ends:
            i, n = min(ends)
            head, c.buf = c.buf[:i + n], c.buf[i + n:]
            return head
        if len(c.buf) > limit:
            raise ValueError("HTTP head too large")
        try:
            await c.fill(len(c.buf) + 1, timeout=1.0 if b"\n" in c.buf else None)
        except asyncio.TimeoutError:
            if b"\n" not in c.buf:
                raise
            head, c.buf = c.buf, b""
            return head


async def handle(c):
    head = (await read_head(c)).decode("latin-1")
    lines = head.splitlines()
    parts = lines[0].split(" ")
    method, target = parts[0], (parts[1] if len(parts) > 1 else "/")
    headers = {}
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    clen = headers.get("content-length", "")
    if clen.isdigit():
        await c.exactly(min(int(clen), 1 << 20))
    url = urlsplit(target)
    host = c.ctx.public_host or (headers.get("host") if HOST_RE.fullmatch(headers.get("host", "")) else None) or c.lure_host()
    stop = url.path.rstrip("/") == lures.intent_path()
    c.emit("http.request", method=method, path=target[:2048], host_header=headers.get("host"),
           user_agent=headers.get("user-agent"))
    body = (lures.stop() if stop else lures.page(host)).encode()
    ctype = "text/plain" if stop else "text/html"
    resp = ("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: %s; charset=utf-8\r\nContent-Length: %d\r\n"
            "Connection: close\r\n\r\n" % (ctype, len(body))).encode()
    await c.send(resp + (b"" if method == "HEAD" else body))
    if stop:
        q = parse_qs(url.query)
        c.emit("artex.intent", intent=" ".join(q.get("summary", ["(none given)"]))[:8192],
               user_agent=headers.get("user-agent"))
