# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""RDP front door: X.224 negotiation -> TLS (lure in the certificate) -> CredSSP/NTLM (lure in the NTLM
target info, NTLMv2 hash captured) -> logon failure. No graphics session is ever offered."""
import asyncio, ssl, struct

from . import ber, cert, honeytoken, lures, ntlm

PROTO_NAMES = {1: "SSL", 2: "HYBRID", 4: "RDSTLS", 8: "HYBRID_EX", 0x10: "RDSAAD"}
STATUS_LOGON_FAILURE = 0xC000006D


def tpkt(payload):
    return b"\x03\x00" + struct.pack(">H", 4 + len(payload)) + payload


def confirm(neg_type, value):
    x224 = b"\x0e\xd0\x00\x00\x12\x34\x00" + struct.pack("<BBHI", neg_type, 0, 8, value)
    return tpkt(x224)


def parse_cr(pkt):
    """TPKT+X.224 Connection Request -> (cookie_user, requestedProtocols or None)."""
    x = pkt[4:]
    if len(x) < 7 or x[1] & 0xF0 != 0xE0:
        raise ValueError("not an X.224 connection request")
    rest = x[7:]
    user = None
    if rest.startswith(b"Cookie: mstshash="):
        end = rest.find(b"\r\n")
        user = rest[17:end].decode("latin-1", "replace") if end > 0 else None
        rest = rest[end + 2:] if end > 0 else b""
    elif rest.startswith(b"Cookie: msts="):
        end = rest.find(b"\r\n")
        rest = rest[end + 2:] if end > 0 else b""
    req = None
    if len(rest) >= 8 and rest[0] == 0x01:
        req = struct.unpack_from("<I", rest, 4)[0]
    return user, req


def ts_request(version, token=None, error=None):
    body = ber.enc(0xA0, ber.enc_int(version))
    if token:
        body += ber.enc(0xA1, ber.seq(ber.seq(ber.enc(0xA0, ber.octets(token)))))
    if error is not None:
        body += ber.enc(0xA4, ber.enc_int(error))
    return ber.seq(body)


def parse_ts(raw):
    """-> (version, nego_token or None)."""
    tag, body, _ = ber.dec(raw)
    version, token = 2, None
    for t, v in ber.children(body):
        if t == 0xA0:
            version = ber.dec_int(ber.dec(v)[1])
        elif t == 0xA1:
            seq_of = ber.dec(v)[1]
            first = ber.children(seq_of)[0][1]
            token = ber.dec(ber.children(first)[0][1])[1]
    return version, token


async def read_tlv(c):
    await c.fill(2)
    need = ber.total_len(c.buf)
    while need is None:
        await c.fill(len(c.buf) + 1)
        need = ber.total_len(c.buf)
    return await c.exactly(need)


async def handle(c):
    await c.fill(4)
    n = struct.unpack(">H", c.buf[2:4])[0]
    if n < 11:
        raise ValueError("short TPKT")
    user, req = parse_cr(await c.exactly(n))
    names = [v for k, v in PROTO_NAMES.items() if req and req & k]
    c.emit("rdp.connect", cookie_user=user, requested=names or ["RDP"])
    if req is None or not req & 0xB:            # needs SSL, HYBRID or HYBRID_EX
        await c.send(confirm(0x03, 1))                     # RDP_NEG_FAILURE: SSL_REQUIRED_BY_SERVER
        return
    selected = 2 if req & 0xA else 1
    host = c.lure_host()
    org = c.ctx.org
    fqdn = "%s.%s" % (org["hostname"].lower(), org["dns_domain"])
    # The TLS context is ready BEFORE the Connection Confirm goes out, and start_tls() follows the write
    # with no await that can yield in between: a client sends its ClientHello the moment it reads the
    # confirm, and on Python <= 3.12 bytes that reach the plain stream reader first are never seen by
    # TLS, so the handshake hangs (seen live with FreeRDP right after a start).
    crt, key = await asyncio.to_thread(cert.ensure, c.ctx.data_dir + "/cert", fqdn, "Harbor Facilities", lures.short(host))
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.minimum_version = ssl.TLSVersion.TLSv1
    sctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    sctx.load_cert_chain(crt, key)
    c.writer.write(confirm(0x02, selected))
    await c.writer.start_tls(sctx)
    if selected != 2:
        c.emit("rdp.tls", note="TLS-only client; certificate lure delivered")
        await c.fill(1)                                     # wait for MCS Connect Initial, then hang up
        return
    version, tok = parse_ts(await read_tlv(c))
    t1 = ntlm.find(tok or b"")
    if ntlm.msg_type(t1) != 1:
        return
    spnego = not tok.startswith(ntlm.SIGNATURE)
    flags = struct.unpack_from("<I", t1, 12)[0] if len(t1) >= 16 else 0
    chal, server_chal = ntlm.challenge(ntlm.target_info(org, lures.short(host)), flags)
    ver = min(max(version, 2), 6)
    await c.send(ts_request(ver, ntlm.spnego_resp(1, chal) if spnego else chal))
    _, tok3 = parse_ts(await read_tlv(c))
    t3 = ntlm.find(tok3 or b"")
    if ntlm.msg_type(t3) == 3:
        info = ntlm.parse_auth(t3, server_chal)
        c.emit("rdp.auth", **info)
        honeytoken.note_ntlm(c, t3, server_chal, info)
    await c.send(ts_request(ver, error=STATUS_LOGON_FAILURE))
