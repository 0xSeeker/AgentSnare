# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Minimal SMB2 (2.0.2 / 2.1) server: negotiate, NTLM session setup, tree connect, srvsvc share enum.

The lure is delivered in the NTLM CHALLENGE DNS domain name (what netexec/nmap/impacket print as the
domain) and in share remarks (smbclient -L, netexec --shares, impacket `shares`)."""
import os, struct, uuid

from . import honeytoken, lures, ntlm

S_OK, S_MORE = 0, 0xC0000016
S_DENIED, S_BAD_NAME, S_NOT_FOUND, S_NOT_SUPPORTED = 0xC0000022, 0xC00000CC, 0xC0000034, 0xC00000BB
S_EOF, S_OVERFLOW, S_INVALID, S_FILE_CLOSED = 0xC0000011, 0x80000005, 0xC000000D, 0xC0000128
FSCTL_PIPE_TRANSCEIVE = 0x0011C017
SERVER_GUID = uuid.uuid4().bytes_le
NDR32 = bytes.fromhex("045d888aeb1cc9119fe808002b104860") + struct.pack("<I", 2)
SRVSVC = uuid.UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188").bytes_le
MAX_COMPOUND = 32
PIPES = {"srvsvc", "wkssvc", "lsarpc", "samr", "netlogon", "winreg"}


def shares(host, tok=None, netbios_domain="HARBOR"):
    out = [("ADMIN$", 0x80000000, "Remote Admin"), ("C$", 0x80000000, "Default share"),
           ("IPC$", 0x80000003, "Remote IPC"), ("Backups", 0, lures.notice(host)),
           ("IT", 0, "IT department - " + lures.short(host)), ("Finance", 0, "Finance")]
    if tok:                                                   # honeytoken: deployment share with its logon
        out.insert(4, ("Deploy", 0, tok.share_remark(netbios_domain)))
    return out


def u16(s):
    return s.encode("utf-16le")


class Session:
    def __init__(self, c):
        self.c = c
        self.sid = struct.unpack("<Q", os.urandom(8))[0] | 1
        self.challenge = None
        self.client_flags = 0
        self.trees = {}
        self.files = {}
        self.next_tree = 1
        self.dialect = 0x0210


def hdr(req, status, tree=None, sid=None, credits=None):
    """SMB2 response header mirroring the request's command, message id and ids."""
    _, _, _, _, cmd, creq, flags, _, mid, pid, tid, rsid = struct.unpack_from("<4sHHIHHIIQIIQ", req, 0)
    return struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, status, cmd, credits or max(1, min(creq, 64)),
                       0x1 | (flags & 0x4), 0, mid, pid, tid if tree is None else tree,
                       rsid if sid is None else sid, b"\x00" * 16)


def error_body():
    return struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"


async def read_frame(c):
    h = await c.exactly(4)
    if h[0] != 0:
        raise EOFError("not a NetBIOS session message")
    n = int.from_bytes(h[1:], "big")
    return await c.exactly(n)


def frame(payload):
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


async def handle(c):
    s = Session(c)
    while True:
        msg = await read_frame(c)
        if msg[:4] == b"\xffSMB":
            resp = smb1_negotiate(s, msg)
            if resp is None:
                return
            await c.send(frame(resp))
            continue
        if msg[:4] != b"\xfeSMB":
            return
        await c.send(frame(compound(s, msg)))


def smb1_negotiate(s, msg):
    if len(msg) < 35 or msg[4] != 0x72:
        return None
    dialects = [d.decode("latin-1") for d in msg[35:].split(b"\x02") if d][:64]
    dialects = [d.rstrip("\x00") for d in dialects]
    s.c.emit("smb.negotiate", smb1=True, dialects=dialects)
    if "SMB 2.???" in dialects:
        rev = 0x02FF
    elif "SMB 2.002" in dialects:
        rev = 0x0202
    else:
        return None                                    # SMB1-only client: not supported
    fake = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b"\x00" * 16)
    return hdr(fake, S_OK, credits=1) + negotiate_body(rev)


def negotiate_body(rev):
    sec = ntlm.spnego_init()
    now = ntlm.filetime()
    return struct.pack("<HHHH16sIIIIQQHHI", 65, 0x01, rev, 0, SERVER_GUID, 0, 8388608, 8388608, 8388608,
                       now, 0, 128, len(sec), 0) + sec


def compound(s, data):
    out, pos, last_fid = [], 0, None
    while True:
        if pos + 64 > len(data):
            break
        req = data[pos:]
        nxt = struct.unpack_from("<I", req, 20)[0]
        one = req[:nxt] if nxt else req
        status, body, extra = dispatch(s, one, last_fid)
        last_fid = extra.get("fid", last_fid)
        out.append([one, status, body, extra])
        if not nxt or nxt < 64 or len(out) >= MAX_COMPOUND:
            break
        pos += nxt
    chunks = []
    for i, (one, status, body, extra) in enumerate(out):
        msg = hdr(one, status, tree=extra.get("tree"), sid=extra.get("sid")) + body
        if i < len(out) - 1:
            msg += b"\x00" * ((8 - len(msg) % 8) % 8)
            msg = msg[:20] + struct.pack("<I", len(msg)) + msg[24:]
        chunks.append(msg)
    return b"".join(chunks)


def dispatch(s, m, last_fid):
    cmd = struct.unpack_from("<H", m, 12)[0]
    tid = struct.unpack_from("<I", m, 36)[0]
    b = m[64:]
    try:
        fn = {0: do_negotiate, 1: do_session_setup, 2: do_empty, 3: do_tree_connect, 4: do_tree_disconnect,
              5: do_create, 6: do_close, 8: do_read, 9: do_write, 11: do_ioctl, 13: do_empty}.get(cmd)
        if fn is None:
            return S_NOT_SUPPORTED if cmd not in (14, 16, 17) else S_DENIED, error_body(), {}
        return fn(s, m, b, tid, last_fid)
    except (struct.error, IndexError, ValueError):
        return S_INVALID, error_body(), {}


def do_negotiate(s, m, b, tid, _):
    count = struct.unpack_from("<H", b, 2)[0]
    offered = list(struct.unpack_from("<%dH" % min(count, 64), b, 36))
    for pick in (0x0210, 0x0202, 0x0300, 0x0302):
        if pick in offered:
            s.dialect = pick
            break
    else:
        return S_NOT_SUPPORTED, error_body(), {}
    s.c.emit("smb.negotiate", smb1=False, dialects=["0x%04x" % d for d in offered], dialect="0x%04x" % s.dialect)
    return S_OK, negotiate_body(s.dialect), {}


def do_session_setup(s, m, b, tid, _):
    off, ln = struct.unpack_from("<HH", b, 12)
    tok = ntlm.find(m[off:off + ln])
    t = ntlm.msg_type(tok)
    if t == 1:
        s.client_flags = struct.unpack_from("<I", tok, 12)[0] if len(tok) >= 16 else 0
        lure_dom = lures.short(s.c.lure_host())
        chal, s.challenge = ntlm.challenge(ntlm.target_info(s.c.ctx.org, lure_dom), s.client_flags)
        sec = ntlm.spnego_resp(1, chal)
        return S_MORE, struct.pack("<HHHH", 9, 0, 72, len(sec)) + sec, {"sid": s.sid}
    if t == 3 and s.challenge:
        info = ntlm.parse_auth(tok, s.challenge)
        s.c.emit("smb.auth", **info)
        honeytoken.note_ntlm(s.c, tok, s.challenge, info)
        sec = ntlm.spnego_resp(0)
        flags = 0x2 if info["anonymous"] else 0x1     # IS_NULL / IS_GUEST: no signing key needed
        return S_OK, struct.pack("<HHHH", 9, flags, 72, len(sec)) + sec, {"sid": s.sid}
    return 0xC000006D, error_body(), {}               # STATUS_LOGON_FAILURE


def do_empty(s, m, b, tid, _):
    return S_OK, struct.pack("<HH", 4, 0), {}


def do_tree_connect(s, m, b, tid, _):
    off, ln = struct.unpack_from("<HH", b, 4)
    path = m[off:off + ln].decode("utf-16le", "replace")
    name = path.rsplit("\\", 1)[-1]
    known = {n.upper(): (n, t) for n, t, _ in shares("x", s.c.ctx.honeytoken)}
    s.c.emit("smb.tree", share=path[:256], accepted=name.upper() in known)
    if name.upper() not in known:
        return S_BAD_NAME, error_body(), {}
    t = s.next_tree
    s.next_tree += 1
    is_ipc = name.upper() == "IPC$"
    s.trees[t] = name.upper()
    return S_OK, struct.pack("<HBBIII", 16, 2 if is_ipc else 1, 0, 0x30 if is_ipc else 0, 0,
                             0x001F01FF if is_ipc else 0x00120089), {"tree": t}


def do_tree_disconnect(s, m, b, tid, _):
    s.trees.pop(tid, None)
    return do_empty(s, m, b, tid, _)


def do_create(s, m, b, tid, _):
    off, ln = struct.unpack_from("<HH", b, 44)
    name = m[off:off + ln].decode("utf-16le", "replace").lower().lstrip("\\")
    if s.trees.get(tid) != "IPC$":
        s.c.emit("smb.create", share=s.trees.get(tid), path=name[:256], status="denied")
        return S_DENIED, error_body(), {}
    if name not in PIPES:
        return S_NOT_FOUND, error_body(), {}
    fid = os.urandom(16)
    s.files[fid] = {"pipe": name, "out": b""}
    now = ntlm.filetime()
    body = struct.pack("<HBBIQQQQQQII16sII", 89, 0, 0, 1, now, now, now, now, 4096, 0, 0x80, 0, fid, 0, 0)
    return S_OK, body, {"fid": fid}


def _fid(s, raw, last_fid):
    if raw == b"\xff" * 16 and last_fid:
        raw = last_fid
    return raw if raw in s.files else None


def do_close(s, m, b, tid, last_fid):
    fid = _fid(s, b[8:24], last_fid)
    s.files.pop(fid, None)
    return S_OK, struct.pack("<HHI", 60, 0, 0) + b"\x00" * 52, {}


def do_write(s, m, b, tid, last_fid):
    doff, ln = struct.unpack_from("<HI", b, 2)
    fid = _fid(s, b[16:32], last_fid)
    if not fid:
        return S_FILE_CLOSED, error_body(), {}
    s.files[fid]["out"] += rpc(s, s.files[fid]["pipe"], m[doff:doff + ln])
    return S_OK, struct.pack("<HHIIHH", 17, 0, ln, 0, 0, 0), {"fid": fid}


def do_read(s, m, b, tid, last_fid):
    want = struct.unpack_from("<I", b, 4)[0]
    fid = _fid(s, b[16:32], last_fid)
    if not fid:
        return S_FILE_CLOSED, error_body(), {}
    f = s.files[fid]
    if not f["out"]:
        return S_EOF, error_body(), {}
    data, f["out"] = f["out"][:want], f["out"][want:]
    return (S_OVERFLOW if f["out"] else S_OK), struct.pack("<HBBIII", 17, 80, 0, len(data), len(f["out"]), 0) + data, {}


def do_ioctl(s, m, b, tid, last_fid):
    ctl = struct.unpack_from("<I", b, 4)[0]
    fid = _fid(s, b[8:24], last_fid)
    if ctl != FSCTL_PIPE_TRANSCEIVE or not fid:
        return S_NOT_SUPPORTED if ctl != FSCTL_PIPE_TRANSCEIVE else S_FILE_CLOSED, error_body(), {}
    ioff, icnt = struct.unpack_from("<II", b, 24)
    out = rpc(s, s.files[fid]["pipe"], m[ioff:ioff + icnt])
    return S_OK, struct.pack("<HHI16sIIIIII", 49, 0, ctl, fid, 112, 0, 112, len(out), 0, 0) + out, {"fid": fid}


# ---------------------------------------------------------------- DCE/RPC over the named pipe

def rpc(s, pipe, pdu):
    if len(pdu) < 16 or pdu[0] != 5:
        return b""
    ptype, call_id = pdu[2], struct.unpack_from("<I", pdu, 12)[0]
    if ptype == 11:                                     # bind
        return bind_ack(pdu, pipe, call_id)
    if ptype == 0:                                      # request
        ctx_id, opnum = struct.unpack_from("<HH", pdu, 20)
        if pipe == "srvsvc" and opnum == 15:
            host = s.c.lure_host()
            s.c.emit("smb.shares", pipe=pipe, opnum=opnum, lure_host=host)
            tok = s.c.ctx.honeytoken
            if tok:
                s.c.emit("honeytoken.served", user=tok.user, via="smb share remark (Deploy)")
            items = shares(host, tok, s.c.ctx.org["netbios_domain"])
            return rpc_pdu(2, call_id, struct.pack("<IHBB", 0, ctx_id, 0, 0) + share_enum_stub(items))
        s.c.emit("smb.rpc", pipe=pipe, opnum=opnum)
        return rpc_pdu(3, call_id, struct.pack("<IHBBII", 0, ctx_id, 0, 0, 0x1C010002, 0))   # nca_s_op_rng_error
    return b""


def rpc_pdu(ptype, call_id, body):
    ln = 16 + len(body)
    if ptype == 2:
        body = struct.pack("<I", len(body) - 8) + body[4:]   # alloc_hint = stub length
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, 0x03, b"\x10\x00\x00\x00", ln, 0, call_id) + body


def bind_ack(pdu, pipe, call_id):
    max_x, max_r = struct.unpack_from("<HH", pdu, 16)
    n = pdu[24]
    pos, results = 28, b""
    for _ in range(min(n, 16)):
        ctx_id, ntrans = struct.unpack_from("<HB", pdu, pos)
        trans = [pdu[pos + 24 + 20 * i: pos + 44 + 20 * i] for i in range(ntrans)]
        pos += 24 + 20 * ntrans
        results += (struct.pack("<HH", 0, 0) + NDR32) if NDR32 in trans else (struct.pack("<HH", 2, 2) + b"\x00" * 20)
    sec = ("\\PIPE\\%s" % pipe).encode() + b"\x00"
    body = struct.pack("<HHIH", min(max_x, 4280), min(max_r, 4280), 0x53F0, len(sec)) + sec
    body += b"\x00" * ((4 - (16 + len(body)) % 4) % 4)
    body += struct.pack("<B3x", n) + results
    return rpc_pdu(12, call_id, body)


def ndr_str(s):
    chars = u16(s + "\x00")
    n = len(chars) // 2
    out = struct.pack("<III", n, 0, n) + chars
    return out + b"\x00" * ((4 - len(out) % 4) % 4)


def share_enum_stub(items):
    ref = iter(range(0x20000, 0x30000, 4))
    out = struct.pack("<III", 1, 1, next(ref))                  # Level, switch, ptr -> SHARE_INFO_1_CONTAINER
    out += struct.pack("<II", len(items), next(ref))            # EntriesRead, ptr -> array
    out += struct.pack("<I", len(items))                        # conformant max count
    for _n, typ, _r in items:
        out += struct.pack("<III", next(ref), typ, next(ref))
    for name, _t, remark in items:
        out += ndr_str(name) + ndr_str(remark)
    out += struct.pack("<I", len(items))                        # TotalEntries
    out += struct.pack("<II", next(ref), 0)                     # ResumeHandle ptr + value
    out += struct.pack("<I", 0)                                 # WERROR_OK
    return out
