# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Minimal BER/DER: single-byte tags, definite lengths. Enough for SPNEGO, CredSSP and LDAP."""


def enc(tag, content=b""):
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def dec(data, pos=0):
    """-> (tag, content, next_pos). Raises ValueError on malformed or truncated input."""
    if pos + 2 > len(data):
        raise ValueError("truncated TLV")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        n = first
    else:
        k = first & 0x7F
        if k == 0 or k > 4 or pos + k > len(data):
            raise ValueError("bad length")
        n = int.from_bytes(data[pos:pos + k], "big")
        pos += k
    if pos + n > len(data):
        raise ValueError("truncated value")
    return tag, data[pos:pos + n], pos + n


def children(content):
    """All TLVs inside a constructed value -> list of (tag, content)."""
    out, pos = [], 0
    while pos < len(content):
        t, v, pos = dec(content, pos)
        out.append((t, v))
    return out


def total_len(data):
    """Bytes needed for the first TLV in data, or None if the header is incomplete."""
    if len(data) < 2:
        return None
    first = data[1]
    if first < 0x80:
        return 2 + first
    k = first & 0x7F
    if k == 0 or k > 4:
        raise ValueError("bad length")
    if len(data) < 2 + k:
        return None
    return 2 + k + int.from_bytes(data[2:2 + k], "big")


def enc_int(v, tag=0x02):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    return enc(tag, b)


def dec_int(b):
    return int.from_bytes(b, "big", signed=True) if b else 0


def seq(*items):
    return enc(0x30, b"".join(items))


def octets(b):
    return enc(0x04, b)
