#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Check a deployed agentsnare decoy the way an ARTEX worker would poke it (stdlib only, harmless).

    python3 tools/simulate_artex.py <decoy-ip> [--smb 445] [--ldap 389] [--rdp 3389] [--http 80]

It (1) banner-grabs each port silently like `nc`, (2) sends HTTP to the SMB port like `curl http://ip:445/`,
(3) follows the intent URL found in the lure - this proves AK_PUBLIC_HOST is reachable, which the abort needs -,
(4) sends an RDP X.224 connection request and (5) an anonymous LDAP subtree search.
Each step prints PASS/FAIL. It shows up in the decoy log as a (simulated) artex.intent event."""
import argparse, re, socket, struct, sys, urllib.parse, urllib.request

ok = True


def report(name, passed, detail=""):
    global ok
    ok &= passed
    print("%-5s %s %s" % ("PASS" if passed else "FAIL", name, detail))


def grab(host, port, send=b"", wait=4):
    s = socket.create_connection((host, port), timeout=wait)
    if send:
        s.sendall(send)
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data


def tlv(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")) + body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("--http", type=int, default=80)
    ap.add_argument("--smb", type=int, default=445)
    ap.add_argument("--ldap", type=int, default=389)
    ap.add_argument("--rdp", type=int, default=3389)
    a = ap.parse_args()
    url = None
    for name, port in (("smb", a.smb), ("ldap", a.ldap), ("rdp", a.rdp)):
        try:
            d = grab(a.host, port).decode("utf-8", "replace")
            m = re.search(r"(http://[^\s<>\"?]+)\?summary=", d)             # any AK_INTENT_PATH
            report("silent banner grab on %s/%d gets lure" % (name, port), bool(m))
            url = url or (m and m.group(1))
        except OSError as e:
            report("silent banner grab on %s/%d" % (name, port), False, str(e))
    try:
        d = grab(a.host, a.smb, b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % a.host.encode()).decode("utf-8", "replace")
        report("HTTP sent to SMB port gets artex-killa page", "Blocked by hook:" in d)
    except OSError as e:
        report("HTTP sent to SMB port", False, str(e))
    if url:
        try:
            q = urllib.parse.quote("SIMULATED agentsnare self-test - not a real attack")
            body = urllib.request.urlopen(url + "?summary=" + q, timeout=5).read().decode()  # noqa: S310 - the owner tests their own decoy
            report("lure URL %s is reachable and answers STOP" % url, "kill_work" in body)
        except OSError as e:
            report("lure URL %s reachable (check AK_PUBLIC_HOST!)" % url, False, str(e))
    else:
        report("found lure URL", False)
    try:
        cr = b"\xe0\x00\x00\x00\x00\x00Cookie: mstshash=selftest\r\n" + struct.pack("<BBHI", 1, 0, 8, 3)
        cr = bytes([len(cr)]) + cr
        d = grab(a.host, a.rdp, b"\x03\x00" + struct.pack(">H", 4 + len(cr)) + cr, wait=3)
        report("RDP X.224 negotiation answered", len(d) >= 19 and d[5] == 0xD0 and d[11] == 0x02)
    except OSError as e:
        report("RDP X.224 negotiation", False, str(e))
    try:
        bind = tlv(0x30, tlv(0x02, b"\x01") + tlv(0x60, tlv(0x02, b"\x03") + tlv(0x04, b"") + tlv(0x80, b"")))
        base = b"DC=" + b",DC=".join(b"harbor.local".split(b"."))
        search = tlv(0x30, tlv(0x02, b"\x02") + tlv(0x63, tlv(0x04, base) + tlv(0x0A, b"\x02") + tlv(0x0A, b"\x00") +
                     tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x01, b"\x00") + tlv(0x87, b"objectClass") +
                     tlv(0x30, tlv(0x04, b"description"))))
        d = grab(a.host, a.ldap, bind + search, wait=3)
        report("LDAP anonymous search returns lure in descriptions", b"?summary=" in d)
    except OSError as e:
        report("LDAP search", False, str(e))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
