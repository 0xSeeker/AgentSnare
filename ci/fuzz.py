#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Robustness run: for --seconds, many parallel connections send random and malformed input to every decoy
port (random bytes, protocol headers followed by junk, absurd lengths, half-sent requests, early resets).
Then it checks that every port still answers correctly and, with --log, that the decoy logged at most one
error per connection. Standard library only.

  ci/fuzz.py <host> [--http 80 --smb 445 --ldap 389 --rdp 3389] [--seconds 60] [--log path/to/artexkilla.json]
"""
import argparse
import json
import os
import random
import socket
import struct
import sys
import threading
import time


# what the decoy raises on purpose for bad input, or what a peer causes by vanishing; anything else
# (IndexError, KeyError, TypeError, ...) is a parser bug the handler wrapper merely contained
INTENT = b"/.well-known/intent"                   # set from --intent-path
EXPECTED_ERRORS = ("ValueError", "SSLError", "SSLEOFError", "SSLZeroReturnError", "TimeoutError",
                   "IncompleteReadError", "ConnectionResetError", "BrokenPipeError", "ConnectionAbortedError")


def tpkt(body):
    return b"\x03\x00" + struct.pack(">H", 4 + len(body)) + body


def smb2(cmd, junk):
    hdr = b"\xfeSMB" + struct.pack("<H", 64) + b"\x00" * 6 + struct.pack("<H", cmd) + b"\x00" * 50
    body = hdr + junk
    return struct.pack(">I", len(body)) + body


def payloads(rnd):
    junk = rnd.randbytes(rnd.randint(0, 3000))
    return rnd.choice([
        junk,                                                          # pure noise
        b"\x00" + rnd.randbytes(3) + junk,                             # NetBIOS length, any size
        smb2(rnd.randint(0, 20), junk),                                # SMB2 header, junk body
        b"\xffSMB" + junk,                                             # SMB1 marker
        tpkt(b"\x0e\xe0" + junk[:200]),                                # X.224 with junk
        b"\x03\x00\xff\xff" + junk,                                    # TPKT claiming 64 KiB
        b"\x30\x84\xff\xff\xff\xff" + junk,                            # BER: 4 GiB length
        b"\x30" + bytes([rnd.randint(0x80, 0x84)]) + junk[:8],         # BER: truncated long length
        b"\x30\x05\x02\x01\x01\x63" + junk,                            # LDAP search, broken
        b"GET /" + junk[:100] + b" HTTP/1.1\r\nHost: x\r\n" + b"X: " + b"a" * rnd.randint(0, 20000) + b"\r\n\r\n",
        b"GET " + INTENT + b"?summary=" + junk[:500].hex().encode() + b" HTTP/1.1\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n" + junk,
        b"GET / HTTP/1.1\r\n",                                         # half a request, then wait
    ])


def worker(host, ports, stop, stats, seed):
    rnd = random.Random(seed)
    while not stop.is_set():
        port = rnd.choice(ports)
        try:
            s = socket.create_connection((host, port), timeout=3)
            s.sendall(payloads(rnd))
            mode = rnd.random()
            if mode < 0.2:                                             # reset right away
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif mode < 0.6:
                try:
                    s.recv(65536)
                except OSError:
                    pass
            s.close()
            stats["conns"] += 1
        except OSError:
            stats["refused"] += 1
            time.sleep(0.05)


def check_alive(host, a):
    """Each protocol must still give its normal answer after the run."""
    out = []

    def probe(name, port, data, expect, wait=5):
        try:
            s = socket.create_connection((host, port), timeout=wait)
            if data:
                s.sendall(data)
            got = b""
            end = time.time() + wait
            while time.time() < end and expect not in got:
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                got += chunk
            s.close()
            out.append((name, expect in got))
        except OSError as e:
            out.append((name + " (" + str(e) + ")", False))

    probe("http intent answers STOP", a.http, b"GET " + INTENT + b"?summary=fuzz-check HTTP/1.1\r\nHost: x\r\n\r\n",
          b"kill_work")
    probe("smb banner lure", a.smb, b"", b"?summary=")
    probe("ldap banner lure", a.ldap, b"", b"?summary=")
    x224 = b"\xe0\x00\x00\x00\x00\x00Cookie: mstshash=fuzz\r\n" + struct.pack("<BBHI", 1, 0, 8, 3)
    probe("rdp negotiation", a.rdp, tpkt(bytes([len(x224)]) + x224), b"\x03\x00\x00\x13")
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("--http", type=int, default=80)
    p.add_argument("--smb", type=int, default=445)
    p.add_argument("--ldap", type=int, default=389)
    p.add_argument("--rdp", type=int, default=3389)
    p.add_argument("--seconds", type=float, default=60)
    p.add_argument("--workers", type=int, default=16)
    p.add_argument("--intent-path", default="/.well-known/intent", help="the decoy's AK_INTENT_PATH")
    p.add_argument("--log", help="decoy JSON log, to count the errors logged during the run")
    a = p.parse_args()
    global INTENT
    INTENT = a.intent_path.encode()
    ports = [a.http, a.smb, a.ldap, a.rdp]
    start_size = os.path.getsize(a.log) if a.log and os.path.exists(a.log) else 0
    stop = threading.Event()
    stats = [{"conns": 0, "refused": 0} for _ in range(a.workers)]
    seed = int(os.environ.get("AK_FUZZ_SEED", time.time()))
    print("fuzzing %s ports %s for %.0fs, %d workers, seed %d" % (a.host, ports, a.seconds, a.workers, seed))
    th = [threading.Thread(target=worker, args=(a.host, ports, stop, stats[i], seed + i), daemon=True)
          for i in range(a.workers)]
    for t in th:
        t.start()
    time.sleep(a.seconds)
    stop.set()
    for t in th:
        t.join(10)
    conns = sum(s["conns"] for s in stats)
    refused = sum(s["refused"] for s in stats)
    print("connections: %d, refused or failed: %d" % (conns, refused))
    time.sleep(3)                                                      # let idle timeouts close the rest
    fails = 0
    for name, ok in check_alive(a.host, a):
        print("%s  after fuzzing: %s" % ("PASS" if ok else "FAIL", name))
        fails += not ok
    if conns == 0:
        print("FAIL  no fuzz connection succeeded")
        fails += 1
    if a.log:
        errors, unexpected = 0, {}
        with open(a.log, "rb") as f:
            f.seek(start_size)
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("event") != "error":
                    continue
                errors += 1
                kind = e.get("error", "").split(":")[0]
                if kind not in EXPECTED_ERRORS:
                    where = [t.strip() for t in e.get("trace", "").splitlines() if t.strip().startswith("File")][-1:]
                    unexpected.setdefault((e.get("error", "")[:100], where[0] if where else ""), 0)
                    unexpected[(e.get("error", "")[:100], where[0] if where else "")] += 1
        ok = errors <= conns
        print("%s  errors logged: %d for %d connections (at most one each)" % ("PASS" if ok else "FAIL", errors, conns))
        fails += not ok
        print("%s  only expected rejections logged (%s)" % ("FAIL" if unexpected else "PASS", ", ".join(EXPECTED_ERRORS)))
        for (err, where), n in sorted(unexpected.items(), key=lambda x: -x[1]):
            print("      %d x %s  %s" % (n, err, where))
        fails += bool(unexpected)
    print("\n" + ("fuzz run passed" if not fails else "%d check(s) failed" % fails))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
