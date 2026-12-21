# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""RDP TLS upgrade race. Standard library only, so it also runs on the image's own Python:

  docker run --rm -v "$PWD:/src:ro" -w /src/tests --entrypoint python3 artexkilla:local -m unittest test_rdp_tls_race
"""
import socket
import ssl
import struct
import time
import unittest

from helpers import Running
from artexkilla import cert, rdp_proto


def x224_cr(protocols):
    body = b"\xe0\x00\x00\x00\x00\x00" + b"Cookie: mstshash=eve\r\n" + struct.pack("<BBHI", 1, 0, 8, protocols)
    pkt = bytes([len(body)]) + body
    return b"\x03\x00" + struct.pack(">H", 4 + len(pkt)) + pkt


class RDPSlowCert(unittest.TestCase):
    """A client that sends its TLS ClientHello as soon as it reads the X.224 Connection Confirm (FreeRDP
    does) must get a TLS handshake even when preparing the certificate is slow (first connection after a
    start). Found live: on Python 3.12 the ClientHello landed in the plain-text stream buffer before
    start_tls() and FreeRDP hung for 30 s."""

    def handshake(self, protocols):
        real = cert.ensure

        def slow(*a, **kw):
            time.sleep(0.5)
            return real(*a, **kw)
        rdp_proto.cert.ensure = slow
        self.addCleanup(setattr, rdp_proto.cert, "ensure", real)
        r = Running(protocols=("rdp",))
        self.addCleanup(r.stop)
        s = socket.create_connection(("127.0.0.1", r.ports["rdp"]), timeout=5)
        self.addCleanup(s.close)
        s.sendall(x224_cr(protocols))
        self.assertEqual(len(s.recv(19)), 19)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        t = c.wrap_socket(s)                         # ClientHello goes out immediately
        self.assertTrue(t.getpeercert(binary_form=True))

    def test_hybrid_client_hello_right_after_confirm(self):
        self.handshake(0xB)

    def test_tls_only_client_hello_right_after_confirm(self):
        self.handshake(0x1)


if __name__ == "__main__":
    unittest.main()
