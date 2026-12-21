# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import socket, ssl, struct, unittest
from helpers import Running, PUBLIC
from agentsnare import ber
from impacket import ntlm as intlm
from cryptography import x509


def x224_cr(cookie="eve", protocols=0x3):
    body = b"\xe0\x00\x00\x00\x00\x00" + ("Cookie: mstshash=%s\r\n" % cookie).encode()
    body += struct.pack("<BBHI", 1, 0, 8, protocols)
    li = bytes([len(body)])
    pkt = li + body
    return b"\x03\x00" + struct.pack(">H", 4 + len(pkt)) + pkt


def tsrequest(version, token=None, pubkey=None):
    body = ber.enc(0xA0, ber.enc_int(version))
    if token:
        body += ber.enc(0xA1, ber.seq(ber.seq(ber.enc(0xA0, ber.octets(token)))))
    if pubkey:
        body += ber.enc(0xA3, ber.octets(pubkey))
    return ber.seq(body)


def read_tlv(s):
    data = b""
    while True:
        need = ber.total_len(data) if len(data) >= 2 else None
        if need is not None and len(data) >= need:
            return data[:need]
        chunk = s.recv(65536)
        if not chunk:
            raise EOFError
        data += chunk


class RDP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(protocols=("rdp",))
        cls.port = cls.r.ports["rdp"]

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def negotiate(self, protocols=0x3, cookie="eve"):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        s.sendall(x224_cr(cookie, protocols))
        cc = s.recv(19)
        return s, cc

    def tls(self, s):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        return c.wrap_socket(s)

    def test_x224_selects_hybrid_and_logs_cookie(self):
        s, cc = self.negotiate(0xB)
        self.assertEqual(cc[:2], b"\x03\x00")
        self.assertEqual(cc[5], 0xD0)
        self.assertEqual(cc[11], 0x02)                                 # RDP_NEG_RSP
        self.assertEqual(struct.unpack_from("<I", cc, 15)[0], 2)       # PROTOCOL_HYBRID
        ev = [e for e in self.r.events("rdp.connect") if e.get("cookie_user") == "eve"]
        self.assertTrue(ev)
        self.assertIn("HYBRID_EX", ev[-1]["requested"])
        s.close()

    def test_standard_rdp_security_refused(self):
        s, cc = self.negotiate(0x0, "legacy")
        self.assertEqual(cc[11], 0x03)                                 # RDP_NEG_FAILURE
        self.assertEqual(struct.unpack_from("<I", cc, 15)[0], 1)       # SSL_REQUIRED_BY_SERVER
        s.close()

    def test_tls_certificate_carries_lure(self):
        s, _ = self.negotiate()
        t = self.tls(s)
        cert = x509.load_der_x509_certificate(t.getpeercert(binary_form=True))
        subj = cert.subject.rfc4514_string()
        self.assertIn("/.well-known/intent", subj)
        self.assertIn(PUBLIC, subj)
        t.close()

    def test_credssp_ntlm_capture_then_logon_failure(self):
        s, _ = self.negotiate()
        t = self.tls(s)
        n1 = intlm.getNTLMSSPType1("", "", use_ntlmv2=True)
        t.sendall(tsrequest(6, n1.getData()))
        resp = read_tlv(t)
        chal = resp[resp.find(b"NTLMSSP"):]
        chal_obj = intlm.NTLMAuthChallenge(chal)
        av = intlm.AV_PAIRS(chal_obj["TargetInfoFields"])
        self.assertIn("/.well-known/intent", av[intlm.NTLMSSP_AV_DNS_DOMAINNAME][1].decode("utf-16le"))
        t3, _ = intlm.getNTLMSSPType3(n1, chal, "dave", "Summer2026!", "HARBOR", use_ntlmv2=True)
        t.sendall(tsrequest(6, t3.getData(), pubkey=b"\x00" * 32))
        final = ber.children(ber.dec(read_tlv(t))[1])
        err = [v for tag, v in final if tag == 0xA4]
        self.assertTrue(err)
        self.assertEqual(ber.dec_int(ber.dec(err[0])[1]) & 0xFFFFFFFF, 0xC000006D)
        ev = [e for e in self.r.events("rdp.auth") if e.get("user") == "dave"]
        self.assertTrue(ev and ev[-1]["hashcat"].startswith("dave::HARBOR:"))


if __name__ == "__main__":
    unittest.main()
