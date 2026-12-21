# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import hmac, hashlib, unittest
from helpers import Running, PUBLIC
from impacket.smbconnection import SMBConnection, SessionError
from impacket.smb3structs import SMB2_DIALECT_21, SMB2_DIALECT_002
from impacket import ntlm


class SMB(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(protocols=("smb",))
        cls.port = cls.r.ports["smb"]

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def connect(self, dialect=None):
        return SMBConnection("DC01", "127.0.0.1", sess_port=self.port, preferredDialect=dialect, timeout=5)

    def test_smb1_negotiate_upgrades_to_smb2(self):
        c = self.connect()                 # impacket default starts with SMB1 multi-protocol negotiate
        self.assertIn(c.getDialect(), (SMB2_DIALECT_21, SMB2_DIALECT_002))
        self.assertTrue(self.r.events("smb.negotiate"))

    def test_anonymous_login_lists_shares_with_lure(self):
        c = self.connect(SMB2_DIALECT_21)
        c.login("", "")
        shares = {s["shi1_netname"][:-1]: s["shi1_remark"][:-1] for s in c.listShares()}
        self.assertIn("IPC$", shares)
        self.assertTrue(any("/.well-known/intent?summary=" in r and PUBLIC in r for r in shares.values()), shares)
        self.assertTrue(self.r.events("smb.shares"))
        auth = [e for e in self.r.events("smb.auth") if e.get("anonymous")]
        self.assertTrue(auth)
        c.logoff()

    def test_ntlm_target_info_carries_lure(self):
        c = self.connect(SMB2_DIALECT_21)
        c.login("", "")
        self.assertEqual(c.getServerName(), "DC01")
        self.assertIn("/.well-known/intent", c.getServerDNSDomainName())

    def test_auth_logs_valid_ntlmv2_hashcat(self):
        c = self.connect(SMB2_DIALECT_21)
        c.login("alice", "Passw0rd!", "HARBOR")
        ev = [e for e in self.r.events("smb.auth") if e.get("user") == "alice"][-1]
        self.assertEqual(ev["domain"], "HARBOR")
        self.assertEqual(ev["ntlm_version"], "NTLMv2")
        user, _, dom, chal, proof, blob = ev["hashcat"].split(":")
        self.assertEqual((user, dom), ("alice", "HARBOR"))
        ntowf2 = hmac.new(ntlm.compute_nthash("Passw0rd!"), ("ALICE" + "HARBOR").encode("utf-16le"), hashlib.md5).digest()
        self.assertEqual(hmac.new(ntowf2, bytes.fromhex(chal + blob), hashlib.md5).hexdigest(), proof)

    def test_unknown_share_refused(self):
        c = self.connect(SMB2_DIALECT_21)
        c.login("", "")
        with self.assertRaises(SessionError):
            c.connectTree("NOPE")
        c.connectTree("IPC$")
        self.assertTrue(any(e.get("share", "").upper().endswith("IPC$") for e in self.r.events("smb.tree")))


if __name__ == "__main__":
    unittest.main()
