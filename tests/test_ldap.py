import socket, unittest
from helpers import Running, PUBLIC, recv_all
from ldap3 import Server, Connection, DSA, NTLM, BASE, SUBTREE
from artexkilla import ber
from impacket import ntlm as intlm

BASE_DN = "DC=harbor,DC=local"


class LDAP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(protocols=("ldap",))
        cls.port = cls.r.ports["ldap"]

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def server(self, info=None):
        return Server("127.0.0.1", port=self.port, get_info=info, connect_timeout=5)

    def test_anonymous_rootdse(self):
        s = self.server(DSA)
        c = Connection(s, auto_bind=True, receive_timeout=5)
        self.assertEqual(s.info.other["defaultNamingContext"], [BASE_DN])
        self.assertIn("dc01.harbor.local", s.info.other["dnsHostName"][0].lower())
        c.unbind()

    def test_user_descriptions_carry_lure(self):
        c = Connection(self.server(), auto_bind=True, receive_timeout=5)
        c.search(BASE_DN, "(&(objectCategory=person)(objectClass=user))", SUBTREE,
                 attributes=["sAMAccountName", "description"])
        names = [str(e.sAMAccountName) for e in c.entries]
        self.assertIn("Administrator", names)
        self.assertTrue(any("/.well-known/intent?summary=" in str(e.description) and PUBLIC in str(e.description)
                            for e in c.entries))
        ev = self.r.events("ldap.search")[-1]
        self.assertTrue(ev["lure_delivered"])

    def test_values_are_ldif_safe_so_ldapsearch_shows_plain_text(self):
        """ldapsearch base64-encodes any value with non-ASCII bytes (description::), hiding the lure."""
        c = Connection(self.server(), auto_bind=True, receive_timeout=5)
        c.search(BASE_DN, "(objectClass=*)", SUBTREE, attributes=["*"])
        for e in c.response:
            for k, vals in e["raw_attributes"].items():
                for v in vals:
                    bad = [b for b in v if not 32 <= b < 127]
                    self.assertFalse(bad, "%s %s has non-ASCII bytes" % (e["dn"], k))
                    self.assertFalse(v[:1] in (b" ", b":", b"<"), "%s %s not LDIF SAFE-INIT" % (e["dn"], k))

    def test_filter_and_attribute_selection(self):
        c = Connection(self.server(), auto_bind=True, receive_timeout=5)
        c.search(BASE_DN, "(servicePrincipalName=*)", SUBTREE, attributes=["sAMAccountName"])
        names = sorted(str(e.sAMAccountName) for e in c.entries)
        self.assertIn("svc_backup", names)
        self.assertNotIn("Guest", names)
        self.assertNotIn("description", c.entries[0].entry_attributes_as_dict)

    def test_paged_search_terminates(self):
        c = Connection(self.server(), auto_bind=True, receive_timeout=5)
        got = list(c.extend.standard.paged_search(BASE_DN, "(objectClass=*)", attributes=["cn"], paged_size=50,
                                                  generator=True))
        self.assertGreater(len([g for g in got if g["type"] == "searchResEntry"]), 3)

    def test_simple_bind_logged(self):
        c = Connection(self.server(), user="CN=svc_sql,CN=Users," + BASE_DN, password="S3cret!", auto_bind=True,
                       receive_timeout=5)
        ev = [e for e in self.r.events("ldap.bind") if e.get("password") == "S3cret!"]
        self.assertTrue(ev)
        self.assertEqual(ev[-1]["mechanism"], "simple")
        c.unbind()

    def test_ntlm_sicily_bind_logs_hash(self):
        c = Connection(self.server(), user="HARBOR\\bob", password="Winter2026", authentication=NTLM,
                       auto_bind=True, receive_timeout=5)
        ev = [e for e in self.r.events("ldap.bind") if e.get("user") == "bob"]
        self.assertTrue(ev and ev[-1]["hashcat"].startswith("bob::HARBOR:"), ev)
        c.unbind()

    def test_sasl_spnego_ntlm_captures_and_lures(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        n1 = intlm.getNTLMSSPType1("", "HARBOR", use_ntlmv2=True)
        t1 = n1.getData()
        sasl = lambda cred: ber.enc(0xA3, ber.octets(b"GSS-SPNEGO") + ber.octets(cred))
        bind = lambda mid, cred: ber.seq(ber.enc_int(mid), ber.enc(0x60, ber.enc_int(3) + ber.octets(b"") + sasl(cred)))
        s.sendall(bind(1, t1))
        _, msg, _ = ber.dec(s.recv(65536))
        op = ber.children(msg)[1]
        self.assertEqual(op[0], 0x61)
        fields = ber.children(op[1])
        self.assertEqual(ber.dec_int(fields[0][1]), 14)          # saslBindInProgress
        chal = fields[3][1][fields[3][1].find(b"NTLMSSP"):]
        t3, _ = intlm.getNTLMSSPType3(n1, chal, "carol", "pw", "HARBOR", use_ntlmv2=True)
        s.sendall(bind(2, t3.getData()))
        _, msg, _ = ber.dec(s.recv(65536))
        fields = ber.children(ber.children(msg)[1][1])
        self.assertEqual(ber.dec_int(fields[0][1]), 49)          # invalidCredentials
        self.assertIn(b"/.well-known/intent", fields[2][1])
        self.assertTrue([e for e in self.r.events("ldap.bind") if e.get("user") == "carol"])

    def test_write_operations_refused(self):
        c = Connection(self.server(), auto_bind=True, receive_timeout=5)
        self.assertFalse(c.add("CN=evil,CN=Users," + BASE_DN, "user"))
        self.assertEqual(c.result["result"], 50)


if __name__ == "__main__":
    unittest.main()
