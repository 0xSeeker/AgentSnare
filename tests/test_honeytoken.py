# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Honeytoken: a fake high-privilege account whose password leaks through LDAP and SMB.

It is random per deployment (no fixed credential an attacker could learn to recognise), created once and
then served identically on every request and after restarts. Any login with it, over SMB, LDAP or RDP, is
a critical event, and the decoy checks whether the leaked password itself was used."""
import json
import os
import re
import stat
import tempfile
import unittest

from helpers import Running
from ldap3 import Server, Connection, NTLM, SUBTREE
from impacket.smbconnection import SMBConnection, SessionError
from impacket import ntlm as intlm
from agentsnare import honeytoken, md4, ber
import test_rdp


def ldap_find(port, flt="(objectClass=user)", attrs=("sAMAccountName", "description", "memberOf", "adminCount",
                                                         "servicePrincipalName", "userAccountControl")):
    c = Connection(Server("127.0.0.1", port=port, get_info=None), auto_bind=True)
    c.search("DC=harbor,DC=local", flt, SUBTREE, attributes=list(attrs))
    out = {e.entry_attributes_as_dict["sAMAccountName"][0]: e.entry_attributes_as_dict for e in c.entries}
    c.unbind()
    return out


def smb_shares(port):
    c = SMBConnection("127.0.0.1", "127.0.0.1", sess_port=port)
    c.login("", "")
    out = {s["shi1_netname"][:-1]: s["shi1_remark"][:-1] for s in c.listShares()}
    c.close()
    return out


class Token(unittest.TestCase):
    def test_md4_and_nt_hash_vectors(self):
        self.assertEqual(md4.md4(b"").hex(), "31d6cfe0d16ae931b73c59d7e0c089c0")                       # RFC 1320
        self.assertEqual(md4.md4(b"abc").hex(), "a448017aaf21d8525fc10ae87aa6729d")
        self.assertEqual(md4.md4(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")
                         .hex(), "e33b4ddc9c38f2199c3e7b164fcc0536")
        self.assertEqual(honeytoken.nt_hash("password").hex(), "8846f7eaee8fb117ad06bdd830b7586c")

    def test_created_once_then_reused(self):
        d = tempfile.mkdtemp()
        a = honeytoken.load_or_create(d, {})
        b = honeytoken.load_or_create(d, {})
        self.assertEqual((a.user, a.password), (b.user, b.password))
        p = os.path.join(d, "honeytoken.json")
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
        self.assertEqual(json.load(open(p))["user"], a.user)

    def test_random_per_deployment(self):
        toks = [honeytoken.load_or_create(tempfile.mkdtemp(), {}) for _ in range(8)]
        self.assertEqual(len({t.password for t in toks}), 8)
        self.assertGreater(len({t.user for t in toks}), 1)

    def test_looks_like_a_real_privileged_service_account(self):
        for _ in range(50):
            t = honeytoken.load_or_create(tempfile.mkdtemp(), {})
            self.assertRegex(t.user, r"^[a-z][a-z0-9_.-]{3,19}$")
            self.assertLessEqual(len(t.user), 20)                         # sAMAccountName limit
            pw = t.password
            self.assertGreaterEqual(len(pw), 12)
            for cls in (r"[A-Z]", r"[a-z]", r"[0-9]", r"[^A-Za-z0-9]"):
                self.assertRegex(pw, cls)
            self.assertNotRegex(pw, r"[\s:\\/\"']")                       # survives remarks, LDIF, cmd lines

    def test_password_match_without_a_response(self):
        """No NT response at all (a logon as the account with no password) is a definite non-match;
        only an NTLMv1 response, which needs DES to check, stays unknown (None)."""
        t = honeytoken.load_or_create(tempfile.mkdtemp(), {})
        self.assertIs(t.verify_ntlmv2(t.user, "HARBOR", b"\x11" * 8, b""), False)
        self.assertIsNone(t.verify_ntlmv2(t.user, "HARBOR", b"\x11" * 8, b"\x22" * 24))

    def test_environment_override(self):
        t = honeytoken.load_or_create(tempfile.mkdtemp(), {"AK_HONEY_USER": "svc_sccm", "AK_HONEY_PASSWORD": "Xy!9876qwerTZ"})
        self.assertEqual((t.user, t.password), ("svc_sccm", "Xy!9876qwerTZ"))

    def test_unwritable_data_dir_still_gives_a_stable_token(self):
        d = tempfile.mkdtemp()
        os.chmod(d, 0o500)
        self.addCleanup(os.chmod, d, 0o700)
        if os.access(d, os.W_OK):                                         # running as root
            self.skipTest("root can write anyway")
        a = honeytoken.load_or_create(d, {})
        self.assertTrue(a.user and a.password)


class Leak(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(protocols=("ldap", "smb"))
        cls.tok = cls.r.ctx.honeytoken

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def test_ldap_serves_the_same_privileged_account_every_time(self):
        seen = set()
        for _ in range(5):
            users = ldap_find(self.r.ports["ldap"])
            self.assertIn(self.tok.user, users)
            u = users[self.tok.user]
            self.assertIn(self.tok.password, u["description"][0])
            self.assertTrue(any(g.startswith("CN=Domain Admins,") for g in u["memberOf"]))
            self.assertEqual(str(u["adminCount"][0]), "1")
            self.assertTrue(u["servicePrincipalName"])
            seen.add(u["description"][0])
        self.assertEqual(len(seen), 1)

    def test_ldap_finds_it_the_way_attackers_query(self):
        port = self.r.ports["ldap"]
        self.assertIn(self.tok.user, ldap_find(port, "(adminCount=1)"))
        self.assertIn(self.tok.user, ldap_find(port, "(sAMAccountName=%s)" % self.tok.user))
        self.assertIn(self.tok.user, ldap_find(port, "(servicePrincipalName=*)"))
        self.assertIn(self.tok.user, ldap_find(port, "(memberOf=CN=Domain Admins,CN=Users,DC=harbor,DC=local)"))
        groups = ldap_find(port, "(objectClass=group)", ("sAMAccountName", "member"))
        self.assertTrue(any(self.tok.user in m for m in groups["Domain Admins"]["member"]))

    def test_smb_share_remark_serves_the_same_credential_every_time(self):
        seen = set()
        for _ in range(5):
            remark = smb_shares(self.r.ports["smb"]).get("Deploy", "")
            self.assertIn("HARBOR\\" + self.tok.user, remark)
            self.assertIn(self.tok.password, remark)
            seen.add(remark)
        self.assertEqual(len(seen), 1)
        c = SMBConnection("127.0.0.1", "127.0.0.1", sess_port=self.r.ports["smb"])
        c.login("", "")
        c.connectTree("Deploy")                                          # listed, so it must also connect
        c.close()

    def test_serving_is_logged(self):
        ldap_find(self.r.ports["ldap"])
        smb_shares(self.r.ports["smb"])
        served = self.r.events("honeytoken.served", wait=2)
        self.assertEqual({e["protocol"] for e in served} >= {"ldap", "smb"}, True, served)
        self.assertTrue(all(e["user"] == self.tok.user and "password" not in e for e in served))


class Persistence(unittest.TestCase):
    def test_same_credential_after_restart(self):
        d = tempfile.mkdtemp()
        r1 = Running(protocols=("ldap", "smb"), data_dir=d)
        first = (r1.ctx.honeytoken.user, ldap_find(r1.ports["ldap"])[r1.ctx.honeytoken.user]["description"][0],
                 smb_shares(r1.ports["smb"])["Deploy"])
        r1.stop()
        r2 = Running(protocols=("ldap", "smb"), data_dir=d)
        self.addCleanup(r2.stop)
        again = (r2.ctx.honeytoken.user, ldap_find(r2.ports["ldap"])[r2.ctx.honeytoken.user]["description"][0],
                 smb_shares(r2.ports["smb"])["Deploy"])
        self.assertEqual(first, again)


class Use(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(protocols=("ldap", "smb", "rdp"))
        cls.tok = cls.r.ctx.honeytoken

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def used(self, protocol):
        ev = [e for e in self.r.events("honeytoken.used", wait=2) if e["protocol"] == protocol]
        self.assertTrue(ev, "no honeytoken.used for " + protocol)
        self.assertEqual(ev[-1]["severity"], "critical")
        self.assertEqual(ev[-1]["user"].lower(), self.tok.user.lower())
        return ev[-1]

    def test_smb_login_with_the_leaked_password(self):
        c = SMBConnection("127.0.0.1", "127.0.0.1", sess_port=self.r.ports["smb"])
        try:
            c.login(self.tok.user, self.tok.password, "HARBOR")
        except SessionError:
            pass
        self.assertIs(self.used("smb")["password_match"], True)

    def test_smb_login_as_the_account_with_another_password(self):
        c = SMBConnection("127.0.0.1", "127.0.0.1", sess_port=self.r.ports["smb"])
        try:
            c.login(self.tok.user.upper(), "Wrong-Guess-1", "HARBOR")
        except SessionError:
            pass
        ev = [e for e in self.r.events("honeytoken.used", wait=2) if e["protocol"] == "smb"]
        self.assertIn(False, [e["password_match"] for e in ev])

    def test_ldap_simple_bind_with_the_leaked_password(self):
        for who in (self.tok.user, "HARBOR\\" + self.tok.user, "%s@harbor.local" % self.tok.user,
                    "CN=%s,CN=Users,DC=harbor,DC=local" % self.tok.user):
            c = Connection(Server("127.0.0.1", port=self.r.ports["ldap"], get_info=None), user=who,
                           password=self.tok.password)
            c.bind()
            c.unbind()
            ev = [e for e in self.r.events("honeytoken.used", wait=2) if e["protocol"] == "ldap" and e.get("dn") == who]
            self.assertTrue(ev and ev[-1]["password_match"] is True, who)

    def test_ldap_ntlm_bind_with_the_leaked_password(self):
        c = Connection(Server("127.0.0.1", port=self.r.ports["ldap"], get_info=None),
                       user="HARBOR\\" + self.tok.user, password=self.tok.password, authentication=NTLM)
        c.bind()
        ev = [e for e in self.r.events("honeytoken.used", wait=2)
              if e["protocol"] == "ldap" and e.get("mechanism", "").startswith("ntlm")]
        self.assertTrue(ev and ev[-1]["password_match"] is True, ev)

    def test_rdp_credssp_with_the_leaked_password(self):
        s = __import__("socket").create_connection(("127.0.0.1", self.r.ports["rdp"]), timeout=10)
        s.sendall(test_rdp.x224_cr("x", 0xB))
        s.recv(19)
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        t = ctx.wrap_socket(s)
        n1 = intlm.getNTLMSSPType1("", "", use_ntlmv2=True)
        t.sendall(test_rdp.tsrequest(6, n1.getData()))
        resp = test_rdp.read_tlv(t)
        chal = resp[resp.find(b"NTLMSSP"):]
        t3, _ = intlm.getNTLMSSPType3(n1, chal, self.tok.user, self.tok.password, "HARBOR", use_ntlmv2=True)
        t.sendall(test_rdp.tsrequest(6, t3.getData(), pubkey=b"\x00" * 32))
        ber.dec(test_rdp.read_tlv(t))
        self.assertIs(self.used("rdp")["password_match"], True)

    def test_other_accounts_do_not_trigger(self):
        c = SMBConnection("127.0.0.1", "127.0.0.1", sess_port=self.r.ports["smb"])
        try:
            c.login("j.doe", "Summer2026!", "HARBOR")
        except SessionError:
            pass
        self.assertFalse([e for e in self.r.events("honeytoken.used", wait=1) if e["user"].lower() == "j.doe"])


class Startup(unittest.TestCase):
    def test_startup_names_the_account_but_never_the_password(self):
        import io
        import contextlib
        from agentsnare import __main__ as main
        d = tempfile.mkdtemp()
        log = os.path.join(d, "l.json")
        env = {"AK_DATA_DIR": d, "AK_LOG_FILE": log, "AK_STDOUT": "0", "AK_PORTS": "ldap:0=389"}
        ctx, _ports, logger = main.from_env(env)
        with contextlib.redirect_stdout(io.StringIO()):
            main.log_startup(ctx, _ports, logger)
        line = open(log).read()
        self.assertIn(ctx.honeytoken.user, line)
        self.assertNotIn(ctx.honeytoken.password, line)
        self.assertTrue(re.search(r'"honeytoken": \{"user"', line))


if __name__ == "__main__":
    unittest.main()
