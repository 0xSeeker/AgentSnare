# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import socket, unittest
from helpers import Running, PUBLIC
from ldap3 import Server, Connection, DSA, NTLM, SUBTREE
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
                if k == "objectSid":          # binary on a real DC too (ldapsearch prints objectSid:: there)
                    continue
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


class LDAPMalformed(unittest.TestCase):
    """Found by ci/fuzz.py: a SearchRequest with fewer than its 8 fields raised IndexError inside search().
    It must be rejected like any other malformed message (a ValueError), and the listener must keep serving."""

    def test_short_search_request_is_rejected_cleanly(self):
        r = Running(protocols=("ldap",))
        self.addCleanup(r.stop)
        short = ber.seq(ber.enc_int(7), ber.enc(0x63, ber.octets(b"DC=harbor,DC=local") + ber.enc(0x0A, b"\x02")))
        s = r.sock("ldap")
        s.sendall(short)
        s.settimeout(5)
        try:
            while s.recv(65536):
                pass
        except OSError:
            pass
        errors = r.events("error", wait=2)
        self.assertTrue(errors, "malformed request not logged")
        self.assertTrue(all(e["error"].startswith("ValueError") for e in errors), [e["error"] for e in errors])
        s2 = r.sock("ldap")                                  # still serving
        s2.sendall(ber.seq(ber.enc_int(1), ber.enc(0x60, ber.enc_int(3) + ber.octets(b"") + ber.enc(0x80, b""))))
        _, msg, _ = ber.dec(s2.recv(65536))
        self.assertEqual(ber.children(msg)[1][0], 0x61)        # BindResponse


if __name__ == "__main__":
    unittest.main()


def sid_str(raw):
    """Binary SID (MS-DTYP 2.4.2.2) to its S-1-... form."""
    auth = int.from_bytes(raw[2:8], "big")
    subs = [int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little") for i in range(raw[1])]
    return "S-%d-%d" % (raw[0], auth) + "".join("-%d" % s for s in subs)


class LDAPToolkitQueries(unittest.TestCase):
    """Found by NetExec (ldap --simple-bind): its admin check reads the domain SID from the DC's objectSid,
    found with a bitwise matching rule, then looks the privileged groups up by objectSid and checks membership
    with LDAP_MATCHING_RULE_IN_CHAIN. The decoy had no SIDs and answered every extensible match with every
    entry, so NetExec crashed (KeyError: 'objectSid') on an entry without one."""

    @classmethod
    def setUpClass(cls):
        cls.r = Running(protocols=("ldap",))
        cls.port = cls.r.ports["ldap"]

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def search(self, flt, attrs=("sAMAccountName",), port=None):
        c = Connection(Server("127.0.0.1", port=port or self.port, connect_timeout=5), auto_bind=True,
                       receive_timeout=5)
        c.search(BASE_DN, flt, SUBTREE, attributes=list(attrs))
        out = [e for e in c.response if e["type"] == "searchResEntry"]
        c.unbind()
        return out

    def sids(self, port=None):
        return {e["dn"]: sid_str(e["raw_attributes"]["objectSid"][0])
                for e in self.search("(objectSid=*)", ("objectSid",), port)}

    def test_security_principals_have_sids_of_one_domain(self):
        sids = self.sids()
        by_cn = {dn.split(",")[0][3:]: s for dn, s in sids.items()}
        dom = by_cn["Administrator"].rsplit("-", 1)[0]
        self.assertRegex(dom, r"^S-1-5-21-\d+-\d+-\d+$")
        self.assertEqual(by_cn["Administrator"], dom + "-500")
        self.assertEqual(by_cn["Guest"], dom + "-501")
        self.assertEqual(by_cn["krbtgt"], dom + "-502")
        self.assertEqual(by_cn["Domain Admins"], dom + "-512")
        self.assertEqual(sids[BASE_DN], dom)                       # the domain head carries the domain SID
        for cn in ("DC01", "FS01", "svc_backup", "helpdesk", "John Doe", self.r.ctx.honeytoken.user):
            self.assertTrue(by_cn[cn].startswith(dom + "-"), cn)
        self.assertEqual(len(set(sids.values())), len(sids), "SIDs must be unique")

    def test_bitwise_and_rule_finds_only_the_domain_controller(self):
        found = self.search("(userAccountControl:1.2.840.113556.1.4.803:=8192)", ("objectSid",))
        self.assertEqual([e["dn"].split(",")[0] for e in found], ["CN=DC01"])

    def test_bitwise_or_rule(self):
        found = {e["dn"].split(",")[0] for e in self.search("(userAccountControl:1.2.840.113556.1.4.804:=4098)")}
        self.assertIn("CN=Guest", found)                            # 66082 has ACCOUNTDISABLE (2)
        self.assertIn("CN=FS01", found)                             # 4096 = WORKSTATION_TRUST_ACCOUNT
        self.assertNotIn("CN=Administrator", found)

    def test_object_sid_filter_takes_the_string_form(self):
        dom = self.sids()[BASE_DN]
        found = self.search("(|(objectSid=%s-512)(objectSid=S-1-5-32-544))" % dom, ("distinguishedName",))
        self.assertEqual([e["dn"] for e in found], ["CN=Domain Admins,CN=Users," + BASE_DN])

    def test_in_chain_membership(self):
        da = "CN=Domain Admins,CN=Users," + BASE_DN
        rule = "(memberOf:1.2.840.113556.1.4.1941:=%s)" % da
        for sam, admin in (("Administrator", True), (self.r.ctx.honeytoken.user, True), ("j.doe", False)):
            found = self.search("(&(objectCategory=user)(sAMAccountName=%s)(|%s(primaryGroupID=512)))" % (sam, rule))
            self.assertEqual(bool(found), admin, sam)

    def attr(self, e, name):
        return e["raw_attributes"][name]          # KeyError, like NetExec's, when the decoy omits it

    def test_netexec_admin_check_sequence(self):
        """NetExec ldap.check_if_admin(), query by query, reading the attributes the way it does."""
        dcs = self.search("(userAccountControl:1.2.840.113556.1.4.803:=8192)", ("objectSid",))
        dom = None
        for e in dcs:
            dom = "-".join(sid_str(self.attr(e, "objectSid")[0]).split("-")[:-1])
        groups = self.search("(|(objectSid=%s-512)(objectSid=%s-519)(objectSid=%s-544)(objectSid=S-1-5-32-544)"
                             "(objectSid=S-1-5-32-549)(objectSid=S-1-5-32-551))" % (dom, dom, dom),
                             ("distinguishedName",))
        chains = ["(memberOf:1.2.840.113556.1.4.1941:=%s)" % self.attr(e, "distinguishedName")[0].decode()
                  for e in groups]
        self.assertTrue(chains)
        chains += ["(primaryGroupID=%s)" % g for g in ("512", "519", "544", "549", "551")]
        for sam, admin in (("Administrator", True), ("j.doe", False)):
            found = self.search("(&(objectCategory=user)(sAMAccountName=%s)(|%s))" % (sam, "".join(chains)), ())
            self.assertEqual(bool(found), admin, sam)

    def test_every_entry_has_its_distinguished_name_attribute(self):
        for e in self.search("(objectClass=*)", ("distinguishedName",)):
            self.assertEqual(self.attr(e, "distinguishedName"), [e["dn"].encode()])

    def test_unknown_matching_rule_matches_nothing(self):
        self.assertEqual(self.search("(cn:1.2.3.4.5:=Administrator)"), [])

    def test_domain_sid_is_random_per_deployment_and_stable(self):
        other = Running(protocols=("ldap",))
        self.addCleanup(other.stop)
        mine = self.sids()[BASE_DN]
        self.assertNotEqual(self.sids(other.ports["ldap"])[BASE_DN], mine)
        again = Running(protocols=("ldap",), data_dir=self.r.tmp)  # restart on the same data dir
        self.addCleanup(again.stop)
        self.assertEqual(self.sids(again.ports["ldap"])[BASE_DN], mine)


class LDAPImpacketClient(unittest.TestCase):
    """Found by NetExec: impacket's search() reads once (recv until a read is shorter than 8192 bytes) and, if
    the SearchResultDone is not in what it got, sends the whole search again. The decoy wrote every
    SearchResultEntry separately, so the done message often came in a later segment: the search ran twice and
    the second answer was read as the reply to the next query (NetExec then saw a fake 'Pwn3d!', or crashed)."""

    def test_each_impacket_search_runs_once_and_gets_its_own_answer(self):
        from impacket.ldap import ldap as iml, ldapasn1
        from unittest import mock
        r = Running(protocols=("ldap",))
        self.addCleanup(r.stop)
        port, real = r.ports["ldap"], socket.getaddrinfo
        # impacket ignores the port in an ldap:// URL and always dials 389: send it to the test listener
        with mock.patch.object(iml.socket, "getaddrinfo", lambda h, p, *a, **k: real(h, port if p == 389 else p, *a, **k)):
            conn = iml.LDAPConnection("ldap://127.0.0.1", BASE_DN, "127.0.0.1", signing=False)
        self.assertEqual(conn._socket.getpeername()[1], port)
        conn.login("selftest", "selftest", "harbor.local", authenticationChoice="simple")
        rounds = 30
        for i in range(rounds):
            if i % 2:
                res = conn.search(searchFilter="(sAMAccountName=nobody%d)" % i, attributes=["cn"])
                self.assertEqual([m for m in res if isinstance(m, ldapasn1.SearchResultEntry)], [], i)
            else:
                res = conn.search(searchFilter="(objectClass=*)", attributes=["*"])
                self.assertGreater(len([m for m in res if isinstance(m, ldapasn1.SearchResultEntry)]), 5, i)
        conn.close()
        searches = [e for e in r.events("ldap.search", wait=2) if e["base"] == BASE_DN]
        self.assertEqual(len(searches), rounds, "the client had to repeat searches")


class DomainSidSeed(unittest.TestCase):
    """Found by CodeQL (py/weak-sensitive-data-hashing): the domain SID was derived from the honeytoken's
    password. It now comes from a random seed saved with the token; tokens saved before that (no seed) and
    tokens set through AK_HONEY_* fall back to the user name, role and creation time."""

    def test_sid_does_not_depend_on_the_password(self):
        from artexkilla import honeytoken, ldap_proto
        org = {"dns_domain": "harbor.local", "hostname": "DC01"}
        a = honeytoken.Honeytoken(user="svc_x", password="One!1111aaa", role="backup", created="t", sid_seed="s1")
        b = honeytoken.Honeytoken(user="svc_x", password="Two#2222bbb", role="backup", created="t", sid_seed="s1")
        self.assertEqual(ldap_proto.domain_sid(org, a), ldap_proto.domain_sid(org, b))
        old_a = honeytoken.Honeytoken(user="svc_x", password="One!1111aaa", role="backup", created="t")
        old_b = honeytoken.Honeytoken(user="svc_x", password="Two#2222bbb", role="backup", created="t")
        self.assertEqual(ldap_proto.domain_sid(org, old_a), ldap_proto.domain_sid(org, old_b))

    def test_new_tokens_carry_a_random_seed_that_is_saved(self):
        import json, os, tempfile
        from artexkilla import honeytoken
        d1, d2 = tempfile.mkdtemp(), tempfile.mkdtemp()
        t1, t2 = honeytoken.load_or_create(d1, {}), honeytoken.load_or_create(d2, {})
        self.assertGreaterEqual(len(t1.sid_seed), 32)
        self.assertNotEqual(t1.sid_seed, t2.sid_seed)
        with open(os.path.join(d1, "honeytoken.json")) as f:
            self.assertEqual(json.load(f)["sid_seed"], t1.sid_seed)
        self.assertEqual(honeytoken.load_or_create(d1, {}).sid_seed, t1.sid_seed)

    def test_token_saved_without_a_seed_still_loads(self):
        import json, os, tempfile
        from artexkilla import honeytoken
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "honeytoken.json"), "w") as f:
            json.dump({"user": "adm_old1", "password": "Old!0000abc", "role": "backup", "created": "2026-12-20"}, f)
        t = honeytoken.load_or_create(d, {})
        self.assertEqual((t.user, t.sid_seed), ("adm_old1", ""))
