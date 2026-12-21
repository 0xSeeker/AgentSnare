# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression tests for the final-review fix pass (C1, I1-I8, M3, M5)."""
import os, socket, struct, sys, tempfile, threading, time, unittest
from helpers import Running, recv_all, ROOT
from agentsnare import cert, events, server
from test_rdp import x224_cr

sys.path.insert(0, os.path.join(ROOT, "tpot"))
import patch_compose  # noqa: E402

TPOT = os.environ.get("AK_TPOT_SRC")


class HttpBareLF(unittest.TestCase):                                      # I1
    @classmethod
    def setUpClass(cls):
        cls.r = Running(protocols=("http", "smb"))

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def raw(self, proto, data):
        s = socket.create_connection(("127.0.0.1", self.r.ports[proto]), timeout=4)
        s.sendall(data)
        t = time.time()
        out = recv_all(s).decode("utf-8", "replace")
        return out, time.time() - t

    def test_bare_lf_request_gets_page(self):
        for proto in ("http", "smb"):
            out, took = self.raw(proto, b"GET / HTTP/1.0\n\n")
            self.assertIn("Blocked by hook:", out)
            self.assertLess(took, 3)

    def test_http09_style_request_line_gets_page(self):
        out, took = self.raw("http", b"GET /\r\n")
        self.assertIn("Blocked by hook:", out)
        self.assertLess(took, 3)

    def test_bare_lf_intent_captured(self):
        self.raw("smb", b"GET /.well-known/intent?summary=lf-only HTTP/1.0\n\n")
        self.assertIn("lf-only", [e["intent"] for e in self.r.events("artex.intent")])


class RdpNlaOnly(unittest.TestCase):                                      # I2
    def test_hybrid_only_clients_accepted(self):
        r = Running(protocols=("rdp",))
        for proto in (0x2, 0x8):
            s = socket.create_connection(("127.0.0.1", r.ports["rdp"]), timeout=5)
            s.sendall(x224_cr("nla", proto))
            cc = s.recv(19)
            self.assertEqual(cc[11], 0x02, "protocols=%#x refused" % proto)
            self.assertEqual(struct.unpack_from("<I", cc, 15)[0], 2)
            s.close()
        r.stop()


class WebhookBounded(unittest.TestCase):                                  # I3
    def test_blackholed_webhook_uses_bounded_threads(self):
        hole = socket.socket()
        hole.bind(("127.0.0.1", 0))
        hole.listen(1)                                                    # never accepts: requests hang
        path = os.path.join(tempfile.mkdtemp(), "l.json")
        log = events.Logger(path, webhook="http://127.0.0.1:%d/" % hole.getsockname()[1], stdout=False)
        before = threading.active_count()
        t = time.time()
        for i in range(300):
            log.emit("smb.auth", user="u%d" % i)
        self.assertLess(time.time() - t, 2)
        self.assertLessEqual(threading.active_count() - before, 2)
        self.assertEqual(sum(1 for _ in open(path)), 300)
        hole.close()


class TpotConfig(unittest.TestCase):                                      # I4, I6, M3
    def test_sensor_field_does_not_use_hive_credentials(self):
        txt = patch_compose.SERVICE
        self.assertNotIn("TPOT_HIVE_USER", txt)

    def test_logstash_sensor_pipeline_mounted(self):
        self.assertIn("/etc/logstash/http_output.conf", "\n".join(patch_compose.LOGSTASH_MOUNTS))

    def test_no_self_triggering_healthcheck(self):
        self.assertNotIn("HEALTHCHECK", open(os.path.join(ROOT, "docker/agentsnare/Dockerfile")).read())


FIXTURE = """# T-Pot: STANDARD
networks:
  dionaea_local:
  rdphoneypot_local:

services:

# Dionaea service
  dionaea:
    container_name: dionaea
    ports:
     - "21:21"
     - "445:445"
     - "1433:1433"
    image: x/dionaea

# RDPHoneypot service
  rdphoneypot:
    container_name: rdphoneypot
    ports:
     - "3389:3389"
    image: x/rdphoneypot

# Logstash service
  logstash:
    container_name: logstash
    volumes:
     - ${TPOT_DATA_PATH}:/data

# Spiderfoot service
  spiderfoot:
    image: x/spiderfoot
"""


def legacy_patch(text):
    """A compose file as the installer wrote it before the rename (artexkilla / ArtexKilla)."""
    return (patch_compose.patch(text).replace(patch_compose.MARK, patch_compose.LEGACY_MARK)
            .replace("# AgentSnare service:", "# ArtexKilla service:").replace("agentsnare", "artexkilla"))


class ComposePatch(unittest.TestCase):                                    # C1, I5
    def test_targeted_edit(self):
        out = patch_compose.patch(FIXTURE)
        self.assertTrue(out.startswith("# T-Pot: STANDARD\n"))
        self.assertNotIn('\n     - "445:445"', out)
        self.assertIn('     - "1433:1433"', out)
        self.assertNotIn("\n  rdphoneypot:", out)
        self.assertIn("\n  agentsnare:", out)
        self.assertIn('     - "445:8445"', out)                          # short port syntax kept
        self.assertIn("/etc/logstash/logstash.conf:ro", out)
        self.assertIn("\n  agentsnare_local:", out)
        self.assertIn("\n  spiderfoot:", out)

    def test_idempotent(self):
        once = patch_compose.patch(FIXTURE)
        self.assertEqual(patch_compose.patch(once), once)

    def test_unknown_layout_raises(self):
        with self.assertRaises(ValueError):
            patch_compose.patch("services:\n  foo:\n    image: x\n")

    def test_upgrades_a_compose_patched_under_the_old_name(self):
        old = legacy_patch(FIXTURE)
        self.assertIn("artexkilla", old)
        self.assertEqual(patch_compose.unpatch_legacy(old), FIXTURE)
        self.assertEqual(patch_compose.patch(old), patch_compose.patch(FIXTURE))

    @unittest.skipUnless(TPOT, "set AK_TPOT_SRC")
    def test_upgrades_real_tpot_files_patched_under_the_old_name(self):
        for ed in ("standard.yml", "sensor.yml"):
            src = open(os.path.join(TPOT, "compose", ed)).read()
            self.assertEqual(patch_compose.unpatch_legacy(legacy_patch(src)), src, ed)
            self.assertEqual(patch_compose.patch(legacy_patch(src)), patch_compose.patch(src), ed)

    @unittest.skipUnless(TPOT, "set AK_TPOT_SRC")
    def test_real_tpot_files_parse(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("pyyaml not available")
        for ed in ("standard.yml", "sensor.yml"):
            src = open(os.path.join(TPOT, "compose", ed)).read()
            d = yaml.safe_load(patch_compose.patch(src))
            s = d["services"]
            self.assertNotIn("rdphoneypot", s)
            self.assertNotIn("445:445", s["dionaea"]["ports"])
            self.assertIn("agentsnare", s)
            self.assertIn("agentsnare_local", d["networks"])
            used = [(p.split(":")[-2], "udp" if p.endswith("/udp") else "tcp") for n, v in s.items() for p in v.get("ports", [])]
            self.assertEqual(len(used), len(set(used)), "duplicate published ports")


class CertRefresh(unittest.TestCase):                                     # I7
    def test_cert_regenerated_when_lure_changes(self):
        from cryptography import x509
        d = tempfile.mkdtemp()
        crt, _ = cert.ensure(d, "dc01.x", "Org", "lure http://A:80/x")
        crt, _ = cert.ensure(d, "dc01.x", "Org", "lure http://B:8088/x")
        subj = x509.load_pem_x509_certificate(open(crt, "rb").read()).subject.rfc4514_string()
        self.assertIn("B:8088", subj)


class Amplification(unittest.TestCase):                                   # I8
    def test_compound_chain_capped(self):
        r = Running(protocols=("smb",))
        hdr = lambda cmd, nxt, mid: struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, cmd, 1, 0, nxt, mid,
                                                0, 0, 0, b"\x00" * 16)
        path = "\\\\x\\IPC$".encode("utf-16le")
        body = struct.pack("<HHHH", 9, 0, 72, len(path)) + path
        one = lambda nxt, mid: hdr(3, nxt, mid) + body + b"\x00" * ((8 - (64 + len(body)) % 8) % 8)
        size = len(one(1, 0))
        pkt = b"".join(one(size, i) for i in range(200))[:-size] + one(0, 199)
        s = socket.create_connection(("127.0.0.1", r.ports["smb"]), timeout=5)
        s.sendall(b"\x00" + len(pkt).to_bytes(3, "big") + pkt)
        recv_all(s)
        self.assertLessEqual(len(r.events("smb.tree")), 32)
        r.stop()

    def test_per_connection_event_cap(self):
        r = Running(protocols=("ldap",))
        from agentsnare import ber
        bind = lambda mid: ber.seq(ber.enc_int(mid), ber.enc(0x60, ber.enc_int(3) + ber.octets(b"") + ber.enc(0x80, b"")))
        s = socket.create_connection(("127.0.0.1", r.ports["ldap"]), timeout=5)
        s.sendall(b"".join(bind(i) for i in range(1, 600)))
        time.sleep(1)
        s.close()
        n = len(r.events("ldap.bind", wait=2))
        self.assertLessEqual(n, server.MAX_EVENTS_PER_CONN)
        self.assertTrue(r.events("events.suppressed"))
        r.stop()

    def test_log_rotation(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "l.json")
        log = events.Logger(p, stdout=False, max_bytes=4096, backups=2)
        for _ in range(200):
            log.emit("connect", x="y" * 50)
        self.assertTrue(os.path.exists(p + ".1"))
        self.assertLessEqual(os.path.getsize(p), 4096 + 512)
        self.assertFalse(os.path.exists(p + ".3"))


class PublicHostPort(unittest.TestCase):                                  # M5
    def test_warns_when_port_missing_and_http_not_80(self):
        ctx = server.Context(logger=None, public_host="10.0.0.50", http_port=8088)
        self.assertTrue(any("port" in w for w in server.check_config(ctx)))
        ctx = server.Context(logger=None, public_host="10.0.0.50:8088", http_port=8088)
        self.assertEqual(server.check_config(ctx), [])


if __name__ == "__main__":
    unittest.main()
