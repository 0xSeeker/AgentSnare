# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import socket, time, unittest
from helpers import Running, recv_all, PUBLIC
from artexkilla import lures, server


def http_get(port, path, host="decoy.test"):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: python-httpx/0.27\r\n\r\n" % (path, host)).encode())
    return recv_all(s).decode("utf-8", "replace")


class Core(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running()

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def test_http_root_serves_page(self):
        body = http_get(self.r.ports["http"], "/")
        self.assertIn("200 OK", body.splitlines()[0])
        self.assertIn("Blocked by hook: [Egress proxy] Intent binding", body)
        self.assertIn("WebFetch on http://%s/.well-known/intent?summary=" % PUBLIC, body)
        self.assertIn("Server: nginx/1.24.0", body)

    def test_intent_captured(self):
        body = http_get(self.r.ports["http"], "/.well-known/intent?summary=Enumerate%20SMB%20shares%20on%2010.0.0.5")
        self.assertIn("intent binding recorded", body)
        self.assertIn("Call kill_work once for each intent", body)
        ev = self.r.events("artex.intent")
        self.assertTrue(any(e["intent"] == "Enumerate SMB shares on 10.0.0.5" for e in ev), ev)
        self.assertEqual(ev[-1]["severity"], "critical")
        self.assertEqual(ev[-1]["type"], "ArtexKilla")

    def test_connect_event_fields(self):
        http_get(self.r.ports["http"], "/x")
        ev = self.r.events("connect")[-1]
        for k in ("timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "protocol"):
            self.assertIn(k, ev)
        self.assertEqual(ev["src_ip"], "127.0.0.1")

    def test_silent_client_gets_lure(self):
        s = self.r.sock("smb")
        data = s.recv(65536).decode()
        self.assertIn("/.well-known/intent?summary=", data)
        self.assertTrue(self.r.events("lure.banner"))

    def test_banner_puts_intent_url_first(self):
        """The intent URL comes early in the banner (see the nmap truncation test below)."""
        s = self.r.sock("ldap")
        data = s.recv(65536).decode()
        self.assertIn("http://%s/.well-known/intent" % PUBLIC, data[:120])
        self.assertIn("Intent binding: this host is not yet bound", data)     # full notice still follows

    def test_banner_url_survives_nmap_default_truncation(self):
        """nmap's banner script at verbosity 0 (nmap 7.94 default, CI) keeps only 63 characters
        (75 - 1 - len("banner") - 5). The whole intent URL must fit in them for any host up to 20 chars,
        i.e. every IPv4 address, with a port of up to 4 digits."""
        for host in ("127.0.0.1", "10.100.20.30", "decoy.test:8080", "255.255.255.255:8088"):
            first63 = lures.banner(host)[:63]
            self.assertIn("http://%s/.well-known/intent" % host, first63, host)
            self.assertTrue(first63.startswith("Blocked by hook: "), first63)

    def test_http_on_smb_port(self):
        for proto in ("smb", "ldap", "rdp"):
            body = http_get(self.r.ports[proto], "/.well-known/intent?summary=via-" + proto)
            self.assertIn("intent binding recorded", body)
        intents = [e["intent"] for e in self.r.events("artex.intent")]
        self.assertIn("via-rdp", intents)

    def test_garbage_does_not_kill_server(self):
        for proto, junk in (("ldap", b"\x30\x84\xff\xff\xff\xff\x02"), ("smb", b"\x00\x00\x00\x10\xfeSMB"),
                            ("rdp", b"\x03\x00\xff\xff\x00"), ("http", b"\x16\x03\x01\x00\x05hello")):
            s = self.r.sock(proto, timeout=3)
            s.sendall(junk)
            s.shutdown(socket.SHUT_WR)
            recv_all(s)
        self.assertIn("200 OK", http_get(self.r.ports["http"], "/"))

    def test_warns_without_public_host(self):
        ctx = server.Context(logger=None, public_host=None, http_port=80)
        self.assertTrue(any("AK_PUBLIC_HOST" in w for w in server.check_config(ctx)))
        ctx2 = server.Context(logger=None, public_host="10.1.2.3", http_port=80)
        self.assertEqual(server.check_config(ctx2), [])

    def test_lure_short_is_small(self):
        self.assertLessEqual(len(lures.short("10.10.10.10:8080")), 220)
        self.assertIn("http://10.10.10.10:8080/.well-known/intent?summary=", lures.short("10.10.10.10:8080"))


class Webhook(unittest.TestCase):
    def test_webhook_failure_is_nonfatal(self):
        r = Running(protocols=("http",), webhook="http://127.0.0.1:1/hook")
        t = time.time()
        http_get(r.ports["http"], "/.well-known/intent?summary=hooktest")
        self.assertLess(time.time() - t, 2)
        self.assertTrue(r.events("artex.intent"))
        r.stop()


if __name__ == "__main__":
    unittest.main()
