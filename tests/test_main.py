# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import os, socket, sys, unittest
from helpers import Running, recv_all, ROOT
from artexkilla import __main__ as main

sys.path.insert(0, os.path.join(ROOT, "tpot"))
import patch_logstash  # noqa: E402

FIXTURE = """input {
# Cowrie
  file {
    path => ["/data/cowrie/log/cowrie.json"]
    codec => json
    type => "Cowrie"
  }
}

filter {
  if [type] == "Cowrie" {
    date { match => [ "timestamp", "ISO8601" ] }
  }
}

output {
  elasticsearch {}
}
"""


class Config(unittest.TestCase):
    def test_port_spec_parsing(self):
        self.assertEqual(main.parse_ports("http:8080=80, smb:8445=445,rdp:3389"),
                         [("http", 8080, 80), ("smb", 8445, 445), ("rdp", 3389, 3389)])
        with self.assertRaises(ValueError):
            main.parse_ports("gopher:70")

    def test_env_builds_context(self):
        ctx, ports, log = main.from_env({"AK_PUBLIC_HOST": "10.9.8.7", "AK_ORG_DNS": "corp.example",
                                         "AK_ORG_NETBIOS": "CORP", "AK_LOG_FILE": "/tmp/x.json"})
        self.assertEqual(ctx.public_host, "10.9.8.7")
        self.assertEqual(ctx.org["base_dn"], "DC=corp,DC=example")
        self.assertEqual(ctx.org["netbios_domain"], "CORP")
        self.assertEqual([p[0] for p in ports], ["http", "smb", "ldap", "rdp"])
        self.assertEqual(log.path, "/tmp/x.json")

    def test_public_port_is_logged(self):
        r = Running(protocols=())
        import asyncio
        from artexkilla import server
        fut = asyncio.run_coroutine_threadsafe(server.start(r.ctx, "127.0.0.1", 0, "smb", public_port=445), r.loop)
        port = fut.result(5).sockets[0].getsockname()[1]
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        s.sendall(b"hello\r\n")
        recv_all(s)
        self.assertEqual(r.events("connect")[-1]["dest_port"], 445)
        r.stop()


class LogstashPatch(unittest.TestCase):
    def test_inserts_input_and_filter_once(self):
        out = patch_logstash.patch(FIXTURE)
        self.assertEqual(out.count('path => ["/data/artexkilla/log/artexkilla.json"]'), 1)
        self.assertEqual(out.count('if [type] == "ArtexKilla"'), 1)
        self.assertLess(out.index("artexkilla.json"), out.index("filter {"))
        self.assertGreater(out.index('if [type] == "ArtexKilla"'), out.index("filter {"))
        self.assertLess(out.index('if [type] == "ArtexKilla"'), out.index("output {"))

    def test_idempotent(self):
        once = patch_logstash.patch(FIXTURE)
        self.assertEqual(patch_logstash.patch(once), once)

    def test_rejects_unknown_layout(self):
        with self.assertRaises(ValueError):
            patch_logstash.patch("output { stdout {} }")

    @unittest.skipUnless(os.environ.get("AK_TPOT_SRC"), "set AK_TPOT_SRC to a tpotce checkout")
    def test_real_tpot_config(self):
        p = os.path.join(os.environ["AK_TPOT_SRC"], "docker/elk/logstash/dist/logstash.conf")
        out = patch_logstash.patch(open(p).read())
        self.assertEqual(out.count("artexkilla.json"), 1)
        self.assertEqual(out.count("{") - out.count("}"), open(p).read().count("{") - open(p).read().count("}"))


if __name__ == "__main__":
    unittest.main()
