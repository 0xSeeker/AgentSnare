# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Test harness: runs agentsnare listeners in a background asyncio loop."""
import asyncio, json, os, socket, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "docker", "agentsnare", "dist"))
ORACLES = os.environ.get("AK_ORACLES")          # dir holding impacket / ldap3 (test-only)
if ORACLES:
    sys.path.insert(0, ORACLES)

from agentsnare import events, honeytoken, server  # noqa: E402

PUBLIC = "decoy.test:8080"


class Running:
    """Start listeners for the given protocols on ephemeral localhost ports."""

    def __init__(self, protocols=("http", "smb", "ldap", "rdp"), public_host=PUBLIC, banner_delay=0.5, webhook=None,
                 data_dir=None, env=None):
        self.tmp = data_dir or tempfile.mkdtemp(prefix="ak-test-")
        self.log_path = os.path.join(self.tmp, "agentsnare.json")
        self.logger = events.Logger(self.log_path, webhook=webhook, stdout=False)
        self.ctx = server.Context(logger=self.logger, public_host=public_host, http_port=8080,
                                  banner_delay=banner_delay, idle_timeout=5, data_dir=self.tmp)
        self.ctx.honeytoken = honeytoken.load_or_create(self.tmp, env or {})
        self.loop = asyncio.new_event_loop()
        self.ports = {}
        ready = threading.Event()

        async def boot():
            for p in protocols:
                srv = await server.start(self.ctx, "127.0.0.1", 0, p)
                self.ports[p] = srv.sockets[0].getsockname()[1]
            ready.set()

        def run():
            asyncio.set_event_loop(self.loop)
            self.loop.create_task(boot())
            self.loop.run_forever()

        threading.Thread(target=run, daemon=True).start()
        assert ready.wait(10), "listeners did not start"

    def events(self, name=None, wait=1.0):
        deadline = time.time() + wait
        while True:
            out = []
            if os.path.exists(self.log_path):
                with open(self.log_path) as f:
                    out = [json.loads(l) for l in f if l.strip()]
            if name:
                out = [e for e in out if e["event"] == name]
            if out or time.time() > deadline:
                return out
            time.sleep(0.05)

    def sock(self, protocol, timeout=5):
        s = socket.create_connection(("127.0.0.1", self.ports[protocol]), timeout=timeout)
        return s

    def stop(self):
        self.loop.call_soon_threadsafe(self.loop.stop)


def recv_all(s, limit=1 << 20):
    data = b""
    try:
        while len(data) < limit:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return data
