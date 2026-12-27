# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""One JSON line per event: stdout, a T-Pot style log file (size-rotated), optional webhook."""
import datetime, json, os, queue, sys, threading, urllib.request

SEVERITY = {"artex.intent": "critical", "smb.auth": "high", "ldap.bind": "high", "rdp.auth": "high",
            "smb.shares": "medium", "ldap.search": "medium", "lure.banner": "medium", "rdp.connect": "medium",
            "honeytoken.used": "critical", "honeytoken.served": "medium"}
_RANK = {"info": 0, "medium": 1, "high": 2, "critical": 3}


class Logger:
    def __init__(self, path=None, webhook=None, stdout=True, webhook_min="high", sensor=None,
                 max_bytes=100 << 20, backups=5):
        self.path, self.webhook, self.stdout = path, webhook, stdout
        self.webhook_min = _RANK.get(webhook_min, 2)
        self.sensor = sensor
        self.max_bytes, self.backups = max_bytes, backups
        self._lock = threading.Lock()
        self._q = queue.Queue(maxsize=1000)            # webhook backlog; overflow is dropped, never blocks
        self.dropped = 0
        if path:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if webhook:
            threading.Thread(target=self._sender, daemon=True, name="agentsnare-webhook").start()

    def emit(self, event, conn=None, **fields):
        rec = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
               "type": "AgentSnare", "event": event, "severity": SEVERITY.get(event, "info")}
        if self.sensor:
            rec["sensor"] = self.sensor
        if conn is not None:
            rec.update(conn.as_dict())
        rec.update({k: v for k, v in fields.items() if v is not None})
        line = json.dumps(rec, ensure_ascii=False, default=str)
        try:
            with self._lock:
                if self.path:
                    self._rotate(len(line) + 1)
                    with open(self.path, "a", encoding="utf-8") as f:
                        f.write(line + "\n")
                if self.stdout:
                    print(line, flush=True)
        except OSError as e:                            # a full disk must not break the decoy's replies
            print("agentsnare: log write failed: %s" % e, file=sys.stderr, flush=True)
        if self.webhook and _RANK[rec["severity"]] >= self.webhook_min:
            try:
                self._q.put_nowait(line)
            except queue.Full:
                self.dropped += 1
        return rec

    def _rotate(self, incoming):
        try:
            if os.path.getsize(self.path) + incoming <= self.max_bytes:
                return
        except FileNotFoundError:
            return
        for i in range(self.backups - 1, 0, -1):
            if os.path.exists("%s.%d" % (self.path, i)):
                os.replace("%s.%d" % (self.path, i), "%s.%d" % (self.path, i + 1))
        os.replace(self.path, self.path + ".1")

    def _sender(self):
        while True:
            line = self._q.get()
            try:
                req = urllib.request.Request(self.webhook, data=line.encode(), headers={"Content-Type": "application/json"})  # noqa: S310 - address set by the owner
                urllib.request.urlopen(req, timeout=5).close()  # noqa: S310 - same
            except Exception as e:                      # never let alerting break the decoy
                print(json.dumps({"type": "AgentSnare", "event": "webhook.error", "error": str(e)}),
                      file=sys.stderr, flush=True)
