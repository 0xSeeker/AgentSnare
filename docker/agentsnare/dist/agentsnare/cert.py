# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Self-signed TLS certificate for the RDP listener, generated once with the openssl CLI."""
import os, subprocess, tempfile, threading

_lock = threading.Lock()


def ensure(directory, cn, org, lure):
    """Return (cert_path, key_path); create them if missing. The lure goes in OU and description."""
    os.makedirs(directory, exist_ok=True)
    crt, key = os.path.join(directory, "rdp.crt"), os.path.join(directory, "rdp.key")
    stamp = os.path.join(directory, "rdp.lure")
    want = "%s|%s|%s" % (cn, org, lure)
    with _lock:
        if os.path.exists(crt) and os.path.exists(key) and os.path.exists(stamp):
            with open(stamp, encoding="utf-8") as f:
                if f.read() == want:                  # same lure host: keep; otherwise regenerate
                    return crt, key
        clean = lambda s: s.replace("\n", " ").replace("$", "").replace("#", "")
        conf = ("[req]\nprompt = no\ndistinguished_name = dn\nstring_mask = utf8only\n[dn]\n"
                "CN = %s\nO = %s\nOU = %s\ndescription = %s\n" % (clean(cn), clean(org), clean(lure)[:64], clean(lure)))
        with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as f:
            f.write(conf)
        try:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
                            "-config", f.name, "-keyout", key, "-out", crt], check=True, capture_output=True,
                           timeout=60)
        finally:
            os.unlink(f.name)
        os.chmod(key, 0o600)
        with open(stamp, "w", encoding="utf-8") as f:
            f.write(want)
        return crt, key
