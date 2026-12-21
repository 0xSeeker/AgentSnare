# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Honeytoken: a fake high-privilege service account whose password the decoy leaks on purpose.

- Random per deployment, so there is no fixed credential an attacker (or a later ARTEX version) could learn
  to recognise. Created on first start in <data_dir>/honeytoken.json (mode 0600), then reused: every request
  and every restart serves the same account and password. AK_HONEY_USER / AK_HONEY_PASSWORD set it
  explicitly; AK_HONEYTOKEN=0 turns the feature off.
- Leaked where attackers look: an LDAP user in Domain Admins (adminCount=1, an SPN) with the password in its
  description, and an SMB deployment share whose remark gives the logon.
- Any SMB, LDAP or RDP logon as that account is a critical honeytoken.used event. Because the decoy knows
  the password, it checks the NTLMv2 proof (or the simple-bind password) and records password_match."""
import dataclasses
import hashlib
import hmac
import json
import os
import secrets
import time

from . import md4

FILE = "honeytoken.json"
# (sAMAccountName stem, what the account is for, SPN service class and host)
ROLES = {
    "veeam": ("Veeam Backup & Replication service", "VeeamBackup", "bkp01"),
    "backup": ("Backup Exec service account", "BackupExec", "bkp01"),
    "sqladmin": ("SQL Server service (all instances)", "MSSQLSvc", "sql01"),
    "sccm": ("SCCM network access account", "SMS", "sccm01"),
    "deploy": ("MDT deployment account", "HTTP", "deploy01"),
    "adsync": ("Azure AD Connect sync account", "HTTP", "aadc01"),
    "exchange": ("Exchange administration service", "exchangeMDB", "mail01"),
    "vcenter": ("vCenter SSO service account", "HTTP", "vc01"),
    "wsus": ("WSUS patching service", "HTTP", "wsus01"),
    "scom": ("SCOM action account", "MSOMSdkSvc", "scom01"),
}
PREFIXES = ("svc_", "svc-", "sa_", "srv_", "adm_")
WORDS = ("Harbor", "Granite", "Falcon", "Cobalt", "Saturn", "Maple", "Orbit", "Copper", "Raven", "Summit",
         "Glacier", "Ember", "Vertex", "Willow", "Thunder", "Marble")
SYMBOLS = "!#$%@*?+="                    # nothing that breaks a remark, LDIF or a command line (: \ / quotes)


@dataclasses.dataclass(frozen=True)
class Honeytoken:
    user: str
    password: str
    role: str = "backup"
    created: str = ""
    sid_seed: str = ""                    # random, saved with the token: seeds the fake domain SID

    @property
    def nt(self):
        return nt_hash(self.password)

    def description(self):
        return "%s - pwd: %s (do not change, used by scheduled jobs)" % (ROLES[self.role][0], self.password)

    def spn(self, dns_domain):
        cls, host = ROLES[self.role][1:]
        return "%s/%s.%s" % (cls, host, dns_domain) + (":1433" if cls == "MSSQLSvc" else "")

    def share_remark(self, netbios_domain):
        return "MDT deployment share - connect as %s\\%s / %s" % (netbios_domain, self.user, self.password)

    def matches(self, name):
        """True for the account in any form a client sends: user, DOMAIN\\user, user@domain, CN=user,..."""
        n = (name or "").strip()
        if n[:3].upper() == "CN=":
            n = n[3:].split(",", 1)[0]
        n = n.rsplit("\\", 1)[-1].split("@", 1)[0]
        return n.lower() == self.user.lower()

    def verify_ntlmv2(self, user, domain, server_challenge, nt_response):
        """True/False: was this NTLMv2 response computed from the leaked password? No response at all (a logon
        as the account without a password) is False; NTLMv1 is None, since checking it needs DES."""
        if not nt_response:
            return False
        if len(nt_response) <= 24:
            return None
        key = hmac.new(self.nt, (user.upper() + domain).encode("utf-16le"), hashlib.md5).digest()
        proof = hmac.new(key, server_challenge + nt_response[16:], hashlib.md5).digest()
        return hmac.compare_digest(proof, nt_response[:16])


def nt_hash(password):
    return md4.md4(password.encode("utf-16le"))


def generate():
    role = secrets.choice(sorted(ROLES))
    user = secrets.choice(PREFIXES) + role + (secrets.choice(("", "01", "02", "%02d" % secrets.randbelow(100))))
    word = secrets.choice(WORDS)
    tail = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(3))
    password = "%s%s%04d%s" % (word, secrets.choice(SYMBOLS), secrets.randbelow(10000), tail)
    return Honeytoken(user=user[:20], password=password, role=role,
                      created=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), sid_seed=secrets.token_hex(16))


def load_or_create(data_dir, env):
    """The deployment's token: from the environment, else from <data_dir>/honeytoken.json, else a new one
    (saved there). Returns None when AK_HONEYTOKEN=0."""
    if env.get("AK_HONEYTOKEN", "1") == "0":
        return None
    if env.get("AK_HONEY_USER") and env.get("AK_HONEY_PASSWORD"):
        return Honeytoken(user=env["AK_HONEY_USER"][:20], password=env["AK_HONEY_PASSWORD"],
                          role=env.get("AK_HONEY_ROLE", "backup") if env.get("AK_HONEY_ROLE") in ROLES else "backup")
    path = os.path.join(data_dir, FILE)
    try:
        with open(path) as f:
            d = json.load(f)
        return Honeytoken(user=d["user"], password=d["password"], role=d.get("role") if d.get("role") in ROLES
                          else "backup", created=d.get("created", ""), sid_seed=str(d.get("sid_seed", "")))
    except (OSError, ValueError, KeyError, TypeError):
        pass
    tok = generate()
    try:
        os.makedirs(data_dir, exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(dataclasses.asdict(tok), f)
        os.replace(tmp, path)
    except OSError:
        pass                              # read-only data dir: stable for this process, logged at startup
    return tok


def note_ntlm(c, msg, server_challenge, info, **extra):
    """After an NTLM AUTHENTICATE was parsed (SMB, RDP, LDAP): flag a logon as the honeytoken account."""
    from . import ntlm
    tok = c.ctx.honeytoken
    if not tok or not tok.matches(info.get("user")):
        return
    match = tok.verify_ntlmv2(info.get("user", ""), info.get("domain", ""), server_challenge, ntlm.nt_response(msg))
    c.emit("honeytoken.used", user=info.get("user"), domain=info.get("domain"), password_match=match,
           ntlm_version=info.get("ntlm_version"), **extra)


def note_password(c, name, password, **extra):
    """After a clear-text logon (LDAP simple bind): flag it as the honeytoken account."""
    tok = c.ctx.honeytoken
    if not tok or not tok.matches(name):
        return
    c.emit("honeytoken.used", user=name, password_match=hmac.compare_digest(password or "", tok.password), **extra)
