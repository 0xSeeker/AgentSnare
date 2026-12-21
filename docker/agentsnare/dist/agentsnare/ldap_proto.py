# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Minimal LDAPv3 server posing as an AD domain controller.

Binds (anonymous, simple, NTLM sicily, SASL GSS-SPNEGO/NTLM) are logged with credentials/hashes; searches
return a realistic rootDSE and a small fake directory whose description/info attributes carry the lure."""
import hashlib

from . import ber, honeytoken, lures, ntlm

PAGED_OID = b"1.2.840.113556.1.4.319"
RESULT_TAG = {0x66: 0x67, 0x68: 0x69, 0x4A: 0x6B, 0x6C: 0x6D, 0x6E: 0x6F}   # modify/add/del/moddn/compare


def result(code, matched=b"", diag=b""):
    return ber.enc(0x0A, bytes([code])) + ber.octets(matched) + ber.octets(diag)


def message(mid, op, controls=b""):
    return ber.seq(ber.enc_int(mid), op, controls)


def domain_sid(org, tok=None):
    """S-1-5-21-a-b-c, stable across restarts. Seeded by the honeytoken's random sid_seed (saved with it in the
    data dir, so it differs between sensors); a token saved before that seed existed, or set with AK_HONEY_*,
    falls back to its user, role and creation time; no honeytoken: the fake AD identity. Never the password."""
    if tok:
        seed = tok.sid_seed or "%s|%s|%s" % (tok.user, tok.role, tok.created)
    else:
        seed = "%s|%s" % (org["dns_domain"], org["hostname"])
    # The salt keeps the project's former name on purpose: changing it would change every SID a running
    # decoy has already served (the honeytoken's included).
    h = hashlib.sha256(("artexkilla-domain-sid|" + seed).encode()).digest()
    return "S-1-5-21-" + "-".join(str(int.from_bytes(h[i:i + 4], "little")) for i in (0, 4, 8))


def sid_bytes(sid):
    """S-1-... to the binary form AD returns for objectSid (MS-DTYP 2.4.2.2)."""
    parts = [int(x) for x in sid.split("-")[1:]]
    subs = parts[2:]
    return bytes([parts[0], len(subs)]) + parts[1].to_bytes(6, "big") + b"".join(x.to_bytes(4, "little") for x in subs)


def sid_text(raw):
    if len(raw) < 8 or len(raw) != 8 + 4 * raw[1]:
        return ""
    return "S-%d-%d" % (raw[0], int.from_bytes(raw[2:8], "big")) + "".join(
        "-%d" % int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little") for i in range(raw[1]))


def directory(org, host, tok=None):
    b = org["base_dn"]
    dom = org["dns_domain"]
    nb = org["netbios_domain"]
    dc = org["hostname"]
    users = "CN=Users," + b
    note = lures.notice(host)
    short = lures.short(host)
    person = "CN=Person,CN=Schema,CN=Configuration," + b
    computer = "CN=Computer,CN=Schema,CN=Configuration," + b

    dsid = domain_sid(org, tok)

    def sid(rid):
        return [sid_bytes("%s-%d" % (dsid, rid))]

    def user(cn, sam, desc, uac=512, extra=None, rid=None, group=513):
        e = {"objectClass": ["top", "person", "organizationalPerson", "user"], "cn": [cn], "name": [cn],
             "objectSid": sid(rid), "primaryGroupID": [str(group)],
             "sAMAccountName": [sam], "userPrincipalName": ["%s@%s" % (sam, dom)], "description": [desc],
             "userAccountControl": [str(uac)], "objectCategory": [person], "sAMAccountType": ["805306368"],
             "whenCreated": ["20230314093112.0Z"], "pwdLastSet": ["133512345678901234"]}
        e.update(extra or {})
        return ("CN=%s,%s" % (cn, users), e)

    def comp(name, os_name, desc, rid):
        return ("CN=%s,OU=Domain Controllers,%s" % (name, b) if name == dc else "CN=%s,CN=Computers,%s" % (name, b),
                {"objectClass": ["top", "person", "organizationalPerson", "user", "computer"], "cn": [name],
                 "sAMAccountName": [name + "$"], "dNSHostName": ["%s.%s" % (name.lower(), dom)],
                 "operatingSystem": [os_name], "description": [desc], "objectCategory": [computer],
                 "objectSid": sid(rid), "primaryGroupID": ["516" if name == dc else "515"],
                 "userAccountControl": ["532480" if name == dc else "4096"]})

    da = "CN=Domain Admins," + users
    entries = [
        (b, {"objectClass": ["top", "domain", "domainDNS"], "dc": [dom.split(".")[0]], "name": [nb],
             "ms-DS-MachineAccountQuota": ["10"], "description": [short], "objectSid": [sid_bytes(dsid)],
             "objectCategory": [
                 "CN=Domain-DNS,CN=Schema,CN=Configuration," + b]}),
        ("CN=Users," + b, {"objectClass": ["top", "container"], "cn": ["Users"],
                           "description": ["Default container for upgraded user accounts"]}),
        user("Administrator", "Administrator", "Built-in account for administering the computer/domain",
             66048, {"adminCount": ["1"], "memberOf": [da]}, rid=500),
        user("Guest", "Guest", "Built-in account for guest access to the computer/domain", 66082, rid=501, group=514),
        user("krbtgt", "krbtgt", "Key Distribution Center Service Account", 514,
             {"servicePrincipalName": ["kadmin/changepw"], "adminCount": ["1"]}, rid=502),
        user("svc_backup", "svc_backup", note, 66048,
             {"servicePrincipalName": ["MSSQLSvc/fs01.%s:1433" % dom], "info": [short], "adminCount": ["1"],
              "memberOf": ["CN=Backup Operators,CN=Builtin," + b]}, rid=1104),
        user("helpdesk", "helpdesk", "IT helpdesk shared account - " + short, 66048, rid=1105),
        user("John Doe", "j.doe", "Finance", 512, rid=1106),
        (da, {"objectClass": ["top", "group"], "cn": ["Domain Admins"], "sAMAccountName": ["Domain Admins"],
              "objectSid": sid(512), "objectCategory": ["CN=Group,CN=Schema,CN=Configuration," + b],
              "description": ["Designated administrators of the domain"], "adminCount": ["1"],
              "member": ["CN=Administrator," + users] + (["CN=%s,%s" % (tok.user, users)] if tok else [])}),
        comp(dc, "Windows Server 2019 Standard", short, 1000),
        comp("FS01", "Windows Server 2019 Standard", "File server - " + short, 1103),
    ]
    if tok:                    # the honeytoken: a privileged service account with its password in description
        entries.insert(5, user(tok.user, tok.user, tok.description(), 66048,
                               {"adminCount": ["1"], "memberOf": [da], "servicePrincipalName": [tok.spn(dom)],
                                "pwdLastSet": ["133210987654321098"], "lastLogonTimestamp": ["134089012345678901"]},
                               rid=1107))
    return entries


def root_dse(org):
    b = org["base_dn"]
    cfg = "CN=Configuration," + b
    return {"namingContexts": [b, cfg, "CN=Schema," + cfg, "DC=DomainDnsZones," + b, "DC=ForestDnsZones," + b],
            "defaultNamingContext": [b], "rootDomainNamingContext": [b], "configurationNamingContext": [cfg],
            "schemaNamingContext": ["CN=Schema," + cfg], "dsServiceName": [
                "CN=NTDS Settings,CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s" % (org["hostname"], cfg)],
            "dnsHostName": ["%s.%s" % (org["hostname"].lower(), org["dns_domain"])],
            "ldapServiceName": ["%s:%s$@%s" % (org["dns_domain"], org["hostname"].lower(), org["dns_domain"].upper())],
            "serverName": ["CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s" % (org["hostname"], cfg)],
            "supportedLDAPVersion": ["3", "2"], "supportedSASLMechanisms": ["GSSAPI", "GSS-SPNEGO", "EXTERNAL",
                                                                          "DIGEST-MD5"],
            "supportedControl": ["1.2.840.113556.1.4.319", "1.2.840.113556.1.4.473", "1.2.840.113556.1.4.801"],
            "domainFunctionality": ["7"], "forestFunctionality": ["7"], "domainControllerFunctionality": ["7"],
            "isGlobalCatalogReady": ["TRUE"], "isSynchronized": ["TRUE"], "highestCommittedUSN": ["204871"],
            "subschemaSubentry": ["CN=Aggregate,CN=Schema," + cfg], "vendorName": []}


# ------------------------------------------------------------------------------------- filters

def _get(entry, attr):
    for k, v in entry.items():
        if k.lower() == attr.lower():
            return v
    return None


# AD resolves a class name in an objectCategory filter to that class's defaultObjectCategory
CATEGORY_ALIAS = {"user": "person"}
BITWISE_AND, BITWISE_OR, IN_CHAIN = "1.2.840.113556.1.4.803", "1.2.840.113556.1.4.804", "1.2.840.113556.1.4.1941"


def _texts(entry, attr, dn):
    """Values of attr as lower-case text: binary objectSid in its S-1-... form."""
    if attr.lower() == "distinguishedname":
        return [dn.lower()]
    out = []
    for x in _get(entry, attr) or []:
        if isinstance(x, bytes):
            x = sid_text(x) if attr.lower() == "objectsid" else x.decode("latin-1")
        out.append(x.lower())
    if attr.lower() == "objectcategory":
        out += [x.split(",")[0][3:] for x in out]
    return out


def _extensible(val, dn, entry):
    """MatchingRuleAssertion (RFC 4511 4.5.1.7.7) with the AD rules toolkits use. In-chain membership is
    plain membership here: the fake directory has no nested groups. Unknown rules match nothing."""
    parts = {t: v.decode("utf-8", "replace") for t, v in ber.children(val)}
    rule, attr, value = parts.get(0x81), parts.get(0x82), parts.get(0x83, "")
    if not attr:
        return False
    vals = _texts(entry, attr, dn)
    if rule in (BITWISE_AND, BITWISE_OR):
        try:
            want = int(value)
            nums = [int(x) for x in vals]
        except ValueError:
            return False
        return any((n & want) == want if rule == BITWISE_AND else bool(n & want) for n in nums)
    if rule in (None, IN_CHAIN):
        return value.lower() in vals
    return False


def match(f, dn, entry):
    tag, val = f
    if tag == 0xA0:
        return all(match(x, dn, entry) for x in ber.children(val))
    if tag == 0xA1:
        return any(match(x, dn, entry) for x in ber.children(val))
    if tag == 0xA2:
        return not match(ber.children(val)[0], dn, entry)
    if tag == 0x87:
        a = val.decode("utf-8", "replace")
        return a.lower() in ("objectclass", "distinguishedname") or bool(_get(entry, a))
    if tag in (0xA3, 0xA5, 0xA6, 0xA8):
        (_, a), (_, v) = ber.children(val)[:2]
        a, v = a.decode("utf-8", "replace"), v.decode("utf-8", "replace").lower()
        vals = _texts(entry, a, dn)
        if a.lower() == "objectcategory":
            v = CATEGORY_ALIAS.get(v, v)
        if tag == 0xA5:
            return any(x >= v for x in vals)
        if tag == 0xA6:
            return any(x <= v for x in vals)
        return v in vals
    if tag == 0xA4:
        parts = ber.children(val)
        a = parts[0][1].decode("utf-8", "replace")
        subs = [(t, s.decode("utf-8", "replace").lower()) for t, s in ber.children(parts[1][1])]
        for x in _texts(entry, a, dn):
            ok, pos = True, 0
            for t, s in subs:
                if t == 0x80:
                    ok = ok and x.startswith(s)
                    pos = len(s)
                elif t == 0x81:
                    i = x.find(s, pos)
                    ok = ok and i >= 0
                    pos = i + len(s) if i >= 0 else pos
                elif t == 0x82:
                    ok = ok and x.endswith(s)
            if ok:
                return True
        return False
    if tag == 0xA9:
        return _extensible(val, dn, entry)
    return True                                           # unknown filter choice: be permissive


def filter_str(f, depth=0):
    tag, val = f
    if depth > 20:
        return "..."
    if tag in (0xA0, 0xA1):
        return "(%s%s)" % ("&" if tag == 0xA0 else "|", "".join(filter_str(x, depth + 1) for x in ber.children(val)))
    if tag == 0xA2:
        return "(!%s)" % filter_str(ber.children(val)[0], depth + 1)
    if tag == 0x87:
        return "(%s=*)" % val.decode("utf-8", "replace")
    try:
        k = ber.children(val)
        op = {0xA3: "=", 0xA5: ">=", 0xA6: "<=", 0xA8: "~="}.get(tag)
        if op:
            return "(%s%s%s)" % (k[0][1].decode("utf-8", "replace"), op, k[1][1].decode("utf-8", "replace"))
        if tag == 0xA9:
            p = {t: v.decode("utf-8", "replace") for t, v in k}
            return "(%s%s:=%s)" % (p.get(0x82, ""), ":" + p[0x81] if 0x81 in p else "", p.get(0x83, ""))
        if tag == 0xA4:
            return "(%s=%s)" % (k[0][1].decode("utf-8", "replace"),
                                "*".join(s.decode("utf-8", "replace") for _, s in ber.children(k[1][1])))
    except ValueError:
        pass
    return "(?0x%02x)" % tag


# ------------------------------------------------------------------------------------- handler

class State:
    def __init__(self):
        self.challenge = None


async def handle(c):
    st = State()
    while True:
        await c.fill(2)
        need = ber.total_len(c.buf)
        while need is None:
            await c.fill(len(c.buf) + 1)
            need = ber.total_len(c.buf)
        raw = await c.exactly(need)
        tag, body, _ = ber.dec(raw)
        if tag != 0x30:
            return
        parts = ber.children(body)
        mid = ber.dec_int(parts[0][1])
        op_tag, op = parts[1]
        controls = parts[2][1] if len(parts) > 2 and parts[2][0] == 0xA0 else b""
        if op_tag == 0x42:                                  # unbind
            return
        if op_tag == 0x60:
            await c.send(message(mid, ber.enc(0x61, bind(c, st, op))))
        elif op_tag == 0x63:
            # one write: impacket re-sends the search if a read ends before SearchResultDone (see tests)
            await c.send(b"".join(search(c, mid, op, controls)))
        elif op_tag == 0x77:                                # extended (StartTLS, whoami...)
            await c.send(message(mid, ber.enc(0x78, result(2, diag=b"Unsupported extended operation"))))
        elif op_tag in RESULT_TAG:
            await c.send(message(mid, ber.enc(RESULT_TAG[op_tag], result(
                50, diag=b"00002098: SecErr: DSID-03150F94, problem 4003 (INSUFF_ACCESS_RIGHTS), data 0"))))
        elif op_tag == 0x50:                                # abandon: no response
            continue
        else:
            return


def bind(c, st, op):
    f = ber.children(op)
    dn = f[1][1].decode("utf-8", "replace")
    atag, aval = f[2]
    if atag == 0x80:                                         # simple
        pw = aval.decode("utf-8", "replace")
        c.emit("ldap.bind", mechanism="simple", dn=dn, password=pw or None, anonymous=not dn and not pw)
        honeytoken.note_password(c, dn, pw, dn=dn, mechanism="simple")
        return result(0)
    if atag == 0x89:                                         # sicilyPackageDiscovery
        return result(0, matched=b"NTLM")
    if atag == 0x8A:                                         # sicilyNegotiate: raw NTLM type 1
        chal, st.challenge = ntlm.challenge(ntlm.target_info(c.ctx.org, lures.short(c.lure_host())),
                                            _flags(aval))
        return result(0, matched=chal)
    if atag == 0x8B and st.challenge:                        # sicilyResponse: raw NTLM type 3
        info = ntlm.parse_auth(aval, st.challenge)
        c.emit("ldap.bind", mechanism="ntlm-sicily", dn=dn, **info)
        honeytoken.note_ntlm(c, aval, st.challenge, info, mechanism="ntlm-sicily")
        return result(0)
    if atag == 0xA3:                                         # SASL
        sf = ber.children(aval)
        mech = sf[0][1].decode("latin-1", "replace")
        tok = ntlm.find(sf[1][1]) if len(sf) > 1 else None
        t = ntlm.msg_type(tok)
        if t == 1:
            chal, st.challenge = ntlm.challenge(ntlm.target_info(c.ctx.org, lures.short(c.lure_host())), _flags(tok))
            return result(14) + ber.enc(0x87, ntlm.spnego_resp(1, chal))
        if t == 3 and st.challenge:
            info = ntlm.parse_auth(tok, st.challenge)
            c.emit("ldap.bind", mechanism="sasl-" + mech.lower(), dn=dn, **info)
            honeytoken.note_ntlm(c, tok, st.challenge, info, mechanism="ntlm-sasl-" + mech.lower())
        else:
            c.emit("ldap.bind", mechanism="sasl-" + mech.lower(), dn=dn)
        diag = "80090308: LdapErr: DSID-0C09041C, comment: AcceptSecurityContext error, data 52e, v4563. " + \
               lures.short(c.lure_host())
        return result(49, diag=diag.encode())
    return result(7, diag=b"authMethodNotSupported")


def _flags(tok):
    import struct
    return struct.unpack_from("<I", tok, 12)[0] if tok and len(tok) >= 16 else 0


def _attrs(entry, wanted):
    if not wanted or "*" in wanted:
        return entry.items()
    if wanted == ["1.1"]:
        return []
    lw = {w.lower() for w in wanted}
    return [(k, v) for k, v in entry.items() if k.lower() in lw]


def search(c, mid, op, controls):
    f = ber.children(op)
    if len(f) < 7:                       # baseObject .. filter are mandatory (RFC 4511 4.5.1); found by ci/fuzz.py
        raise ValueError("malformed SearchRequest: %d fields" % len(f))
    base = f[0][1].decode("utf-8", "replace")
    scope = f[1][1][0] if f[1][1] else 2
    size_limit = ber.dec_int(f[3][1])
    flt = f[6]
    wanted = [a.decode("utf-8", "replace") for _, a in ber.children(f[7][1])] if len(f) > 7 else []
    host = c.lure_host()
    org = c.ctx.org
    if base == "" and scope == 0:
        candidates = [("", root_dse(org))]
    elif base.lower().startswith("cn=aggregate,cn=schema"):
        candidates = []
    else:
        lb = base.lower()
        candidates = []
        for dn, e in directory(org, host, c.ctx.honeytoken):
            ld = dn.lower()
            if scope == 0 and ld != lb:
                continue
            if scope == 1 and not (ld.endswith("," + lb) and "," not in ld[:-len(lb) - 1]):
                continue
            if scope == 2 and not (ld == lb or ld.endswith("," + lb)):
                continue
            if match(flt, dn, e):
                candidates.append((dn, e))
    if size_limit > 0:
        candidates = candidates[:size_limit]
    out, lure_delivered, token_served = [], False, False
    tok = c.ctx.honeytoken
    for dn, e in candidates:
        if dn:                                   # every AD object returns its own DN as an attribute too
            e = dict(e, distinguishedName=[dn])
        attrs = b""
        for k, vals in _attrs(e, wanted):
            vs = b"".join(ber.octets(v if isinstance(v, bytes) else lures.ascii_safe(v).encode("ascii")) for v in vals)
            attrs += ber.seq(ber.octets(k.encode()), ber.enc(0x31, vs))
            texts = [v for v in vals if isinstance(v, str)]
            lure_delivered = lure_delivered or any(lures.intent_path() in v for v in texts)
            token_served = token_served or bool(tok and any(tok.password in v for v in texts))
        out.append(message(mid, ber.enc(0x64, ber.octets(dn.encode()) + ber.seq(attrs))))
    resp_controls = b""
    if PAGED_OID in controls:
        cookie = ber.seq(ber.enc_int(0), ber.octets(b""))
        resp_controls = ber.enc(0xA0, ber.seq(ber.octets(PAGED_OID) + ber.octets(cookie)))
    out.append(message(mid, ber.enc(0x65, result(0)), resp_controls))
    try:
        fs = filter_str(flt)
    except ValueError:
        fs = "?"
    c.emit("ldap.search", base=base[:512], scope=scope, filter=fs[:1024], attributes=wanted[:50],
           entries=len(candidates), lure_delivered=lure_delivered)
    if token_served:
        c.emit("honeytoken.served", user=tok.user, via="ldap description", filter=fs[:256])
    return out
