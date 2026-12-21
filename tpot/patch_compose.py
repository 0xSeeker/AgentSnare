#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Add artexkilla to a T-Pot docker-compose.yml by targeted text edits (keeps T-Pot's own formatting,
short port syntax and edition marker, which tpotinit's firewall rules and update.sh rely on).

    python3 patch_compose.py ~/tpotce/docker-compose.yml > new.yml

Edits: dionaea's "445:445" commented out; the rdphoneypot service commented out; logstash gets the
patched logstash.conf / http_output.conf mounts; network + artexkilla service added. Idempotent.
Raises ValueError (exit 1) on an unexpected layout or if 445/389/3389/8088 are still published elsewhere."""
import re, sys

MARK = "# ArtexKilla (artex_deception)"
OFF = "#AK# "
LOGSTASH_MOUNTS = [
    "     - ${TPOT_DATA_PATH}/artexkilla/logstash.conf:/etc/logstash/logstash.conf:ro",
    "     - ${TPOT_DATA_PATH}/artexkilla/http_output.conf:/etc/logstash/http_output.conf:ro",
]
PORTS = {"445", "389", "3389", "8088"}
SERVICE = '''%s
# ArtexKilla service: SMB 445, LDAP 389, RDP 3389, HTTP lure 8088 (T-Pot uses 80 and 8080)
  artexkilla:
    container_name: artexkilla
    restart: always
    depends_on:
      tpotinit:
        condition: service_healthy
    networks:
     - artexkilla_local
    environment:
     - AK_PUBLIC_HOST=${AK_PUBLIC_HOST:-}
     - AK_ORG_DNS=${AK_ORG_DNS:-harbor.local}
     - AK_ORG_NETBIOS=${AK_ORG_NETBIOS:-HARBOR}
     - AK_ORG_HOSTNAME=${AK_ORG_HOSTNAME:-DC01}
     - AK_WEBHOOK=${AK_WEBHOOK:-}
     - AK_SENSOR=${AK_SENSOR:-}
     - AK_INTENT_PATH=${AK_INTENT_PATH:-}
     - AK_PORTS=http:8080=8088,smb:8445=445,ldap:8389=389,rdp:3389=3389
     - AK_LOG_FILE=/data/artexkilla/log/artexkilla.json
     - AK_DATA_DIR=/data/artexkilla
    ports:
     - "8088:8080"
     - "445:8445"
     - "389:8389"
     - "3389:3389"
    image: artexkilla:local
    pull_policy: never
    read_only: true
    tmpfs:
     - /tmp
    cap_drop:
     - ALL
    security_opt:
     - no-new-privileges:true
    mem_limit: 256m
    volumes:
     - ${TPOT_DATA_PATH}/artexkilla:/data/artexkilla
''' % MARK

SVC_RE = re.compile(r"^  ([A-Za-z0-9_.-]+):\s*$")


def blocks(lines, start):
    """service name -> (first, last_exclusive) for the services section starting after line `start`."""
    out, cur = {}, None
    for i in range(start + 1, len(lines)):
        l = lines[i]
        m = SVC_RE.match(l)
        if m or (l and not l.startswith(" ")):
            if cur:
                out[cur[0]] = (cur[1], i)
                cur = None
            if m:
                cur = (m.group(1), i)
    if cur:
        out[cur[0]] = (cur[1], len(lines))
    return out


def patch(text):
    if MARK in text:
        return text
    lines = text.split("\n")
    try:
        nets = lines.index("networks:")
        svcs = lines.index("services:")
    except ValueError:
        raise ValueError("no top-level 'networks:' / 'services:' - not a T-Pot compose file") from None
    b = blocks(lines, svcs)
    if "logstash" not in b:
        raise ValueError("no logstash service - use the standalone docker-compose.yml instead")
    if "dionaea" in b:
        s, e = b["dionaea"]
        for i in range(s, e):
            if re.match(r'^\s*- "445:445"\s*$', lines[i]):
                lines[i] = re.sub(r"- ", "# - ", lines[i], count=1) + "   " + MARK
    if "rdphoneypot" in b:
        s, e = b["rdphoneypot"]
        for i in range(s, e):
            if lines[i].strip():
                lines[i] = OFF + lines[i]
    s, e = b["logstash"]
    vol = next((i for i in range(s, e) if lines[i] == "    volumes:"), None)
    if vol is None:
        raise ValueError("logstash service has no volumes: list")
    last = vol
    while last + 1 < e and lines[last + 1].startswith("     - "):
        last += 1
    lines[last + 1:last + 1] = LOGSTASH_MOUNTS
    # remaining clashes (uncommented port lines in any other service)
    for i, l in enumerate(lines):
        m = re.match(r'^\s*- "(?:[\d.]+:)?(\d+):\d+(?:/tcp)?"', l)
        if m and m.group(1) in PORTS:
            raise ValueError("port %s is still published at line %d: %s" % (m.group(1), i + 1, l.strip()))
    svcs = lines.index("services:")
    lines[svcs + 1:svcs + 1] = [""] + SERVICE.rstrip("\n").split("\n")
    nets = lines.index("networks:")
    lines[nets + 1:nets + 1] = ["  artexkilla_local:"]
    return "\n".join(lines)


if __name__ == "__main__":
    try:
        src = open(sys.argv[1]).read() if len(sys.argv) > 1 else sys.stdin.read()
        sys.stdout.write(patch(src))
    except ValueError as e:
        print("patch_compose: %s" % e, file=sys.stderr)
        sys.exit(1)
