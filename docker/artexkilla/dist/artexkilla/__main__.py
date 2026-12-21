# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Entry point: python3 -m artexkilla. Configuration comes from AK_* environment variables (see README)."""
import asyncio, os, sys

from . import __version__, events, honeytoken, lures, server

DEFAULT_PORTS = "http:8080=80,smb:8445=445,ldap:8389=389,rdp:3389"


def parse_ports(spec):
    """'proto:listen[=public],...' -> [(proto, listen, public)]."""
    out = []
    for item in filter(None, (x.strip() for x in spec.split(","))):
        proto, _, ports = item.partition(":")
        if proto not in server.HANDLERS:
            raise ValueError("unknown protocol %r (use http, smb, ldap, rdp)" % proto)
        listen, _, public = ports.partition("=")
        out.append((proto, int(listen), int(public or listen)))
    return out


def from_env(env):
    dns = env.get("AK_ORG_DNS", "harbor.local")
    org = {"netbios_domain": env.get("AK_ORG_NETBIOS", dns.split(".")[0].upper())[:15],
           "dns_domain": dns, "hostname": env.get("AK_ORG_HOSTNAME", "DC01")[:15],
           "base_dn": ",".join("DC=" + p for p in dns.split("."))}
    logger = events.Logger(env.get("AK_LOG_FILE", "/data/artexkilla/log/artexkilla.json"),
                           webhook=env.get("AK_WEBHOOK") or None, webhook_min=env.get("AK_WEBHOOK_MIN", "high"),
                           sensor=env.get("AK_SENSOR") or None, stdout=env.get("AK_STDOUT", "1") != "0",
                           max_bytes=int(float(env.get("AK_LOG_MAX_MB", "100")) * (1 << 20)),
                           backups=int(env.get("AK_LOG_BACKUPS", "5")))
    ports = parse_ports(env.get("AK_PORTS", DEFAULT_PORTS))
    http_public = next((pub for proto, _l, pub in ports if proto == "http"), 80)
    ctx = server.Context(logger=logger, public_host=env.get("AK_PUBLIC_HOST") or None,
                         http_port=int(env.get("AK_HTTP_PORT", http_public)),
                         banner_delay=float(env.get("AK_BANNER_DELAY", "2")),
                         idle_timeout=float(env.get("AK_IDLE_TIMEOUT", "60")),
                         data_dir=env.get("AK_DATA_DIR", "/data/artexkilla"), org=org)
    ctx.honeytoken = honeytoken.load_or_create(ctx.data_dir, env)
    lures.load_dir(env.get("AK_LURE_DIR") or os.path.join(ctx.data_dir, "lures"))
    lures.set_intent_path(env.get("AK_INTENT_PATH", ""), ctx.data_dir)
    return ctx, ports, logger


def log_startup(ctx, ports, logger):
    tok = ctx.honeytoken
    ht = None
    if tok:                                   # the account name only: the password stays in honeytoken.json
        ht = {"user": tok.user, "domain": ctx.org["netbios_domain"], "role": tok.role,
              "file": os.path.join(ctx.data_dir, honeytoken.FILE)}
    lst = lures.status()
    warnings = list(server.check_config(ctx) or []) + lst["problems"]
    if "builtin" in (lst["page"], lst["stop"]):
        warnings.append("using this project's own lure wording (untested against ARTEX) for %s; for Thinkst's "
                        "tested wording run tools/fetch_thinkst_lures.py --out %s (see README, Lure wording)"
                        % (" and ".join(k for k in ("page", "stop") if lst[k] == "builtin"), lst["dir"]))
    logger.emit("startup", version=__version__, listeners=["%s:%d->%d" % p for p in ports],
                public_host=ctx.public_host, honeytoken=ht, lures=lst, warnings=warnings or None)


async def run(env):
    ctx, ports, logger = from_env(env)
    host = env.get("AK_LISTEN", "0.0.0.0")
    servers = [await server.start(ctx, host, listen, proto, public) for proto, listen, public in ports]
    log_startup(ctx, ports, logger)
    await asyncio.gather(*(s.serve_forever() for s in servers))


def main():
    try:
        asyncio.run(run(os.environ))
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as e:
        print("artexkilla: %s" % e, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
