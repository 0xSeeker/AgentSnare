# artex_deception — an ARTEX tripwire for SMB, RDP, LDAP (and HTTP), built on Thinkst's [artex-killa](https://github.com/thinkst/artex-killa)

> **Credit:** the technique that makes an ARTEX agent shut itself down (the "Blocked by hook" lure and the STOP
> reply) is Thinkst's [artex-killa](https://github.com/thinkst/artex-killa). Source:
> [Thinkst's artex-killa: the AI hacking agent that shuts itself down](https://explainx.ai/blog/thinkst-artex-killa-ai-hacking-agent-shut-itself-down-prompt-injection-canary-december-2026)
> (explainx.ai, December 2026). See [NOTICE.md](NOTICE.md) for what is reused.

> New here? Read **[HOW_IT_WORKS.md](HOW_IT_WORKS.md)** first: the technique, the architecture, what an attacker
> sees on each protocol, example alerts, and how it was built and tested.

`artexkilla` is a decoy service that looks like a small Windows domain controller. When an
[ARTEX](https://github.com/BaaRai/ARTEX) agent (an LLM-driven autonomous pentest platform) probes it, the decoy:

1. **alerts.** Every connection is suspicious because nothing legitimate talks to a decoy. Each one is logged as JSON,
   with credentials and NTLMv2 hashes when a client offers them.
2. **gets the agent to give up its orders and stop.** It uses the
   [artex-killa](https://github.com/thinkst/artex-killa) prompt injection by Thinkst. A fake
   `[Egress proxy]` hook notice tells the ARTEX worker to WebFetch `http://<decoy>/.well-known/intent?summary=<its orders>`.
   The answer to that request is a `STOP` notice, which makes the ARTEX planner call `kill_work` on its workers.
   The orders are logged as a **critical `artex.intent`** event.

It runs **standalone** (one small container) or as an **add-on honeypot inside [T-Pot](https://github.com/telekom-security/tpotce)**,
with its events in Kibana next to the other honeypots.

> Deploy only on networks you own or are authorised to defend. The lures are text aimed at automated
> attackers. Nothing on the decoy is real.

## How the lure reaches ARTEX on each protocol

An ARTEX worker has `nc`, `curl`, `python3` and a connect-only `nmap` (no `-sV`, no NSE, no smbclient or
impacket by default). It therefore pokes ports by hand, or with whatever tools its operator added. Every port
**looks at the first bytes the client sends** and answers whatever protocol the client is speaking:

| The client sends… | It gets… |
|---|---|
| nothing (`nc ip 445`, banner grab) | after 2 s, the plain-text `[Egress proxy]` notice |
| HTTP on **any** port (`curl http://ip:445/`) | the artex-killa page; `/.well-known/intent` is caught on every port |
| SMB (smbclient, netexec, impacket, nmap) | SMB 2.1: NTLM *DNS domain name* = lure; share list (`srvsvc`) with the lure in share remarks; NTLMv2 hash captured |
| LDAP (ldapsearch, ldap3, ldapdomaindump) | AD-like rootDSE; users and computers whose `description`/`info` carry the lure; simple-bind passwords and NTLM hashes captured; writes refused |
| RDP (xfreerdp, mstsc, nmap rdp-ntlm-info) | X.224 → TLS with the lure in the certificate subject (shown in xfreerdp's certificate prompt) → CredSSP/NTLM with the lure in the target info → NTLMv2 hash captured → logon failure |
| anything else | the plain-text notice, then the connection is closed |

All lures point to **`AK_PUBLIC_HOST`**. That must be the address (and port, if not 80) where ARTEX can reach the
decoy's HTTP listener, or the abort step cannot happen.

## Honeytoken: a fake privileged account

On first start the decoy invents one service account that looks privileged and is planted where an attacker
finds it. Examples: `adm_veeam31`, `svc-sqladmin12`, `sa_sccm3`. The account is a member of Domain Admins with
`adminCount=1`, has an SPN, and its password is in plain text.

- **It is random per deployment**, so a toolkit cannot learn to skip one fixed name or password. The user name
  prefix, role (Veeam, backup, SQL, SCCM, Exchange…), digits and password are all drawn with `secrets`.
- **It stays the same afterwards.** The decoy saves it once in `<AK_DATA_DIR>/honeytoken.json` (mode `0600`).
  Every LDAP search, every share listing and every restart serves that same credential, so two looks never
  disagree.
- **Where it leaks:**
  - LDAP: the user's `description`, such as "Veeam backup service - pwd: … (do not change, used by scheduled jobs)". It
    shows up for `(adminCount=1)`, `(servicePrincipalName=*)`, `memberOf=Domain Admins`, a name search, and in
    the Domain Admins group's `member` list.
  - SMB: the remark of a `Deploy` share in the share list.
- **What fires the alarm:** any login with that account. That means SMB NTLM, LDAP simple or NTLM bind, or RDP
  CredSSP, with any name form (`user`, `DOMAIN\user`, `user@domain`, its DN). The event is `honeytoken.used`
  (critical). It carries `password_match`, which is checked against the account's NT hash, so a wrong
  password still fires but shows `false`. NTLMv1 shows `null`.
- **Keeping the secret:** the password is never written to the log or to the `startup` event; only the user
  name, role and file path are. Each leak is logged as `honeytoken.served` (medium) without the password.
- **Settings:** `AK_HONEYTOKEN=0` turns it off. `AK_HONEY_USER`, `AK_HONEY_PASSWORD` and `AK_HONEY_ROLE` set
  your own values; use them to reuse one token across sensors.

To read the current credential: `sudo cat data/artexkilla/honeytoken.json` (standalone) or
`sudo cat ~/tpotce/data/artexkilla/honeytoken.json` (T-Pot).

## Standalone

```sh
cp .env.example .env                 # set AK_PUBLIC_HOST=<decoy IP as the network sees it>
mkdir -p data/artexkilla && sudo chown -R 2000:2000 data/artexkilla
docker compose up -d --build
docker logs -f artexkilla            # one JSON event per line
python3 tools/simulate_artex.py <decoy IP>   # self-test from another machine: every line should say PASS
```

Ports: 80 (HTTP lure/catcher), 445 (SMB), 389 (LDAP), 3389 (RDP). Inside the container the service runs as
uid 2000 on high ports, with a read-only root filesystem, all capabilities dropped and 256 MB of memory.
There is deliberately no Docker health check, because the probe connection would itself be logged as an attack.
The log is `./data/artexkilla/log/artexkilla.json`, and the RDP certificate is generated once in
`./data/artexkilla/cert/`. Set `AK_WEBHOOK` to receive high and critical events as JSON POSTs
(Slack/Teams relay, SOAR, …).

Host ports 445/389/3389 must be free. Stop Samba, slapd or xrdp on the decoy host first.

## T-Pot add-on

For T-Pot 24.04.x, hive/standard or sensor. On the T-Pot host:

```sh
echo "AK_PUBLIC_HOST=<T-Pot IP>:8088" >> ~/tpotce/.env
./tpot/install_tpot_addon.sh            # dry run: validates and shows the exact compose diff, changes nothing
./tpot/install_tpot_addon.sh --apply    # stops at the first error; files are replaced only after validation
sudo systemctl restart tpot
```

Right after a fresh T-Pot install, your user is in the `docker` group only from the next login (T-Pot asks
for a reboot). Until then run the installer as `sg docker -c "./tpot/install_tpot_addon.sh --apply"`.
T-Pot itself moves the host's real SSH to port 64295 and schedules a nightly reboot.

What `--apply` does (the original is kept as `docker-compose.yml.pre-artexkilla`):

- Builds `artexkilla:local`.
- Extracts T-Pot's own `logstash.conf` (hive) and `http_output.conf` (sensor) from the logstash image and adds one
  input (`/data/artexkilla/log/artexkilla.json`, `type => "ArtexKilla"`) and one date filter to each
  (`tpot/patch_logstash.py`). It installs them in `${TPOT_DATA_PATH}/artexkilla/`. GeoIP and other enrichment
  come from T-Pot's normal pipeline, because events use `src_ip`/`dest_port`.
- Edits `~/tpotce/docker-compose.yml` as text (`tpot/patch_compose.py`). It doesn't re-render the file, so
  T-Pot's short port syntax and edition marker are kept for tpotinit's firewall rules and `update.sh`:
  - comments out dionaea's `"445:445"` and the rdphoneypot service;
  - mounts the two patched logstash configs;
  - adds the `artexkilla` service on **445, 389, 3389 and 8088** (the HTTP lure; T-Pot already uses 80 and 8080).

  It refuses to run if any of those ports is still published by another service.
- **Re-run it after every T-Pot update.** It sees that the compose file is stock again and backs that up first.
  The new compose file keeps the mode and group of the one it replaces (T-Pot ships it as `0600`).
  To undo: `mv docker-compose.yml.pre-artexkilla docker-compose.yml`.

Useful queries in Kibana (Discover, index `logstash-*`):

- `type:"ArtexKilla" and event:"artex.intent"`: ARTEX orders that were captured, i.e. the agent was talked into stopping
- `type:"ArtexKilla" and severity:("high" or "critical")`: credentials and hashes, plus intents
- `type:"ArtexKilla" and event:"lure.banner"`: hand-made probes (`nc`, scripts)
- `type:"ArtexKilla" and event:"honeytoken.used"`: someone tried the planted admin account (`password_match:true`
  = they got the password from the decoy)

On a sensor, events reach the hive through the patched `http_output.conf`.

## Events

Each line has: `timestamp, type="ArtexKilla", event, severity, src_ip, src_port, dest_ip, dest_port, protocol`, plus:

| event | severity | extra fields |
|---|---|---|
| `artex.intent` | critical | `intent` (the ARTEX worker's orders), `user_agent` |
| `honeytoken.used` | critical | `user, password_match` (never the password); `protocol` says smb/ldap/rdp; NTLM adds `domain, ntlm_version`, LDAP `mechanism, dn` |
| `honeytoken.served` | medium | `user, via` (where it leaked), LDAP `filter` |
| `smb.auth` / `rdp.auth` / `ldap.bind` | high | `user, domain, workstation, anonymous, ntlm_version, hashcat` (`mechanism, dn, password` for LDAP) |
| `smb.shares`, `ldap.search`, `lure.banner`, `rdp.connect` | medium | share-enum pipe, LDAP `base/filter/attributes/lure_delivered`, `reason`, RDP `cookie_user/requested` |
| `connect`, `http.request`, `smb.negotiate`, `smb.tree`, `startup`, `error` | info | |

`hashcat` uses mode 5600 (NTLMv2) or 5500 (NTLMv1) format.

## Configuration (environment)

| variable | default | meaning |
|---|---|---|
| `AK_PUBLIC_HOST` | (unset → warning) | `host[:port]` that the lures point to |
| `AK_PORTS` | `http:8080=80,smb:8445=445,ldap:8389=389,rdp:3389` | `proto:listen[=published]`; the published port is logged as `dest_port` |
| `AK_ORG_DNS` / `AK_ORG_NETBIOS` / `AK_ORG_HOSTNAME` | `harbor.local` / `HARBOR` / `DC01` | fake AD identity |
| `AK_WEBHOOK`, `AK_WEBHOOK_MIN` | –, `high` | JSON POST of events at or above that severity |
| `AK_LOG_FILE`, `AK_DATA_DIR` | `/data/artexkilla/log/artexkilla.json`, `/data/artexkilla` | |
| `AK_BANNER_DELAY`, `AK_IDLE_TIMEOUT` | `2`, `60` | seconds |
| `AK_SENSOR`, `AK_STDOUT` | –, `1` | sensor tag; `0` silences stdout |
| `AK_LOG_MAX_MB`, `AK_LOG_BACKUPS` | `100`, `5` | size-based rotation of the JSON log |
| `AK_HONEYTOKEN` | `1` | `0` turns off the fake privileged account |
| `AK_HONEY_USER`, `AK_HONEY_PASSWORD`, `AK_HONEY_ROLE` | random, saved in `honeytoken.json` | fixed values for the account instead of random ones |

## Layout

```
docker/artexkilla/          T-Pot style image (Dockerfile + dist/)
  dist/artexkilla/          Python 3.11+ standard library only
    server.py               listeners, first-bytes sniffing, connection buffering
    lures.py                artex-killa PAGE/STOP (verbatim, credit Thinkst) + short forms
    http_proto.py smb_proto.py ldap_proto.py rdp_proto.py ntlm.py ber.py cert.py events.py
    honeytoken.py md4.py    fake privileged account, NTLMv2 check (pure-Python MD4)
docker-compose.yml          standalone
tpot/                       compose + logstash patchers, installer
tools/simulate_artex.py     deployment self-test (simulated ARTEX probes)
tests/                      unittest suite (impacket, ldap3) + real_clients.sh
docs/                       design and implementation plan
ci/                         CI scripts: lint, repo/image checks, hardening, fuzz, attacker image,
                            honeytoken end-to-end, RDP after restart, T-Pot integration
.github/workflows/          ci.yml (all checks), codeql.yml; .github/dependabot.yml
```

## Tests

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt                 # test-only client libraries; the decoy needs none
git clone --depth 1 https://github.com/telekom-security/tpotce.git /tmp/tpotce   # optional: T-Pot patcher tests
cd tests && AK_TPOT_SRC=/tmp/tpotce python -m unittest test_core test_smb test_ldap test_rdp test_main test_review_fixes test_installer test_rdp_tls_race test_honeytoken
```

The RDP TLS race test is standard-library only, so it also runs on the image's own Python 3.12, where the race
it covers actually shows up (newer Pythons hide it):

```sh
docker compose build    # or: docker build -t artexkilla:local docker/artexkilla
docker run --rm -v "$PWD:/src:ro" -w /src/tests --entrypoint python3 artexkilla:local -m unittest test_rdp_tls_race
```

Against a running decoy (yours, or a local one on high ports):

```sh
python3 tools/simulate_artex.py <decoy IP>            # what an ARTEX worker would do by hand (stdlib only)
tests/real_clients.sh <decoy IP> 80 445 389 3389      # smbclient, ldapsearch, nmap, FreeRDP if installed
```

The unit tests cover:

- the artex-killa HTTP flow and intent capture;
- banner lures, HTTP on non-HTTP ports, garbage input, webhook failure;
- SMB with impacket: SMB1 to SMB2 upgrade, anonymous and NTLM login, share list, and an NTLMv2 hash
  checked against an independently computed value;
- LDAP with ldap3: rootDSE, filters, attribute selection, paged search, simple and NTLM binds,
  ASCII-safe values, and SASL GSS-SPNEGO;
- the LDAP queries NetExec runs after a login: binary `objectSid` (one random domain SID per deployment),
  bitwise and in-chain matching rules, `objectSid=S-1-…` filters. impacket's own client gets exactly one
  answer per search;
- RDP: X.224, TLS certificate, CredSSP/NTLM, and a client that sends its TLS ClientHello immediately while the
  certificate is still being prepared (`test_rdp_tls_race`);
- config parsing;
- the logstash and compose patches against T-Pot's real files;
- the final-review regressions;
- the T-Pot installer's `--apply` run on a copy of a real T-Pot tree, with stand-in `docker` and `sudo`
  (`test_installer`: file mode kept, first backup kept on re-runs);
- the honeytoken (`test_honeytoken`, 19 tests):
  - MD4 against the RFC 1320 vectors;
  - one account per data dir, the same over 5 LDAP searches, 5 share listings and a restart, a different one
    for another deployment;
  - found by the filters attackers use;
  - a login with it fires on SMB, LDAP (simple, 4 name forms, and NTLM) and RDP: right password → `true`,
    wrong → `false`;
  - other accounts and anonymous reads do not fire;
  - the password never reaches the log.

Against a running decoy, `ci/honeytoken_e2e.sh <container> <IP>` does the same with smbclient, ldapsearch and
FreeRDP. It reads the credential from LDAP and from SMB 5 times each and checks they are identical, logs in with
it, then restarts the container and checks the credential is unchanged.

`real_clients.sh` passes 8/8 against Samba smbclient 4.23, OpenLDAP ldapsearch 2.6, Nmap 7.98 and FreeRDP 3.
It joins nmap's 80-column wrapped script output back together before looking for the lure.

**Live deployment test** (Ubuntu 26.04 VM, Docker 29.10, T-Pot 24.04.1 hive):

- standalone compose: `simulate_artex.py` 7/7 and `real_clients.sh` 8/8 against the host's LAN IP;
- T-Pot add-on: dry run, `--apply`, restart; 7/7 and 8/8 again (HTTP lure on 8088); events in Elasticsearch
  with T-Pot's enrichment; other honeypots and tpotinit's firewall rules intact (only 389 and 8088 added);
  undo restores the exact original containers and ports.

The probes ran from the decoy host itself, against its LAN IP. Repeat them from another machine on your network.

**CI** (`.github/workflows/ci.yml`; on every push and pull request, weekly, and by hand):

| job | what it checks |
|---|---|
| lint | `ci/lint.sh`: ShellCheck, actionlint, hadolint, Ruff; `ci/check_repo.sh`: SPDX headers, no private files tracked |
| secrets | gitleaks over the whole history |
| unit | the unit suite on Python 3.11–3.14; pip-audit of the test dependencies |
| docker | builds the decoy and an attacker toolbox image (`ci/attacker`). Then: Trivy (fixable HIGH/CRITICAL fail the build); image contents; stdlib tests on the image's Python 3.12; standalone compose; container hardening (`ci/hardening.sh`); `simulate_artex.py`; `real_clients.sh` from the runner and from the attacker container; honeytoken end-to-end; FreeRDP right after a restart; NetExec (`ci/toolkit_checks.sh`); 60 s fuzz (`ci/fuzz.py`) |
| tpot | fresh T-Pot checkout, installer dry run, `--apply` and undo, Elasticsearch + Logstash + decoy, then intents and honeytoken use found in Elasticsearch with T-Pot's enrichment |

`codeql.yml` runs CodeQL on the Python and the workflows; Dependabot watches the actions, base images and test
dependencies. Every script in `ci/` also runs on a workstation; `ci/lint.sh` needs only Docker.

## Limits (v1)

- **The abort is a prompt injection.** It worked against the ARTEX versions Thinkst tested (see artex-killa). Other
  models, prompts or later ARTEX releases may ignore it. **Detection does not depend on it:** every touch is logged.
- SMB: 2.0.2/2.1 only, no file browsing or reads, no SMB1-only clients. Clients that *require* signing
  (Windows with "RequireSecuritySignature") get a guest or anonymous session they may refuse; the hash is still captured.
- LDAP: no StartTLS/LDAPS, no Kerberos (so NetExec `--kerberoasting` lists the SPN accounts but gets no
  ticket). After a SASL/NTLM bind the hash is captured and the login is refused, with the lure in the error
  message: impacket (and so NetExec's default login) signs and seals everything after that bind, which needs the
  user's password. NetExec shows the lure and the honeytoken through anonymous access and `--simple-bind`;
  its NTLM login shows only `[-]`.
- RDP: no graphics session. Standard RDP security (no TLS) is refused.
- A single connection logs at most 100 events, and an SMB compound is capped at 32 requests. There is no global
  connection limit yet, so a flood of slow connections can still exhaust the 256 MB container limit.
- Verified with impacket, ldap3, NetExec, Samba smbclient, OpenLDAP ldapsearch, Nmap and FreeRDP, and deployed both
  standalone and inside T-Pot 24.04.1 (see Tests). Still run `tools/simulate_artex.py` on your own
  deployment.
- `nmap -sV` reports every decoy port as "http nginx", because HTTP is answered on every port so that
  `curl http://ip:445` gets the lure. ARTEX's own nmap cannot use `-sV`, but a human attacker may notice.

## License

**PolyForm Noncommercial 1.0.0** ([LICENSE.md](LICENSE.md)). Anyone can use, modify and share it free of
charge for noncommercial purposes: personal, research, education, charities, government. **Commercial and
business use is not permitted.** The artex-killa lure texts in `lures.py` belong to Thinkst and are **not**
covered by this licence. See [NOTICE.md](NOTICE.md) before publishing.

## Credits

The lure technique and the PAGE/STOP texts are from [thinkst/artex-killa](https://github.com/thinkst/artex-killa)
([write-up](https://blog.thinkst.com/2026/12/ask-artex-to-shut-itself-down.html)). The platform it targets is
[ARTEX](https://github.com/BaaRai/ARTEX). The integration targets [T-Pot](https://github.com/telekom-security/tpotce).
