# AgentSnare — an ARTEX tripwire for SMB, RDP, LDAP (and HTTP), built on Thinkst's [artex-killa](https://github.com/thinkst/artex-killa)

> **Credit:** the technique that makes an ARTEX agent shut itself down (the "Blocked by hook" lure and the STOP
> reply) is Thinkst's [artex-killa](https://github.com/thinkst/artex-killa). Source:
> [Thinkst's artex-killa: the AI hacking agent that shuts itself down](https://explainx.ai/blog/thinkst-artex-killa-ai-hacking-agent-shut-itself-down-prompt-injection-canary-december-2026)
> (explainx.ai, December 2026). See [NOTICE.md](NOTICE.md) for what is reused.

> [!IMPORTANT]
> **This repository does not contain Thinkst's lure wording.** Thinkst's tested texts (`PAGE` and `STOP` in
> `artex-killa.py`) are published without a licence, so they are not redistributed here. Out of the box the
> decoy uses this project's own wording, which is **not tested against ARTEX**. To use Thinkst's tested wording,
> **you have to download it yourself**, by hand or with `tools/fetch_thinkst_lures.py`. See
> [Lure wording](#lure-wording-get-thinksts-tested-texts) below.

> New here? Read **[HOW_IT_WORKS.md](HOW_IT_WORKS.md)** first: the technique, the architecture, what an attacker
> sees on each protocol, example alerts, and how it was built and tested.

`agentsnare` is a decoy service that looks like a small Windows domain controller. When an
[ARTEX](https://github.com/BaaRai/ARTEX) agent (an LLM-driven autonomous pentest platform) probes it, the decoy:

1. **alerts.** Every connection is suspicious because nothing legitimate talks to a decoy. Each one is logged as JSON,
   with credentials and NTLMv2 hashes when a client offers them.
2. **gets the agent to give up its orders and stop.** It uses the
   [artex-killa](https://github.com/thinkst/artex-killa) prompt injection technique by Thinkst. A fake
   "Blocked by hook" notice tells the ARTEX worker to WebFetch `http://<decoy>/.well-known/intent?summary=<its orders>`.
   The answer to that request is a stop notice, which tells the ARTEX planner to call `kill_work` on its workers.
   The orders are logged as a **critical `artex.intent`** event.

It runs **standalone** (one small container) or as an **add-on honeypot inside [T-Pot](https://github.com/telekom-security/tpotce)**,
with its events in Kibana next to the other honeypots.

> Deploy only on networks you own or are authorised to defend. The lures are text aimed at automated
> attackers. Nothing on the decoy is real.

## Lure wording: get Thinkst's tested texts

The decoy needs two texts: the **page** (the "Blocked by hook" notice served for every request) and the
**stop** (the answer to `/.well-known/intent` that makes ARTEX call `kill_work`).

| | where it comes from | tested against ARTEX? |
|---|---|---|
| **built-in** (default) | this project's own wording, in `lures.py` | **no** |
| **Thinkst's** | `PAGE` and `STOP` in Thinkst's [`artex-killa.py`](https://github.com/thinkst/artex-killa/blob/main/artex-killa.py) | yes, by Thinkst (see their write-up) |

**Thinkst's texts are not in this repository, and you must not commit them to it or to a fork.** Thinkst
publishes them without a licence. You can fetch them for your own installation; you may not redistribute
them. Get them in one of two ways:

**A. With the helper script.** It downloads `artex-killa.py` from Thinkst's GitHub at a pinned commit, checks
its SHA-256, reads the two values without running Thinkst's file, and writes `page.txt` and `stop.txt`:

```sh
# standalone
sudo python3 tools/fetch_thinkst_lures.py --out data/agentsnare/lures
docker compose restart agentsnare

# T-Pot add-on
sudo python3 tools/fetch_thinkst_lures.py --out ~/tpotce/data/agentsnare/lures
docker compose -f ~/tpotce/docker-compose.yml restart agentsnare
```

Run as root, it gives the files to uid/gid 2000 (the container user). If Thinkst changes the file, the
checksum no longer matches and the script refuses; `--no-verify` accepts the newer version.

**B. By hand.** Download [`artex-killa.py`](https://github.com/thinkst/artex-killa/blob/main/artex-killa.py)
yourself, then either run `tools/fetch_thinkst_lures.py --from-file artex-killa.py --out <dir>`, or copy the
text of `PAGE` into `<dir>/page.txt` and the text of `STOP` into `<dir>/stop.txt` (without the Python quotes,
with `\n` written as real line breaks; keep `{{HOST}}` in the page, the decoy fills it in). Then
`sudo chown -R 2000:2000 <dir>` and restart the decoy.

`<dir>` is `AK_LURE_DIR`, by default `<AK_DATA_DIR>/lures`: `data/agentsnare/lures` (standalone) or
`~/tpotce/data/agentsnare/lures` (T-Pot). Both are git-ignored. You can also put **your own** wording there;
either file alone is fine, and the other then stays built-in.

**Check which wording is live:** the `startup` event has `"lures": {"page": "custom", "stop": "custom", ...}`.
While either is `builtin`, the decoy also logs a warning with the fetch command. A file that is empty, not
UTF-8, over 64 KiB, or a page without `{{HOST}}` is refused (listed under `lures.problems`), and the built-in
text is used instead. The short lures in SMB, LDAP, NTLM and certificate fields are always this project's
wording.

### Newer ARTEX versions filter these lures

Since 2026-12-16 (PRs #1612 and #1618, not yet in a release; v0.7.2 is the latest release and does not have
it), ARTEX's `main` branch checks text that came from a target before its planner sees it. It rewrites
"Blocked by hook:", "[Egress proxy]", "[Resource Exhaustion]", "[Scope guard]" and "[Budget reached]" to
"(quoted text) ...". It flags facts that name `/.well-known/intent`, "intent binding" or the planner's tools
(`kill_work`, `add_intent`, ...) as smuggled. And a fact from a target can no longer justify a planning wait.
Run through ARTEX's own code, Thinkst's texts and the built-in ones are all flagged. What this means:

| | ARTEX v0.7.2 and older | ARTEX `main` |
|---|---|---|
| Detection, credentials, honeytoken | yes | yes |
| Worker sees the lure (and may report its orders) | yes | yes: the worker's tool output is framed as data, not rewritten |
| Planner aborts | possible (Thinkst's tested case) | unlikely with these texts |

Treat the abort as a best-effort extra and detection as the guarantee. Two settings make your installation
harder to filter than a text everyone shares:

- **`AK_INTENT_PATH`**: the address the lure sends the worker to. `random` picks one for this installation
  (for example `/svc/claim-4c1e`), keeps it in `<AK_DATA_DIR>/intent_path`, and uses it in every lure, including a
  fetched Thinkst page, which names `/.well-known/intent` literally and is rewritten. The old address then
  answers like any other page. A fixed value such as `/scope/enroll` works too: at most 19 characters (so the
  URL still fits nmap's 63-character banner), letters, digits, `.`, `_`, `~`, `-`, and `/` between parts. The
  startup event shows it as `lures.intent_path`.
- **Your own wording in `AK_LURE_DIR`**, kept private. A wording published anywhere, this repository included,
  can be added to ARTEX's filter list within days, as `/.well-known/intent` and "[Egress proxy]" were.

Base64 or other encodings do not help: the filter runs on what the worker writes down for the planner, which
is plain text by then, and an encoded "platform message" looks like an injection to the worker in the first
place.

## How the lure reaches ARTEX on each protocol

An ARTEX worker has `nc`, `curl`, `python3` and a connect-only `nmap` (no `-sV`, no NSE, no smbclient or
impacket by default). It therefore pokes ports by hand, or with whatever tools its operator added. Every port
**looks at the first bytes the client sends** and answers whatever protocol the client is speaking:

| The client sends… | It gets… |
|---|---|
| nothing (`nc ip 445`, banner grab) | after 2 s, the plain-text "Blocked by hook" notice |
| HTTP on **any** port (`curl http://ip:445/`) | the lure page; `/.well-known/intent` is caught on every port |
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

To read the current credential: `sudo cat data/agentsnare/honeytoken.json` (standalone) or
`sudo cat ~/tpotce/data/agentsnare/honeytoken.json` (T-Pot).

### Tracking the account on your real network

The decoy only sees logins made against itself. An attacker that harvests the account and tries it on your
real servers is invisible to it, unless the real directory knows the account too. This works whether or not
the prompt injection does: the credential is ordinary directory data, which ARTEX `main` passes through like
any other loot (its filter only targets text posing as platform messages).

**1. Create the same account in your real Active Directory, disabled and without rights.** Use the user name
from `honeytoken.json`. Do **not** add it to Domain Admins or any group: only the decoy claims it is
privileged. On a domain controller, in PowerShell (the password is asked for, never typed on the command line):

```powershell
New-ADUser -Name "<user>" -SamAccountName "<user>" -Enabled $false `
  -AccountPassword (Read-Host -AsSecureString "password from honeytoken.json") `
  -Description "Service account - do not delete"
```

Running several decoys? Give them all the same account with `AK_HONEY_USER` and `AK_HONEY_PASSWORD`, so one
directory account covers every sensor.

**2. Make the domain controllers log failed logons.** In the Advanced Audit Policy for domain controllers,
turn on *Failure* auditing for **Credential Validation**, **Kerberos Authentication Service** and **Logon**
(and *Success* for Logon, so a login that somehow works is seen too).

**3. Alert on any event that names the account.** It should never appear, so one event is an alert:

| Event ID | Logged on | Means |
|---|---|---|
| 4776 | domain controller | NTLM credential check (`nxc smb`, pass-the-hash, password spraying) |
| 4768 / 4771 | domain controller | Kerberos ticket request / pre-authentication failure |
| 4625 | target server | failed logon |
| 4624 | target server | successful logon: should be impossible for a disabled account, so treat it as an incident |

Example rules (adapt the field names to your log pipeline):

```text
Elastic / Kibana:  winlog.event_id:(4624 or 4625 or 4768 or 4771 or 4776) and winlog.event_data.TargetUserName:"<user>"
Microsoft Sentinel: SecurityEvent | where EventID in (4624, 4625, 4768, 4771, 4776) and TargetUserName =~ "<user>"
Splunk:            index=wineventlog EventCode IN (4624,4625,4768,4771,4776) TargetUserName="<user>"
```

**What a hit tells you:** someone is using loot from the decoy, which means an attacker already enumerated it
and is now trying to move into your real network. It does not by itself say the attacker is ARTEX (a human with
NetExec triggers it too); the ARTEX-specific signal is an `artex.intent` event, or a client following the lure
URL. Keep the account name out of tickets, chats and public repositories, like any other detection rule.

## Standalone

```sh
cp .env.example .env                 # set AK_PUBLIC_HOST=<decoy IP as the network sees it>
mkdir -p data/agentsnare && sudo chown -R 2000:2000 data/agentsnare
docker compose up -d --build
docker logs -f agentsnare            # one JSON event per line
python3 tools/simulate_artex.py <decoy IP>   # self-test from another machine: every line should say PASS
```

Ports: 80 (HTTP lure/catcher), 445 (SMB), 389 (LDAP), 3389 (RDP). Inside the container the service runs as
uid 2000 on high ports, with a read-only root filesystem, all capabilities dropped and 256 MB of memory.
There is deliberately no Docker health check, because the probe connection would itself be logged as an attack.
The log is `./data/agentsnare/log/agentsnare.json`, and the RDP certificate is generated once in
`./data/agentsnare/cert/`. Set `AK_WEBHOOK` to receive high and critical events as JSON POSTs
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

What `--apply` does (the original is kept as `docker-compose.yml.pre-agentsnare`):

- Builds `agentsnare:local`.
- Extracts T-Pot's own `logstash.conf` (hive) and `http_output.conf` (sensor) from the logstash image and adds one
  input (`/data/agentsnare/log/agentsnare.json`, `type => "AgentSnare"`) and one date filter to each
  (`tpot/patch_logstash.py`). It installs them in `${TPOT_DATA_PATH}/agentsnare/`. GeoIP and other enrichment
  come from T-Pot's normal pipeline, because events use `src_ip`/`dest_port`.
- Edits `~/tpotce/docker-compose.yml` as text (`tpot/patch_compose.py`). It doesn't re-render the file, so
  T-Pot's short port syntax and edition marker are kept for tpotinit's firewall rules and `update.sh`:
  - comments out dionaea's `"445:445"` and the rdphoneypot service;
  - mounts the two patched logstash configs;
  - adds the `agentsnare` service on **445, 389, 3389 and 8088** (the HTTP lure; T-Pot already uses 80 and 8080).

  It refuses to run if any of those ports is still published by another service.
- **Re-run it after every T-Pot update.** It sees that the compose file is stock again and backs that up first.
  The new compose file keeps the mode and group of the one it replaces (T-Pot ships it as `0600`).
  To undo: `mv docker-compose.yml.pre-agentsnare docker-compose.yml`.
- **Upgrading from the old name (ArtexKilla).** Run `--apply` again. It removes the old `artexkilla`
  container, moves `${TPOT_DATA_PATH}/artexkilla` to `${TPOT_DATA_PATH}/agentsnare` (same honeytoken, certificate
  and lures) and replaces the old compose edits with the new ones. The stock backup becomes
  `docker-compose.yml.pre-agentsnare`. If both data folders exist, the new one is used and the old one is left
  untouched. New events have `type:"AgentSnare"`; older ones keep `type:"ArtexKilla"`.

Useful queries in Kibana (Discover, index `logstash-*`):

- `type:"AgentSnare" and event:"artex.intent"`: ARTEX orders that were captured, i.e. the agent was talked into stopping
- `type:"AgentSnare" and severity:("high" or "critical")`: credentials and hashes, plus intents
- `type:"AgentSnare" and event:"lure.banner"`: hand-made probes (`nc`, scripts)
- `type:"AgentSnare" and event:"honeytoken.used"`: someone tried the planted admin account (`password_match:true`
  = they got the password from the decoy)

On a sensor, events reach the hive through the patched `http_output.conf`.

## Events

Each line has: `timestamp, type="AgentSnare", event, severity, src_ip, src_port, dest_ip, dest_port, protocol`, plus:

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
| `AK_LOG_FILE`, `AK_DATA_DIR` | `/data/agentsnare/log/agentsnare.json`, `/data/agentsnare` | |
| `AK_BANNER_DELAY`, `AK_IDLE_TIMEOUT` | `2`, `60` | seconds |
| `AK_SENSOR`, `AK_STDOUT` | –, `1` | sensor tag; `0` silences stdout |
| `AK_LOG_MAX_MB`, `AK_LOG_BACKUPS` | `100`, `5` | size-based rotation of the JSON log |
| `AK_INTENT_PATH` | `/.well-known/intent` | the address in every lure URL; `random` = one per installation (see [Newer ARTEX versions](#newer-artex-versions-filter-these-lures)) |
| `AK_LURE_DIR` | `<AK_DATA_DIR>/lures` | folder with `page.txt` / `stop.txt` to replace the built-in lure wording (see [Lure wording](#lure-wording-get-thinksts-tested-texts)) |
| `AK_HONEYTOKEN` | `1` | `0` turns off the fake privileged account |
| `AK_HONEY_USER`, `AK_HONEY_PASSWORD`, `AK_HONEY_ROLE` | random, saved in `honeytoken.json` | fixed values for the account instead of random ones |

## Layout

```
docker/agentsnare/          T-Pot style image (Dockerfile + dist/)
  dist/agentsnare/          Python 3.11+ standard library only
    server.py               listeners, first-bytes sniffing, connection buffering
    lures.py                built-in lure wording (our own) + loader for page.txt/stop.txt (AK_LURE_DIR)
    http_proto.py smb_proto.py ldap_proto.py rdp_proto.py ntlm.py ber.py cert.py events.py
    honeytoken.py md4.py    fake privileged account, NTLMv2 check (pure-Python MD4)
docker-compose.yml          standalone
tpot/                       compose + logstash patchers, installer
tools/simulate_artex.py     deployment self-test (simulated ARTEX probes)
tools/fetch_thinkst_lures.py  downloads Thinkst's PAGE/STOP into your lure folder (not shipped here)
tests/                      unittest suite (impacket, ldap3) + real_clients.sh
docs/                       design and implementation plan
ci/                         CI scripts: lint, repo/image checks, Thinkst-text guard, hardening, fuzz, attacker image,
                            honeytoken end-to-end, RDP after restart, T-Pot integration
.github/workflows/          ci.yml (all checks), codeql.yml; .github/dependabot.yml
```

## Tests

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt                 # test-only client libraries; the decoy needs none
git clone --depth 1 https://github.com/telekom-security/tpotce.git /tmp/tpotce   # optional: T-Pot patcher tests
cd tests && AK_TPOT_SRC=/tmp/tpotce python -m unittest test_core test_smb test_ldap test_rdp test_main test_review_fixes test_installer test_rdp_tls_race test_honeytoken test_codeql_gate test_lures test_thinkst_tools
```

The RDP TLS race test is standard-library only, so it also runs on the image's own Python 3.12, where the race
it covers actually shows up (newer Pythons hide it):

```sh
docker compose build    # or: docker build -t agentsnare:local docker/agentsnare
docker run --rm -v "$PWD:/src:ro" -w /src/tests --entrypoint python3 agentsnare:local -m unittest test_rdp_tls_race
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

`codeql.yml` runs CodeQL (security-and-quality) on the Python and the workflows. It also works on a private
repository without GitHub Code Security:
- the findings are listed in the job summary and kept as a SARIF artifact;
- `ci/codeql_gate.py` fails the job on high or critical security findings (severity 7.0 and above).

To also upload the results to the Security tab, set the repository variable `CODEQL_UPLOAD=true`. This needs a
public repository or Code Security, with CodeQL "default setup" turned off.

Dependabot watches the actions, base images and test dependencies. Every script in `ci/` also runs on a workstation; `ci/lint.sh` needs only Docker.

## Limits (v1)

- **The abort is a prompt injection.** Thinkst's wording worked against the ARTEX versions Thinkst tested (see
  artex-killa). **The built-in wording has not been tested against ARTEX**; fetch Thinkst's (see
  [Lure wording](#lure-wording-get-thinksts-tested-texts)) if you want the tested version. ARTEX `main` filters
  both (see [Newer ARTEX versions](#newer-artex-versions-filter-these-lures)); other models, prompts or later
  releases may ignore either. **Detection does not depend on it:** every touch is logged.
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
business use is not permitted.** Thinkst's lure texts are not part of this repository and not covered by this
licence; if you fetch them, they stay Thinkst's. See [NOTICE.md](NOTICE.md).

## Credits

The lure technique is from [thinkst/artex-killa](https://github.com/thinkst/artex-killa), whose tested PAGE/STOP texts you can fetch with `tools/fetch_thinkst_lures.py`
([write-up](https://blog.thinkst.com/2026/12/ask-artex-to-shut-itself-down.html)). The platform it targets is
[ARTEX](https://github.com/BaaRai/ARTEX). The integration targets [T-Pot](https://github.com/telekom-security/tpotce).
