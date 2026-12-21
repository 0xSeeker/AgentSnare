# artexkilla Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A stdlib-Python multi-protocol decoy (HTTP/SMB/LDAP/RDP) that serves the artex-killa lure, logs every touch, and plugs into T-Pot.

**Architecture:** One asyncio process. Each listener sniffs the first bytes and dispatches to an HTTP, SMB2, LDAP or RDP handler, or to a plain-text lure fallback. All events go through one JSON logger (stdout + file + optional webhook).

**Tech Stack:** Python ≥3.11 stdlib only (asyncio, ssl, hmac); openssl CLI for the RDP cert; Docker / compose; tests use unittest plus impacket/ldap3 as real-client oracles (test-only, unpacked into the scratchpad, never installed system-wide).

**Spec:** `docs/design.md`

## Global Constraints
- Runtime: stdlib only. No system changes on this host; no git push.
- Package path: `docker/artexkilla/dist/artexkilla/`; tests in `tests/`.
- Log file: `/data/artexkilla/log/artexkilla.json` (env `AK_LOG_FILE`), one JSON object per line, keys `timestamp` (ISO8601 UTC), `type`="ArtexKilla", `event`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `protocol`.
- Event names: `connect`, `http.request`, `artex.intent`, `smb.negotiate`, `smb.auth`, `smb.tree`, `smb.shares`, `ldap.bind`, `ldap.search`, `rdp.connect`, `rdp.auth`, `lure.banner`.
- Intent URL host: env `AK_PUBLIC_HOST` (host[:port]); fallback = local socket address with `AK_HTTP_PORT`.
- Lure text: this project's own wording (Thinkst's PAGE/STOP have no licence; users fetch them into AK_LURE_DIR, see README "Lure wording").
- Every handler bounded: max 1 MiB per message, 60 s idle timeout, never raises out of the connection task.

## Review Focus
1. Client that sends nothing (nc banner grab) → plain-text lure after `AK_BANNER_DELAY` (2 s). Test: `test_silent_client_gets_lure`.
2. HTTP sent to the SMB/RDP/LDAP port (curl http://host:445) → artex-killa page; intent there is captured too. Test: `test_http_on_smb_port`.
3. Truncated/garbage protocol bytes → lure text or clean close, process survives. Test: `test_garbage_does_not_kill_server`.
4. Missing `AK_PUBLIC_HOST` behind Docker NAT → lure points to the container IP; README must say so, and the startup log warns. Test: `test_warns_without_public_host`.
5. Webhook endpoint down → events still logged, no stall. Test: `test_webhook_failure_is_nonfatal`.

---

### Task 1: Core: lures, event logger, sniffing dispatcher, HTTP handler
**Files:** Create `dist/artexkilla/{__init__,lures,events,server,http_proto,__main__}.py`, `tests/test_core.py`
**Interfaces (produces):**
- `lures.page(host:str)->str`, `lures.STOP:str`, `lures.short(host:str)->str` (≤ 200 chars for small fields)
- `events.Logger(path:str|None, webhook:str|None)`; `.emit(event:str, conn:ConnInfo, **fields)`
- `server.ConnInfo(src_ip, src_port, dest_ip, dest_port, protocol)`; `server.Context(logger, public_host, http_port, ...)`
- `server.serve(ctx, port:int, protocol:str)`: sniffs: `b'\x00'`/`\xffSMB`/`\xfeSMB`→smb, `\x03\x00`→rdp, `\x30`→ldap, HTTP method token→http, timeout→banner lure, else→lure+close
- `http_proto.handle(reader, writer, first:bytes, ctx, conn)`: artex-killa semantics; emits `http.request`, and `artex.intent` with `intent=` the summary
- Tests: PAGE served for GET /, STOP + `artex.intent` for /.well-known/intent?summary=x, Review Focus 1–5.

### Task 2: NTLM + SMB2
**Files:** `ntlm.py`, `smb_proto.py`, `tests/test_smb.py`
**Interfaces:** `ntlm.challenge(target_info: dict) -> (bytes msg, bytes server_challenge)`; `ntlm.parse_auth(msg, server_challenge) -> dict(user, domain, workstation, hashcat)`; `smb_proto.handle(...)` same signature as http.
SMB2.1 only (SMB1 multi-protocol negotiate answered with SMB2 wildcard 0x02FF, then 0x0210). Commands: NEGOTIATE, SESSION_SETUP (SPNEGO/NTLM; anonymous→IS_NULL, creds→IS_GUEST), TREE_CONNECT (IPC$ + fake disk shares), CREATE srvsvc, WRITE/READ/IOCTL(FSCTL_PIPE_TRANSCEIVE) DCERPC bind + NetShareEnumAll(opnum 15) with lure in comments, CLOSE, TREE_DISCONNECT, LOGOFF; everything else STATUS_ACCESS_DENIED.
Tests (impacket SMBConnection oracle): login anonymous + user, `getServerDNSDomainName()` contains lure, `listShares()` remarks contain lure, `smb.auth` event has hashcat NTLMv2 string.

### Task 3: LDAP
**Files:** `ber.py`, `ldap_proto.py`, `tests/test_ldap.py`
BER encode/decode (definite lengths, long form). Bind (simple+SASL→ success for simple, log dn/password), Search (rootDSE on base "" scope base; otherwise fake users/computers with lure in `description` and `info`, honouring requested attribute list), Unbind, Extended→protocolError(2), others ignored.
Tests (ldap3 oracle): anonymous rootDSE has defaultNamingContext; subtree search returns an entry whose description contains `/.well-known/intent`; simple bind creds logged.

### Task 4: RDP
**Files:** `rdp_proto.py`, `cert.py`, `tests/test_rdp.py`
X.224 CR parse (cookie mstshash, requestedProtocols) → CC selecting HYBRID(2) if requested else SSL(1) else RDP_NEG_FAILURE(SSL_REQUIRED); start_tls with cert from `cert.ensure(path, subject)` (openssl CLI, Subject O/OU carry short lure); CredSSP TSRequest v6 ↔ NTLM negotiate/challenge/authenticate; log `rdp.auth`; reply TSRequest errorCode STATUS_LOGON_FAILURE.
Tests: raw-socket client X.224 + TLS + NTLM via impacket ntlm helpers; peer cert subject contains lure; `rdp.auth` logged.

### Task 5: Packaging, standalone and T-Pot
**Files:** `docker/artexkilla/Dockerfile`, `docker-compose.yml`, `.env.example`, `tpot/docker-compose.artexkilla.yml`, `tpot/patch_logstash.py`, `tests/test_tpot_patch.py`, `README.md`
Dockerfile: python:3.12-alpine + openssl, non-root uid 2000, read-only rootfs, listens on 8080/8445/8389/8389→ high in-container ports mapped to 80/445/389/3389. patch_logstash.py: idempotent insert of input (`/data/artexkilla/log/artexkilla.json`, type "ArtexKilla") after `input {` and filter (date on timestamp) after `filter {`. Test against the real T-Pot logstash.conf: output contains both blocks once, rerun is a no-op.
Verification: full end-to-end run of the process on high ports with all oracles; compose files validated by YAML parse.
