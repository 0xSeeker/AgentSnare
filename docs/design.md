# artex_deception — design (2026-12-19)

## Intent
A decoy ("tripwire") container that sits on a network, detects an ARTEX
(LLM-driven autonomous pentest platform) agent probing SMB, RDP or LDAP, and
uses the artex-killa prompt-injection technique (thinkst/artex-killa) to make
ARTEX reveal its orders and abort its own task. Runs standalone, or as an add-on
honeypot inside T-Pot (telekom-security/tpotce) with alerts in Kibana.

## Facts the design rests on
- artex-killa is an LLM prompt injection: a fake "Blocked by hook" notice
  makes the worker WebFetch `http://<host>/.well-known/intent?summary=<orders>`,
  and the STOP reply makes the planner `kill_work` all workers. The orders always
  come back over HTTP; other protocols can only *deliver* the lure.
- ARTEX workers (BaaRai/ARTEX Dockerfile.worker) have no smbclient/impacket/
  ldapsearch; their `nmap` is a SOCKS connect-scan wrapper with no -sV/NSE.
  They have nc, curl, python3, perl. So probes are mostly hand-made: nc banner
  grabs, curl on odd ports, small socket scripts — plus real clients if an
  operator adds them.
- T-Pot honeypots log JSON under `/data/<name>/log/`; Logstash (config baked in
  image at /etc/logstash/logstash.conf) tails them. In T-Pot standard, dionaea
  owns 445, rdphoneypot owns 3389, snare owns 80.

## Goals
- One Python 3 (stdlib only) service, `artexkilla`, listening on HTTP (80),
  SMB (445), LDAP (389), RDP (3389).
- Each port sniffs the first client bytes:
  - real protocol → minimal valid server dialogue with the lure embedded in
    fields clients print;
  - HTTP on any port → artex-killa HTTP behaviour (lure page / stop + capture);
  - silence (banner grab) or garbage → plain-text lure.
- Every connection is an alert (it's a decoy): JSON line to stdout and
  `/data/artexkilla/log/artexkilla.json`, optional webhook. Captured ARTEX
  orders are a distinct high-severity `artex.intent` event.
- Capture credentials seen (SMB/RDP NTLMv2 hashes in hashcat format, LDAP simple
  binds, RDP mstshash cookie).
- Standalone `docker compose up`; T-Pot add-on via targeted compose edit + patched
  Logstash config + Kibana-friendly field names (src_ip, dest_port, type).

## Lure placement per protocol
- SMB2 (dialect 2.1): NTLM CHALLENGE AV pairs (DNS domain/tree name → shown by
  netexec/nmap/impacket), share list via srvsvc NetShareEnumAll with the lure in
  share comments (smbclient -L, netexec --shares, impacket `shares`).
- LDAP v3: anonymous/simple bind accepted; rootDSE realistic; any other search
  returns fake AD users/computers whose `description`/`info` carry the lure
  (attackers routinely read descriptions).
- RDP: X.224 Connection Confirm → TLS (self-signed cert whose Subject carries a
  short lure, printed by xfreerdp's certificate prompt) → CredSSP/NTLM with lure
  in the CHALLENGE target info (nmap rdp-ntlm-info style), capture AUTHENTICATE,
  then logon failure.
  The TLS context is built before the Connection Confirm is sent and start_tls()
  follows the write with no yielding await, so a ClientHello sent right after the
  confirm is never left in the plain-text stream buffer (hang on Python 3.12).

- Honeytoken (added after 0.1.0): one random privileged service account per deployment, saved in the data dir
  so the same credential is served on every request and restart. It leaks via an LDAP description and an SMB
  share remark. Any logon with it (SMB/LDAP/RDP) is `honeytoken.used`; NTLMv2 is verified against its NT hash.
  The password is never logged.

## Non-goals (v1)
SMB file browsing / reads, Kerberos, LDAPS/StartTLS, real RDP graphics,
SMB3 signing/encryption.

## Anti-goals
- Must not be usable as a real service or leak anything real.
- Must not crash on hostile input (every handler wrapped; size limits).
- No modification of the user's system or upstream repos; nothing pushed.

## Approaches considered
1. **Single stdlib-Python multi-protocol service (chosen):** small image, full
   control of where the lure appears, easy to audit.
2. Reuse T-Pot honeypots (dionaea SMB, rdphoneypot, honeypots LDAP) and patch
   lure text into them: heavy, three codebases, lure placement limited.
3. Impacket-based servers: easier SMB, but big dependency and less control
   of exact fields; still no RDP/LDAP server.

## T-Pot add-on
`tpot/install_tpot_addon.sh` (dry run by default) uses `tpot/patch_compose.py` to edit T-Pot's compose file as
text (it is not re-rendered, so tpotinit and update.sh keep working). It comments out dionaea 445 and
rdphoneypot, adds artexkilla (HTTP lure on 8088), and mounts the patched logstash.conf and http_output.conf
(hive and sensor) produced by `tpot/patch_logstash.py` from the stock files in the logstash image.
The replaced compose file keeps the original's mode and group.

## Calls left to the builder (mine)
Lure wording for short fields; fake org names; ports configurable by env.
