# Changelog

## Unreleased

Found by deploying standalone and inside T-Pot 24.04.1 and attacking both over the LAN IP.

### Fixed

- RDP: the TLS context is now ready before the X.224 Connection Confirm is sent, and `start_tls()` follows
  the write directly. On Python 3.12 (the image's Python) a ClientHello sent right after the confirm could land
  in the plain-text stream buffer; the handshake then hung and FreeRDP never saw the certificate lure
  (about 3 in 4 connections right after a start).
- T-Pot installer: `--apply` keeps the mode and group of `docker-compose.yml` (it became `0664` instead of
  T-Pot's `0600`).
- Raw-TCP banner: the intent URL now comes right after "Blocked by hook: ", followed by the [Egress proxy]
  WebFetch instruction. nmap's banner script keeps only 63 characters at verbosity 0 (nmap 7.94's default, as
  in CI), which cut the URL off at `/.well`; it now fits for any host up to 20 characters (every IPv4
  address, with a port of up to 4 digits).
- CI: `actions/checkout@v6` and `actions/setup-python@v6` (Node 24; the v4/v5 releases ran on deprecated Node 20).
- `tests/real_clients.sh`: joins nmap's wrapped script output before looking for the lure, so the check no
  longer depends on where the IP length makes nmap break the line.
- LDAP: a SearchRequest with fewer than 7 fields is now rejected as malformed (it raised `IndexError`; found by
  the fuzzer).
- LDAP, found by running NetExec:
  - impacket re-sent a search when its read ended before SearchResultDone, then took the second answer for the
    next query. NetExec crashed, or flagged a non-admin login as `Pwn3d!`. Each search answer is now one write.
  - Objects now carry a binary `objectSid` (one random domain SID per deployment, stable across restarts) and a
    `distinguishedName` attribute.
  - The bitwise AND/OR and in-chain matching rules are implemented; unknown rules match nothing instead of
    everything.
  - `objectSid=S-1-…` filters and `objectCategory=user` work.
- Image: `apk upgrade` at build time (Trivy found fixable HIGH issues in busybox and sqlite).

### Added

- `tests/test_rdp_tls_race.py` (standard library only, runs on the image's Python too) and
  `tests/test_installer.py` (installer `--apply` on a copy of a T-Pot tree with stand-in docker/sudo); both in CI.
- **Honeytoken**: a random fake privileged service account per deployment (Domain Admins, `adminCount=1`, SPN).
  It is saved in `<AK_DATA_DIR>/honeytoken.json` (0600), so the same credential is served on every request and
  after restarts. Its password leaks in the LDAP user description and in an SMB `Deploy` share remark.
  - Any login with it, over SMB, LDAP or RDP, logs `honeytoken.used` (critical). `password_match` is checked
    with NTLMv2 against its NT hash (pure-Python MD4, `md4.py`).
  - Each leak logs `honeytoken.served` (medium).
  - The password is never logged.
  - `AK_HONEYTOKEN`, `AK_HONEY_USER`, `AK_HONEY_PASSWORD`, `AK_HONEY_ROLE`.
  - `tests/test_honeytoken.py` (19 tests) and `ci/honeytoken_e2e.sh`.
- CI:
  - lint (ShellCheck, actionlint, hadolint, Ruff) and SPDX/private-file/image-content checks;
  - gitleaks, Trivy, pip-audit, CodeQL, Dependabot;
  - Python 3.14 in the matrix; a weekly run;
  - container hardening check;
  - real clients from a separate attacker container (nmap, smbclient, ldap-utils, FreeRDP 3, impacket, NetExec);
  - FreeRDP right after a restart;
  - honeytoken end-to-end;
  - a 60 s fuzz run;
  - a T-Pot integration job (fresh tpotce checkout, installer apply/undo, events in Elasticsearch).
- SPDX headers on every source file; `ruff.toml`, `.hadolint.yaml`.
- Docs: live deployment results, the `docker` group / `sg docker` note after a fresh T-Pot install.

## 0.1.0 - 2026-12-20

First release.

- Multi-protocol decoy (`artexkilla`, Python standard library only): HTTP, SMB 2.1, LDAPv3 and RDP
  (X.224/TLS/CredSSP) on any port, routed by the client's first bytes.
- artex-killa lure (Thinkst) delivered in raw banners, HTTP, SMB NTLM target info and share remarks, LDAP
  descriptions and bind errors, the RDP certificate and NTLM target info; `/.well-known/intent` caught on
  every port.
- Credential capture: NTLMv1/v2 in hashcat format (SMB, LDAP, RDP), LDAP simple binds, RDP cookie users.
- JSON events (T-Pot field names), size rotation, per-connection cap, bounded webhook.
- Standalone docker compose; T-Pot 24.04 add-on (text-patched compose, patched logstash.conf and
  http_output.conf) with a dry-run installer.
- Tests with real client libraries (impacket, ldap3) plus `tests/real_clients.sh` (smbclient, ldapsearch,
  nmap, FreeRDP) and `tools/simulate_artex.py`.
