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

### Added

- `tests/test_rdp_tls_race.py` (standard library only, runs on the image's Python too) and
  `tests/test_installer.py` (installer `--apply` on a copy of a T-Pot tree with stand-in docker/sudo); both in CI.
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
