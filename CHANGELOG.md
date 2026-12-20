# Changelog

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
