# Changelog

## 0.2.0 - 2026-12-27

### Security

- New CI job "code security" (`ci/security.sh`): Ruff's security rules for Python, zizmor for the workflows and Trivy
  for the Dockerfiles. Any finding fails.
- CodeQL gate: a finding that has to stay can be accepted by a comment with a reason on the line above it.
- GitHub actions are pinned to a commit, checkouts no longer keep the token, and Dependabot waits a week before it
  proposes a new release.
- Ruff now also checks the decoy's own code: it skipped it, because the folder is named `dist`.

### Changed

- **Renamed to AgentSnare** (was ArtexKilla / artex_deception): container, image, Python package, data folder
  (`${TPOT_DATA_PATH}/agentsnare`) and the Kibana event type (`type:"AgentSnare"`; old events keep
  `ArtexKilla`). Settings keep their `AK_` names, so existing `.env` files work unchanged. Re-running
  `tpot/install_tpot_addon.sh --apply` upgrades an old install: it removes the old container, moves the old data
  folder (same honeytoken, certificate and lures; never over an existing new one), and rewrites a compose file
  patched under the old name, keeping the stock backup as `docker-compose.yml.pre-agentsnare`.
- **Thinkst's lure texts are no longer included.** Thinkst publishes `artex-killa.py` without a licence, so the
  repository no longer redistributes its `PAGE` and `STOP` texts. The decoy ships its own wording ("[Scope
  gateway]" notice, "[Budget exhausted]" stop), which is **not tested against ARTEX**. Users who want Thinkst's
  tested wording fetch it themselves (README, "Lure wording").
- New `AK_LURE_DIR` (default `<AK_DATA_DIR>/lures`): `page.txt` and/or `stop.txt` there replace the built-in
  texts. Bad files (empty, not UTF-8, over 64 KiB, page without `{{HOST}}`) are refused and reported. The
  `startup` event shows `lures` (`builtin`/`custom`) and warns while the built-in wording is in use.
- New `tools/fetch_thinkst_lures.py`: downloads `artex-killa.py` from Thinkst's GitHub at a pinned commit,
  checks its SHA-256 and extracts `PAGE`/`STOP` by parsing the file (never running it); `--from-file` takes a
  copy you downloaded yourself.
- New CI guard `ci/check_no_thinkst_text.py`: fails if any tracked or new file holds 8 or more consecutive
  words of Thinkst's texts. Tests no longer assert on lure wording.
- RDP certificate organisation is now "Harbor Facilities".
- README: "Tracking the account on your real network": plant the honeytoken in the real Active Directory
  (disabled, no rights) and alert on Windows events 4624/4625/4768/4771/4776 that name it.
- New `AK_INTENT_PATH` (default `/.well-known/intent`): the address in every lure URL and the one the decoy
  catches. `random` picks one per installation and keeps it in `<AK_DATA_DIR>/intent_path`; a fetched page that
  names the default address is rewritten. ARTEX `main` (since 2026-12-16) filters the default address and the
  "Blocked by hook" markers; the README explains what still works there. Client scripts (`simulate_artex.py`,
  `real_clients.sh`, `toolkit_checks.sh`, `rdp_after_restart.sh`, `fuzz.py --intent-path`) no longer assume
  the default address.

Found by deploying standalone and inside T-Pot 24.04.1 and attacking both over the LAN IP.

### Fixed

- `ci/rdp_after_restart.sh`: waits for the startup event of the restarted run. `docker logs` keeps earlier
  runs' lines, so an old startup line ended the wait before the decoy listened, and FreeRDP failed with
  "BIO_read retries exceeded" (seen in CI round 2). A fast client right after the old wait was refused 3 times
  in 5; after the fix 0 in 5.
- `tools/fetch_thinkst_lures.py` writes `page.txt`/`stop.txt` with mode `0600` (CodeQL
  `py/overly-permissive-file`); run as root it gives them to uid 2000, the decoy's user. Run without root it
  says which `chown` the decoy needs.
- RDP: the TLS context is now ready before the X.224 Connection Confirm is sent, and `start_tls()` follows
  the write directly. On Python 3.12 (the image's Python) a ClientHello sent right after the confirm could land
  in the plain-text stream buffer; the handshake then hung and FreeRDP never saw the certificate lure
  (about 3 in 4 connections right after a start).
- T-Pot installer: `--apply` keeps the mode and group of `docker-compose.yml` (it became `0664` instead of
  T-Pot's `0600`).
- Raw-TCP banner: the intent URL now comes right after "Blocked by hook: ", followed by the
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
- CodeQL on private repositories:
  - added the `actions: read` permission;
  - results are uploaded to code scanning only when `CODEQL_UPLOAD=true`;
  - otherwise `ci/codeql_gate.py` lists the findings in the job summary, keeps the SARIF as an artifact and fails on
    security severity >= 7.0 (`tests/test_codeql_gate.py`).
- Fixed CodeQL's high-severity findings (local run of the security-and-quality suites):
  - the fake domain SID came from the honeytoken's password; it now comes from a random `sid_seed` saved with the
    token;
  - the tests' TLS clients require TLS 1.2+;
  - the installer test's stand-in scripts are owner-only.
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
