# Contributing

- The decoy (`docker/agentsnare/dist/agentsnare/`) must stay **standard-library only** and run on Python 3.11+.
- Every change comes with a test in `tests/` that fails without it. Run the suite before opening a PR:

  ```sh
  python3 -m venv .venv && . .venv/bin/activate
  pip install -r requirements-dev.txt
  git clone --depth 1 https://github.com/telekom-security/tpotce.git /tmp/tpotce   # optional
  cd tests && AK_TPOT_SRC=/tmp/tpotce python -m unittest test_core test_smb test_ldap test_rdp test_main test_review_fixes test_installer test_rdp_tls_race test_honeytoken test_codeql_gate test_lures test_thinkst_tools
  ```

  Also run the standard-library tests on the image's Python 3.12 (asyncio behaves differently there):

  ```sh
  docker run --rm -v "$PWD:/src:ro" -w /src/tests --entrypoint python3 agentsnare:local \
    -m unittest test_core test_main test_rdp_tls_race
  ```

- Lint and repository checks (only Docker needed): `ci/lint.sh` (ShellCheck, actionlint, hadolint, Ruff) and
  `ci/check_repo.sh`. Every new source file starts with an `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`
  line.
- Code security (only Docker needed): `ci/security.sh` (insecure Python, workflows, Dockerfiles). Accept a finding only with
  `# noqa: Sxxx - reason` on its line, and one of CodeQL only with `# codeql[rule] - reason` on the line above. GitHub actions are pinned to a commit; Dependabot updates them.
- Against a running decoy: `ci/honeytoken_e2e.sh <container> <IP>` and `ci/fuzz.py <IP>`.
- Hostile input must never crash the process or make it block: keep reads bounded and handlers wrapped.
- Never commit `.env`, `data/`, `honeytoken.json`, captured hashes, certificates or keys.
- Never commit Thinkst's lure texts (`page.txt`/`stop.txt` fetched with `tools/fetch_thinkst_lures.py`) or
  paraphrase them closely. `python3 ci/check_no_thinkst_text.py` fails on any run of 8+ words from them; tests
  assert on `lures.page()`/`lures.stop()`/`lures.KILL_MARKER`, never on fixed lure wording.
- By contributing you agree that your contribution is licensed under the project licence
  (PolyForm Noncommercial 1.0.0, see `LICENSE.md`).
