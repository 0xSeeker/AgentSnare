#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Security checks of the code itself, each tool from a pinned image. Any finding fails.
#   Ruff "S" rules (Bandit)  insecure Python: shell injection, unsafe XML or pickle, weak hashes, temp files, ...
#   zizmor                   GitHub workflows: injection, unpinned actions, too many rights, a GitHub token left behind
#   Trivy config             Dockerfiles: root user, secrets in the build, ... (HIGH and CRITICAL)
# It does not look at honeytokens: those are made at the first start and leak on purpose.
# CodeQL (codeql.yml), gitleaks, pip-audit and the image scan (ci.yml) cover the rest.
#   ci/security.sh
set -euo pipefail
cd "$(dirname "$0")/.."
RUFF=ghcr.io/astral-sh/ruff:0.17.8
ZIZMOR=ghcr.io/zizmorcore/zizmor:1.33.1
TRIVY=aquasec/trivy:0.77.0
# Not checked: asserts (S101), listening on all interfaces (S104, a decoy has to), and the rules that flag every
# subprocess call even without a shell (S603, S607). A shell is still flagged (S602, S604, S605).
# One accepted line gets "# noqa: Sxxx" and the reason; tests have their own exceptions in ruff.toml.
# Accepted Dockerfile findings are in .trivyignore.yaml.
SKIP=S101,S104,S603,S607
fail=0
run() { local name=$1; shift; echo "== $name"; if "$@"; then echo "   ok"; else echo "   FAILED"; fail=1; fi; }
run "ruff (security rules)" docker run --rm -v "$PWD:/io:ro" -w /io "$RUFF" check --no-cache --select S --ignore "$SKIP" .
run zizmor docker run --rm -v "$PWD:/repo:ro" "$ZIZMOR" --offline /repo
run "trivy config" docker run --rm -v "$PWD:/repo:ro" -v trivy-cache:/root/.cache "$TRIVY" config --quiet --severity HIGH,CRITICAL --exit-code 1 \
  --ignorefile /repo/.trivyignore.yaml /repo
exit $fail
