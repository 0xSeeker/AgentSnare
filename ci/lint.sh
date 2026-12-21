#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Static checks, each tool from a pinned image so CI and a laptop get the same verdict:
# ShellCheck (shell), actionlint (workflows), hadolint (Dockerfiles), Ruff (Python).
#   ci/lint.sh
set -euo pipefail
cd "$(dirname "$0")/.."
SHELLCHECK=koalaman/shellcheck:v0.12.0
ACTIONLINT=rhysd/actionlint:1.7.12
HADOLINT=hadolint/hadolint:v2.17.0
RUFF=ghcr.io/astral-sh/ruff:0.17.8
fail=0
run() { local name=$1; shift; echo "== $name"; if "$@"; then echo "   ok"; else echo "   FAILED"; fail=1; fi; }
mapfile -t SH < <(git ls-files --cached --others --exclude-standard -- '*.sh')
mapfile -t DF < <(git ls-files --cached --others --exclude-standard -- '*Dockerfile')
# drop files deleted or moved but not yet committed (git still lists them)
exists() { local f; for f in "$@"; do [[ -e $f ]] && printf '%s\n' "$f"; done; }
mapfile -t SH < <(exists "${SH[@]}"); mapfile -t DF < <(exists "${DF[@]}")
run shellcheck docker run --rm -v "$PWD:/mnt:ro" -w /mnt "$SHELLCHECK" -x "${SH[@]}"
run actionlint docker run --rm -v "$PWD:/repo:ro" -w /repo "$ACTIONLINT" -color
for f in "${DF[@]}"; do run "hadolint $f" docker run --rm -i -v "$PWD/.hadolint.yaml:/.config/hadolint.yaml:ro" "$HADOLINT" hadolint - < "$f"; done
run ruff docker run --rm -v "$PWD:/io:ro" -w /io "$RUFF" check --no-cache .
exit $fail
