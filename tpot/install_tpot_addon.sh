#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Add artexkilla to an existing T-Pot (24.04.x hive/standard or sensor) install.
#
#   ./tpot/install_tpot_addon.sh [--apply] [~/tpotce]
#
# Without --apply it only checks and prints the plan. With --apply it stops at the first error and only
# replaces a file after the new version has been generated and validated; originals are kept as
# *.pre-artexkilla. Re-run after every T-Pot update (it detects the fresh stock file and re-backs it up).
set -euo pipefail
APPLY=0
[[ "${1:-}" == "--apply" ]] && { APPLY=1; shift; }
TPOT="${1:-$HOME/tpotce}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
MARK="# ArtexKilla (artex_deception)"
die() { echo "ERROR: $*" >&2; exit 1; }

[[ -f "$TPOT/docker-compose.yml" && -f "$TPOT/.env" ]] || die "no T-Pot at $TPOT"
getenv() { grep -E "^$1=" "$TPOT/.env" | tail -1 | cut -d= -f2- || true; }
DATA=$(getenv TPOT_DATA_PATH); DATA=${DATA:-./data}
[[ "$DATA" = /* ]] || DATA="$TPOT/${DATA#./}"
REPO=$(getenv TPOT_REPO); VER=$(getenv TPOT_VERSION)
[[ -n "$REPO" && -n "$VER" ]] || die "TPOT_REPO / TPOT_VERSION missing in $TPOT/.env"
PUB=$(getenv AK_PUBLIC_HOST)
[[ "$PUB" =~ :[0-9]+$ ]] || echo "WARNING: set AK_PUBLIC_HOST=<this host IP>:8088 in $TPOT/.env (now: '${PUB}')"
command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null || die "docker compose v2 not found"

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
# Always generate and validate the compose file first, even in a dry run
python3 "$HERE/tpot/patch_compose.py" "$TPOT/docker-compose.yml" > "$TMP/docker-compose.yml"
[[ -s "$TMP/docker-compose.yml" ]] || die "patched compose file is empty"
docker compose --project-directory "$TPOT" --env-file "$TPOT/.env" -f "$TMP/docker-compose.yml" config -q \
  || die "patched compose file does not validate"
echo "compose patch OK:"; diff -u "$TPOT/docker-compose.yml" "$TMP/docker-compose.yml" | head -80 || true

if [[ $APPLY == 0 ]]; then
  cat <<PLAN
Dry run - nothing changed. --apply would:
  1. docker build -t artexkilla:local $HERE/docker/artexkilla
  2. sudo mkdir $DATA/artexkilla/{log,cert}; extract logstash.conf + http_output.conf from $REPO/logstash:$VER,
     patch them, install them in $DATA/artexkilla/ (owner 2000:2000)
  3. back up $TPOT/docker-compose.yml (if not already patched) and replace it with the version shown above
Then: sudo systemctl restart tpot
PLAN
  exit 0
fi

docker build -t artexkilla:local "$HERE/docker/artexkilla"
sudo mkdir -p "$DATA/artexkilla/log" "$DATA/artexkilla/cert"
for f in logstash.conf http_output.conf; do
  docker run --rm --entrypoint cat "$REPO/logstash:$VER" "/etc/logstash/$f" > "$TMP/$f.stock"
  [[ -s "$TMP/$f.stock" ]] || die "could not extract $f from $REPO/logstash:$VER"
  python3 "$HERE/tpot/patch_logstash.py" "$TMP/$f.stock" > "$TMP/$f"
  grep -q 'artexkilla/log/artexkilla.json' "$TMP/$f" || die "patching $f failed"
  sudo install -o 2000 -g 2000 -m 0644 "$TMP/$f" "$DATA/artexkilla/$f"
done
sudo chown -R 2000:2000 "$DATA/artexkilla"
if ! grep -qF "$MARK" "$TPOT/docker-compose.yml"; then
  cp "$TPOT/docker-compose.yml" "$TPOT/docker-compose.yml.pre-artexkilla"
fi
cp "$TMP/docker-compose.yml" "$TPOT/docker-compose.yml.artexkilla-new"
# the new file takes over the mode and group of the one it replaces (T-Pot ships it as 0600)
chmod --reference="$TPOT/docker-compose.yml" "$TPOT/docker-compose.yml.artexkilla-new"
chgrp --reference="$TPOT/docker-compose.yml" "$TPOT/docker-compose.yml.artexkilla-new" 2>/dev/null || true
mv "$TPOT/docker-compose.yml.artexkilla-new" "$TPOT/docker-compose.yml"
echo "Done. Now: sudo systemctl restart tpot"
echo "Undo:     mv $TPOT/docker-compose.yml.pre-artexkilla $TPOT/docker-compose.yml && sudo systemctl restart tpot"
