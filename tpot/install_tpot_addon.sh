#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Add agentsnare to an existing T-Pot (24.04.x hive/standard or sensor) install.
#
#   ./tpot/install_tpot_addon.sh [--apply] [~/tpotce]
#
# Without --apply it only checks and prints the plan. With --apply it stops at the first error and only
# replaces a file after the new version has been generated and validated; originals are kept as
# *.pre-agentsnare. Re-run after every T-Pot update (it detects the fresh stock file and re-backs it up).
set -euo pipefail
APPLY=0
[[ "${1:-}" == "--apply" ]] && { APPLY=1; shift; }
TPOT="${1:-$HOME/tpotce}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
MARK="# AgentSnare (agentsnare)"
LEGACY=artexkilla LEGACY_MARK="# ArtexKilla (artex_deception)"   # the add-on's name before the rename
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
  1. docker build -t agentsnare:local $HERE/docker/agentsnare
  2. sudo mkdir $DATA/agentsnare/{log,cert}; extract logstash.conf + http_output.conf from $REPO/logstash:$VER,
     patch them, install them in $DATA/agentsnare/ (owner 2000:2000)
  3. back up $TPOT/docker-compose.yml (if not already patched) and replace it with the version shown above
  Upgrading from the old name ($LEGACY): the old container is removed (its ports go to agentsnare),
  $DATA/$LEGACY moves to $DATA/agentsnare (same honeytoken, certificate, lures), and its backup is kept.
Then: sudo systemctl restart tpot
PLAN
  exit 0
fi

docker build -t agentsnare:local "$HERE/docker/agentsnare"
# Upgrade from the pre-rename add-on: free its ports and keep its data (honeytoken, certificate, lures)
if grep -qx "$LEGACY" < <(docker ps -a --format '{{.Names}}'); then
  echo "removing the old $LEGACY container (agentsnare takes over its ports)"
  docker rm -f "$LEGACY" >/dev/null
fi
if [[ -d "$DATA/$LEGACY" ]]; then
  if [[ -e "$DATA/agentsnare" ]]; then
    echo "WARNING: both $DATA/$LEGACY and $DATA/agentsnare exist: using $DATA/agentsnare, $DATA/$LEGACY left as it is"
  else
    sudo mv "$DATA/$LEGACY" "$DATA/agentsnare"
    echo "moved $DATA/$LEGACY to $DATA/agentsnare (same honeytoken, certificate and lures)"
  fi
fi
sudo mkdir -p "$DATA/agentsnare/log" "$DATA/agentsnare/cert"
for f in logstash.conf http_output.conf; do
  docker run --rm --entrypoint cat "$REPO/logstash:$VER" "/etc/logstash/$f" > "$TMP/$f.stock"
  [[ -s "$TMP/$f.stock" ]] || die "could not extract $f from $REPO/logstash:$VER"
  python3 "$HERE/tpot/patch_logstash.py" "$TMP/$f.stock" > "$TMP/$f"
  grep -q 'agentsnare/log/agentsnare.json' "$TMP/$f" || die "patching $f failed"
  sudo install -o 2000 -g 2000 -m 0644 "$TMP/$f" "$DATA/agentsnare/$f"
done
sudo chown -R 2000:2000 "$DATA/agentsnare"
if grep -qF "$LEGACY_MARK" "$TPOT/docker-compose.yml"; then
  # patched by the old add-on: its backup is the stock file
  if [[ -f "$TPOT/docker-compose.yml.pre-$LEGACY" && ! -e "$TPOT/docker-compose.yml.pre-agentsnare" ]]; then
    mv "$TPOT/docker-compose.yml.pre-$LEGACY" "$TPOT/docker-compose.yml.pre-agentsnare"
  fi
elif ! grep -qF "$MARK" "$TPOT/docker-compose.yml"; then
  cp "$TPOT/docker-compose.yml" "$TPOT/docker-compose.yml.pre-agentsnare"
fi
cp "$TMP/docker-compose.yml" "$TPOT/docker-compose.yml.agentsnare-new"
# the new file takes over the mode and group of the one it replaces (T-Pot ships it as 0600)
chmod --reference="$TPOT/docker-compose.yml" "$TPOT/docker-compose.yml.agentsnare-new"
chgrp --reference="$TPOT/docker-compose.yml" "$TPOT/docker-compose.yml.agentsnare-new" 2>/dev/null || true
mv "$TPOT/docker-compose.yml.agentsnare-new" "$TPOT/docker-compose.yml"
echo "Done. Now: sudo systemctl restart tpot"
echo "Undo:     mv $TPOT/docker-compose.yml.pre-agentsnare $TPOT/docker-compose.yml && sudo systemctl restart tpot"
