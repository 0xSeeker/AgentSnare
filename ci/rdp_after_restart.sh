#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Restarts the decoy and connects with FreeRDP right away, several times: the moment the RDP TLS race
# (fixed in rdp_proto.py, see tests/test_rdp_tls_race.py) used to make FreeRDP hang without the lure.
#   ci/rdp_after_restart.sh <container> <host IP> [rdp port] [rounds]
set -euo pipefail
C=${1:?decoy container}; H=${2:?host IP}; RDP=${3:-3389}; ROUNDS=${4:-3}
fails=0
for r in $(seq 1 "$ROUNDS"); do
  # Wait for the startup event of THIS run: docker logs keeps the old runs' lines, so an old startup line
  # would end the wait before the restarted decoy listens (the client then hits a dropped connection).
  since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
  docker restart "$C" >/dev/null
  ready=0
  for _ in $(seq 1 60); do
    grep -q '"event": "startup"' <<< "$(docker logs --since "$since" "$C" 2>&1)" && { ready=1; break; }
    sleep 0.25
  done
  [[ $ready == 1 ]] || { echo "FAIL  round $r: no startup event within 15 s of the restart"; fails=$((fails+2)); continue; }
  for n in 1 2; do
    out=$(docker run --rm artex-attacker:ci bash -c \
      "echo N | timeout 30 xvfb-run -a xfreerdp3 /v:$H:$RDP /u:selftest /p:selftest /d:HARBOR 2>&1" || true)
    if grep -q -- '?summary=' <<< "$out"; then echo "PASS  round $r connection $n: certificate lure"
    else echo "FAIL  round $r connection $n: no certificate lure"; grep -iE 'ERRCONNECT|error' <<< "$out" | head -3; fails=$((fails+1)); fi
  done
done
exit $fails
