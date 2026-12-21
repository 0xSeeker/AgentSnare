#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Restarts the decoy and connects with FreeRDP right away, several times: the moment the RDP TLS race
# (fixed in rdp_proto.py, see tests/test_rdp_tls_race.py) used to make FreeRDP hang without the lure.
#   ci/rdp_after_restart.sh <container> <host IP> [rdp port] [rounds]
set -euo pipefail
C=${1:?decoy container}; H=${2:?host IP}; RDP=${3:-3389}; ROUNDS=${4:-3}
fails=0
for r in $(seq 1 "$ROUNDS"); do
  docker restart "$C" >/dev/null
  for _ in $(seq 1 20); do grep -q '"event": "startup"' <<< "$(docker logs --tail 5 "$C" 2>&1)" && break; sleep 0.5; done
  for n in 1 2; do
    out=$(docker run --rm artex-attacker:ci bash -c \
      "echo N | timeout 30 xvfb-run -a xfreerdp3 /v:$H:$RDP /u:selftest /p:selftest /d:HARBOR 2>&1" || true)
    if grep -q '/.well-known/intent' <<< "$out"; then echo "PASS  round $r connection $n: certificate lure"
    else echo "FAIL  round $r connection $n: no certificate lure"; grep -iE 'ERRCONNECT|error' <<< "$out" | head -3; fails=$((fails+1)); fi
  done
done
exit $fails
