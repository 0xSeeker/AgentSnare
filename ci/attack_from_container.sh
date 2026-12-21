#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Runs the real-client checks from a separate "attacker" container (ci/attacker) against the decoy at the
# host's own LAN address, so traffic goes through Docker's published ports like a remote attacker's would,
# with nmap 7.94 and FreeRDP 3 from Ubuntu 24.04. A missing client is a failure (AK_REQUIRE_ALL=1).
#   ci/attack_from_container.sh <host IP> [http smb ldap rdp]      (build first: docker build -t artex-attacker:ci ci/attacker)
set -euo pipefail
cd "$(dirname "$0")/.."
H=${1:?host IP reachable from containers, not 127.0.0.1}
shift
[[ "$H" != 127.* && "$H" != localhost ]] || { echo "use the host's LAN IP: 127.0.0.1 inside a container is the container"; exit 2; }
docker run --rm -e AK_REQUIRE_ALL=1 -v "$PWD:/src:ro" -w /src artex-attacker:ci tests/real_clients.sh "$H" "$@"
