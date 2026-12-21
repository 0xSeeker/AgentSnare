#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Repository rules CI enforces:
#  - every Python/shell file and Dockerfile carries the SPDX licence header;
#  - the decoy image holds only the decoy package (no tests, tools, keys or captured data);
#  - nothing that must stay private is tracked by git.
#   ci/check_repo.sh [image]      (image defaults to agentsnare:local; the image check is skipped if absent)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${1:-agentsnare:local}
SPDX='SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0'
bad=0
while IFS= read -r f; do
  [[ -e $f ]] || continue          # deleted or moved but not yet committed
  grep -qF "$SPDX" <(head -3 "$f") || { echo "missing SPDX header: $f"; bad=1; }
done < <(git ls-files --cached --others --exclude-standard -- '*.py' '*.sh' '*Dockerfile')

if tracked=$(git ls-files -- '.env' 'data/*' '*.key' '*.pem' '*.crt' 'rdp.lure' '*honeytoken*.json') && [[ -n "$tracked" ]]; then
  echo "private files tracked by git:"; echo "$tracked"; bad=1
fi

if docker image inspect "$IMAGE" >/dev/null 2>&1; then
  extra=$(docker run --rm --entrypoint find "$IMAGE" /opt/agentsnare -type f ! -path '/opt/agentsnare/agentsnare/*.py')
  [[ -z "$extra" ]] || { echo "unexpected files in $IMAGE:"; echo "$extra"; bad=1; }
  grep -qx '__main__.py' <<< "$(docker run --rm --entrypoint ls "$IMAGE" /opt/agentsnare/agentsnare)" \
    || { echo "$IMAGE has no agentsnare package"; bad=1; }
else
  echo "note: image $IMAGE not built, image content check skipped"
fi
[[ $bad == 0 ]] && echo "repository checks passed"
exit $bad
