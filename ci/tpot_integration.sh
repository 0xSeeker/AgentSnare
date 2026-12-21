#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# T-Pot add-on, end to end, on a fresh tpotce checkout:
#   1. install the add-on for real (dry run, then --apply) on T-Pot's stock STANDARD compose file;
#   2. start only Elasticsearch, Logstash and artexkilla from the patched file (no tpotinit, so the host
#      firewall is never touched), after preparing the folders and elk_environment tpotinit would create;
#   3. attack the decoy and wait until its events are in Elasticsearch, enriched by T-Pot's pipeline;
#   4. stop it, then check the undo gives back the stock compose file.
# Needs docker, sudo and about 6 GB of RAM. Its containers use T-Pot's fixed names (elasticsearch, logstash,
# artexkilla), so it cannot run next to a live T-Pot on the same host.
#   ci/tpot_integration.sh <tpotce checkout> <host IP>
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
TP="$(cd "${1:?tpotce checkout}" && pwd)"; H=${2:?host IP the decoy is reached on}
SENSOR="ci-tpot-$$"
ES=http://127.0.0.1:64298
DC=(docker compose -p akci --project-directory "$TP" --env-file "$TP/.env" -f "$TP/docker-compose.yml")
step() { echo; echo "== $*"; }
die() { echo "FAIL  $*"; exit 1; }
waitfor() { local what=$1 secs=$2; shift 2; for _ in $(seq 1 "$secs"); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done; die "$what (after ${secs}s)"; }
es_count() { curl -s "$ES/logstash-*/_count" -H 'Content-Type: application/json' -d "$1" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("count", 0))'; }
cleanup() { "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

step "fresh T-Pot STANDARD config"
[[ -f "$TP/compose/standard.yml" && -f "$TP/env.example" ]] || die "$TP is not a tpotce checkout"
cp "$TP/compose/standard.yml" "$TP/docker-compose.yml"
cp "$TP/env.example" "$TP/.env"
printf '\nAK_PUBLIC_HOST=%s:8088\nAK_SENSOR=%s\n' "$H" "$SENSOR" >> "$TP/.env"
cp "$TP/docker-compose.yml" "$TP/docker-compose.stock.yml"

step "add-on installer: dry run, then --apply"
"$REPO/tpot/install_tpot_addon.sh" "$TP" > /dev/null
"$REPO/tpot/install_tpot_addon.sh" --apply "$TP"
cmp -s "$TP/docker-compose.yml.pre-artexkilla" "$TP/docker-compose.stock.yml" || die "backup is not the stock file"
grep -qx artexkilla <<< "$("${DC[@]}" config --services)" || die "artexkilla service missing from patched compose"

step "prepare what tpotinit would (folders, elk_environment)"
D="$TP/data"
sudo mkdir -p "$D/elk/data" "$D/elk/log" "$D/elk/listbot" "$D/tpot/etc/compose"
printf 'MY_EXTIP=%s\nMY_INTIP=%s\nMY_HOSTNAME=%s\n' "$H" "$H" "$(hostname)" | sudo tee "$D/tpot/etc/compose/elk_environment" >/dev/null
sudo chmod -R 770 "$D/elk"; sudo chown -R 2000:2000 "$D/elk"

step "start elasticsearch, logstash, artexkilla"
"${DC[@]}" up -d --no-deps elasticsearch logstash artexkilla
waitfor "elasticsearch healthy" 300 bash -c "curl -sf '$ES/_cluster/health?wait_for_status=yellow&timeout=1s'"
waitfor "logstash pipelines running" 300 bash -c "docker logs logstash 2>&1 | grep -q 'Pipelines running'"
grep -qF 'Pipeline started {"pipeline.id"=>"logstash"}' <<< "$(docker logs logstash 2>&1)" || die "hive pipeline did not start"
"$REPO/ci/hardening.sh" artexkilla

step "attack the decoy at $H"
python3 "$REPO/tools/simulate_artex.py" --http 8088 "$H"

step "events reach Elasticsearch"
Q_INTENT='{"query":{"bool":{"filter":[{"term":{"type.keyword":"ArtexKilla"}},{"term":{"sensor.keyword":"'"$SENSOR"'"}},{"term":{"event.keyword":"artex.intent"}}]}}}'
Q_ANY='{"query":{"bool":{"filter":[{"term":{"type.keyword":"ArtexKilla"}},{"term":{"sensor.keyword":"'"$SENSOR"'"}}]}}}'
waitfor "artex.intent event in Elasticsearch" 180 bash -c "[[ \$(curl -s '$ES/logstash-*/_count' -H 'Content-Type: application/json' -d '$Q_INTENT' | python3 -c 'import sys,json; print(json.load(sys.stdin).get(\"count\",0))') -gt 0 ]]"
echo "ArtexKilla events: $(es_count "$Q_ANY"), artex.intent: $(es_count "$Q_INTENT")"
doc=$(curl -s "$ES/logstash-*/_search" -H 'Content-Type: application/json' -d "${Q_INTENT%\}}"',"size":1}')
python3 - "$doc" "$(hostname)" <<'PY'
import json, sys
src = json.loads(sys.argv[1])["hits"]["hits"][0]["_source"]
need = {"type": "ArtexKilla", "event": "artex.intent", "severity": "critical", "t-pot_hostname": sys.argv[2]}
bad = {k: src.get(k) for k, v in need.items() if src.get(k) != v}
for k in ("src_ip", "dest_port", "intent", "@timestamp"):
    if not src.get(k):
        bad[k] = None
if bad:
    sys.exit("FAIL  intent document is missing or has wrong fields: %s" % bad)
print("ok    intent document has T-Pot enrichment (t-pot_hostname=%s) and intent=%r" % (src["t-pot_hostname"], src["intent"]))
PY

step "honeytoken: leak, logon with it, find honeytoken.used in Elasticsearch"
"$REPO/ci/honeytoken_e2e.sh" artexkilla "$H"
Q_HT='{"query":{"bool":{"filter":[{"term":{"sensor.keyword":"'"$SENSOR"'"}},{"term":{"event.keyword":"honeytoken.used"}},{"term":{"password_match":true}}]}}}'
waitfor "honeytoken.used (password_match=true) in Elasticsearch" 180 bash -c "[[ \$(curl -s '$ES/logstash-*/_count' -H 'Content-Type: application/json' -d '$Q_HT' | python3 -c 'import sys,json; print(json.load(sys.stdin).get(\"count\",0))') -gt 0 ]]"
echo "ok    honeytoken.used with password_match=true: $(es_count "$Q_HT") in Elasticsearch"

step "stop, then undo"
cleanup
mv "$TP/docker-compose.yml.pre-artexkilla" "$TP/docker-compose.yml"
cmp -s "$TP/docker-compose.yml" "$TP/docker-compose.stock.yml" || die "undo did not restore the stock compose file"
if grep -qx artexkilla <<< "$("${DC[@]}" config --services)"; then die "artexkilla still present after undo"; fi
echo; echo "T-Pot integration passed"
