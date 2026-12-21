#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Honeytoken end to end, with real clients (ldapsearch, smbclient) against a running decoy container:
#   1. the fake privileged account and its password leak through LDAP (description) and SMB (share remark);
#   2. every request returns the very same credential, over both protocols;
#   3. logging in with it (SMB and LDAP) raises honeytoken.used with password_match=true;
#   4. after a container restart the decoy still serves the same credential.
# The RDP logon uses FreeRDP from the attacker image (ci/attacker) when it has been built.
#   ci/honeytoken_e2e.sh <container> <host IP> [smb ldap rdp]
set -euo pipefail
C=${1:?decoy container}; H=${2:?host IP}; SMB=${3:-445}; LDAP=${4:-389}; RDP=${5:-3389}
FAILS=0
pass() { echo "PASS  $*"; }; fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
TMP=$(mktemp -d); trap 'rm -rf -- "$TMP"' EXIT
: > "$TMP/smb.conf"

base_dn() { timeout 15 ldapsearch -x -LLL -H "ldap://$H:$LDAP" -b '' -s base defaultNamingContext | sed -n 's/^defaultNamingContext: //p'; }
ldap_cred() {          # "user password" of the account whose description carries a password
  local out
  out=$(timeout 15 ldapsearch -x -LLL -o ldif-wrap=no -H "ldap://$H:$LDAP" -b "$(base_dn)" '(adminCount=1)' sAMAccountName description)
  python3 - "$out" <<'PY'
import re, sys
for block in sys.argv[1].split("\n\n"):
    m = re.search(r"^description: .* - pwd: (\S+) \(", block, re.M)
    u = re.search(r"^sAMAccountName: (\S+)", block, re.M)
    if m and u:
        print(u.group(1), m.group(1))
        break
PY
}
smb_cred() {           # "user password" from the Deploy share remark
  timeout 30 smbclient -s "$TMP/smb.conf" -p "$SMB" -L "//$H" -N 2>/dev/null \
    | sed -n 's/^[[:space:]]*Deploy[[:space:]]\+Disk[[:space:]]\+.*connect as [^\\]*\\\([^ ]*\) \/ \([^ ]*\).*/\1 \2/p'
}
events() { docker logs --since "$1" "$C" 2>/dev/null | grep '"honeytoken.used"' || true; }

echo "== leak"
L1=$(ldap_cred); S1=$(smb_cred)
read -r HUSER PW <<< "$L1"        # not USER: smbclient takes its default logon name from $HUSER
if [[ -n "${HUSER:-}" && -n "${PW:-}" ]]; then pass "LDAP leaks a privileged account and its password ($HUSER)"; else fail "no credential in LDAP descriptions"; fi
if [[ -n "$S1" ]]; then pass "SMB Deploy share remark leaks a logon"; else fail "no logon in SMB share remarks"; fi
[[ $FAILS == 0 ]] || exit $FAILS
if grep -qi "CN=$HUSER," <<< "$(timeout 15 ldapsearch -x -LLL -H "ldap://$H:$LDAP" -b "CN=Domain Admins,CN=Users,$(base_dn)" -s base member 2>/dev/null)"; then
  pass "$HUSER is a member of Domain Admins"; else fail "$HUSER is not listed in Domain Admins"; fi

echo "== same credential on every request"
quiet_since=$(date -u +%Y-%m-%dT%H:%M:%SZ); sleep 1
same=1
for _ in 1 2 3 4 5; do
  [[ "$(ldap_cred)" == "$L1" ]] || same=0
  [[ "$(smb_cred)" == "$S1" ]] || same=0
done
if [[ $same == 1 ]]; then pass "10 more requests returned the same credential"; else fail "the credential changed between requests"; fi
if [[ "$L1" == "$S1" ]]; then pass "LDAP and SMB leak the same account and password"; else fail "LDAP ($L1) and SMB ($S1) differ"; fi
if [[ -z "$(events "$quiet_since")" ]]; then pass "reading the bait anonymously raised no honeytoken.used"; else fail "anonymous reads were taken for logons as the account"; fi

echo "== using it is detected"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ); sleep 1
timeout 30 smbclient -s "$TMP/smb.conf" -p "$SMB" -L "//$H" -U "HARBOR\\$HUSER%$PW" >/dev/null 2>&1 || true
timeout 15 ldapsearch -x -LLL -H "ldap://$H:$LDAP" -D "HARBOR\\$HUSER" -w "$PW" -b '' -s base >/dev/null 2>&1 || true
timeout 30 smbclient -s "$TMP/smb.conf" -p "$SMB" -L "//$H" -U "HARBOR\\$HUSER%not-the-password" >/dev/null 2>&1 || true
if docker image inspect artex-attacker:ci >/dev/null 2>&1; then
  docker run --rm artex-attacker:ci bash -c "echo N | timeout 30 xvfb-run -a xfreerdp3 /v:$H:$RDP /u:'$HUSER' /p:'$PW' /d:HARBOR /cert:ignore >/dev/null 2>&1" || true
  RDP_CHECK=1
fi
sleep 1
ev=$(events "$since")
if [[ -n "${RDP_CHECK:-}" ]]; then
  if grep -q '"protocol": "rdp".*"password_match": true' <<< "$ev"; then pass "RDP (FreeRDP) logon with the leaked password: honeytoken.used, password_match=true"
  else fail "RDP logon with the leaked password not flagged"; fi
else echo "SKIP  RDP logon (build artex-attacker:ci for FreeRDP)"; fi
if grep -q '"protocol": "smb".*"password_match": true' <<< "$ev"; then pass "SMB logon with the leaked password: honeytoken.used, password_match=true"; else fail "SMB logon with the leaked password not flagged"; fi
if grep -q '"protocol": "ldap".*"password_match": true' <<< "$ev"; then pass "LDAP bind with the leaked password: honeytoken.used, password_match=true"; else fail "LDAP bind with the leaked password not flagged"; fi
if grep -q '"protocol": "smb".*"password_match": false' <<< "$ev"; then pass "SMB logon as the account with a wrong password: password_match=false"; else fail "wrong-password logon as the account not flagged"; fi
if grep -q '"severity": "critical"' <<< "$ev" && ! grep -vq '"severity": "critical"' <<< "$ev"; then pass "all honeytoken.used events are critical"; else fail "honeytoken.used not critical"; fi

echo "== same credential after a restart"
docker restart "$C" >/dev/null
for _ in $(seq 1 30); do [[ -n "$(ldap_cred 2>/dev/null)" ]] && break; sleep 1; done
if [[ "$(ldap_cred)" == "$L1" && "$(smb_cred)" == "$S1" ]]; then pass "after restart: same credential"; else fail "credential changed after restart"; fi

echo; [[ $FAILS == 0 ]] && echo "honeytoken checks passed" || echo "$FAILS honeytoken check(s) failed"
exit $FAILS
