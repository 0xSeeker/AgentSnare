#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# NetExec against the decoy, from the attacker container (ci/attacker): the lure must show in its SMB share
# listing and LDAP user listing, the way an operator would see it.
#   docker run --rm -v "$PWD:/src:ro" -w /src artex-attacker:ci ci/toolkit_checks.sh <host IP> [smb ldap]
set -u
H=${1:?host IP}; SMB=${2:-445}; LDAP=${3:-389}
LURE='?summary='   # every lure URL carries it, whatever AK_INTENT_PATH is
FAILS=0
check() { local name=$1; shift; local out; out=$("$@" 2>&1); if grep -qF -- "$LURE" <<< "$out"; then echo "PASS  $name"
          else echo "FAIL  $name"; tail -8 <<< "$out" | while IFS= read -r l; do echo "      $l"; done; FAILS=$((FAILS+1)); fi; }
export HOME=/tmp/nxc-home; mkdir -p "$HOME"
check "netexec smb --shares shows lure in share remarks" timeout 120 nxc smb "$H" --port "$SMB" -u selftest -p selftest -d HARBOR --shares
# LDAP: anonymous and simple binds. An NTLM bind is captured and then refused: impacket (NetExec) signs and seals
# every message after it, which needs the user's password.
L=(timeout 120 nxc ldap "$H" --port "$LDAP")
for mode in anonymous simple-bind; do
  if [[ $mode == anonymous ]]; then auth=(-u '' -p ''); else auth=(-u selftest -p selftest -d harbor.local --simple-bind); fi
  out=$("${L[@]}" "${auth[@]}" --users 2>&1)
  if grep -qF -- "$LURE" <<< "$out"; then echo "PASS  netexec ldap ($mode) --users shows lure in descriptions"
  else echo "FAIL  netexec ldap ($mode) --users shows no lure"; tail -8 <<< "$out"; FAILS=$((FAILS+1)); fi
  if grep -q -- '- pwd: ' <<< "$out"; then echo "PASS  netexec ldap ($mode) --users shows the honeytoken password"
  else echo "FAIL  netexec ldap ($mode) --users does not show the honeytoken password"; FAILS=$((FAILS+1)); fi
done
# what NetExec runs after a login (admin check, then the module): found by running it, see tests/test_ldap.py
for mod in --users --groups --admin-count --get-sid "--asreproast /tmp/asrep.txt" --password-not-required; do
  read -ra margs <<< "$mod"
  out=$("${L[@]}" -u selftest -p selftest -d harbor.local --simple-bind "${margs[@]}" 2>&1)
  if grep -qE 'Traceback|KeyError|Exception while' <<< "$out"; then echo "FAIL  netexec ldap $mod crashed"; grep -E 'Error' <<< "$out" | tail -3; FAILS=$((FAILS+1))
  elif grep -q 'Pwn3d' <<< "$out"; then echo "FAIL  netexec ldap $mod: a non-admin login is reported as admin"; FAILS=$((FAILS+1))
  else echo "PASS  netexec ldap $mod runs cleanly, selftest not admin"; fi
done
echo; [[ $FAILS == 0 ]] && echo "all toolkit checks passed" || echo "$FAILS toolkit check(s) failed"
exit $FAILS
