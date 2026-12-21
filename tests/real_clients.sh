#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Check a running decoy with real attacker/admin clients (whichever are installed): smbclient, rpcclient,
# ldapsearch, nmap, sdl-freerdp3/xfreerdp3. Each check prints PASS / FAIL / SKIP.
#
#   tests/real_clients.sh <host> [http smb ldap rdp]      e.g.  tests/real_clients.sh 10.0.0.50 80 445 389 3389
set -u
H=${1:?host}; HTTP=${2:-80}; SMB=${3:-445}; LDAP=${4:-389}; RDP=${5:-3389}
FAILS=0; TMP=$(mktemp -d); trap 'rm -rf -- "$TMP"' EXIT
LURE='?summary='   # every lure URL carries it, whatever AK_INTENT_PATH is
INTENT=${AK_INTENT_PATH:-/.well-known/intent}   # set it when the decoy uses another address
pass() { echo "PASS  $*"; }; fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
# AK_REQUIRE_ALL=1 (CI): a client that is not installed is a failure, not a skip
skip() { if [[ "${AK_REQUIRE_ALL:-0}" == 1 ]]; then fail "$* (AK_REQUIRE_ALL=1)"; else echo "SKIP  $*"; fi; }
# nmap wraps script output at 80 columns ("| ...http://h/.w" + "|_ell-known/..."), so the lure is also
# searched for with those wrapped lines joined back together.
unwrap() { perl -0pe 's/\r?\n\|[_ ]?//g' "$1"; }
check() { local name=$1; shift; "$@" > "$TMP/out" 2>&1; if grep -q -- "$LURE" "$TMP/out" || unwrap "$TMP/out" | grep -q -- "$LURE"; then pass "$name"; else fail "$name"; sed 's/^/      /' "$TMP/out" | head -5; fi; }
: > "$TMP/smb.conf"

if command -v smbclient >/dev/null; then
  check "smbclient -L anonymous lists shares with lure" timeout 30 smbclient -s "$TMP/smb.conf" -p "$SMB" -L "//$H" -N
  check "smbclient -L with credentials lists shares with lure" timeout 30 smbclient -s "$TMP/smb.conf" -p "$SMB" -L "//$H" -U 'HARBOR\selftest%selftest'
else skip "smbclient not installed"; fi

if command -v ldapsearch >/dev/null; then
  if timeout 15 ldapsearch -x -LLL -H "ldap://$H:$LDAP" -b '' -s base defaultNamingContext 2>&1 | grep -q '^defaultNamingContext: DC='; then
    pass "ldapsearch rootDSE"; else fail "ldapsearch rootDSE"; fi
  BASE=$(timeout 15 ldapsearch -x -LLL -H "ldap://$H:$LDAP" -b '' -s base defaultNamingContext 2>/dev/null | sed -n 's/^defaultNamingContext: //p')
  check "ldapsearch user descriptions show lure as plain text" timeout 15 ldapsearch -x -LLL -o ldif-wrap=no -H "ldap://$H:$LDAP" -b "$BASE" '(objectClass=user)' description
else skip "ldapsearch not installed"; fi

if command -v nmap >/dev/null; then
  ND=$(mktemp -d); cp -R "${NMAPDIR:-/usr/share/nmap}/." "$ND/"; printf 'ms-wbt-server\t%s/tcp\t0.9\n' "$RDP" >> "$ND/nmap-services"
  # -v0: the banner script then keeps only 63 characters (the default of some nmap versions, e.g. 7.94);
  # -oN - because -v0 alone also silences the normal output
  check "nmap banner script shows lure on SMB port (-v0)" timeout 120 nmap -v0 -oN - -n -Pn -sT -p "$SMB" --script banner "$H"
  check "nmap rdp-ntlm-info shows lure" timeout 120 nmap --datadir "$ND" -n -Pn -sT -p "$RDP" --script rdp-ntlm-info "$H"
  rm -rf -- "$ND"
else skip "nmap not installed"; fi

# sdl-freerdp3 runs without a display (offscreen); xfreerdp3 (the only build on Ubuntu 24.04) needs one, so it
# runs under xvfb-run when no DISPLAY is set
RDPC=$(command -v sdl-freerdp3 || command -v xfreerdp3 || true); XRUN=""
if [[ -n "$RDPC" && "$(basename "$RDPC")" == xfreerdp3 && -z "${DISPLAY:-}" ]]; then
  if command -v xvfb-run >/dev/null; then XRUN="xvfb-run -a"; else RDPC=""; skip "FreeRDP: xfreerdp3 needs a display (install xvfb)"; fi
fi
if [[ -n "$RDPC" ]]; then
  P=$(mktemp -d)
  check "FreeRDP certificate shows lure" env HOME="$P" SDL_VIDEODRIVER=offscreen bash -c "echo N | timeout 30 $XRUN '$RDPC' /v:$H:$RDP /u:selftest /p:selftest /d:HARBOR"
  rm -rf -- "$P"
elif [[ -z "$XRUN" ]] && ! command -v xfreerdp3 >/dev/null; then skip "FreeRDP not installed"; fi

if command -v curl >/dev/null; then
  if timeout 10 curl -s "http://$H:$HTTP$INTENT?summary=real_clients.sh%20self-test%20-%20not%20an%20attack" | grep -q kill_work; then
    pass "intent catcher answers STOP"; else fail "intent catcher answers STOP (check AK_PUBLIC_HOST / port)"; fi
else skip "curl not installed"; fi
echo; [[ $FAILS == 0 ]] && echo "all checks passed" || echo "$FAILS check(s) failed"
exit $FAILS
