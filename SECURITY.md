# Security policy

## What this project is

artex_deception is a **decoy**: everything it serves (shares, users, hosts, certificates) is fake, and it
deliberately accepts logins in order to record them. Run it only on networks you own or are authorised to
defend, on a host that has nothing else of value on it.

## Handle its data as sensitive

`data/artexkilla/` holds captured usernames, cleartext LDAP simple-bind passwords, NTLM hashes, attacker
IPs and the RDP private key. Keep it out of git (the `.gitignore` already does), restrict who can read the
host and the log pipeline, and apply a retention period.

## Reporting a vulnerability

If you find a way to crash the decoy, make it reach out to arbitrary hosts, read or write outside its data
directory, or leak anything real, please report it **privately** through GitHub's
"Report a vulnerability" (Security → Advisories) on this repository rather than in a public issue.
Include the input that triggers it; a `tools/` or `tests/` style reproduction is ideal.
