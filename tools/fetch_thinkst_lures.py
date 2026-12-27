#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fetch Thinkst's tested lure wording into YOUR installation (it is not part of this repository).

The PAGE and STOP texts of https://github.com/thinkst/artex-killa belong to Thinkst Applied Research and are
published without a licence, so this project does not redistribute them. This tool gets them straight from
Thinkst's repository (pinned commit, checked by SHA-256) or from a copy you downloaded yourself, and writes
page.txt and stop.txt into the decoy's lure directory (AK_LURE_DIR, default <AK_DATA_DIR>/lures).
Thinkst's file is parsed, never executed. Keep the result out of git (the .gitignore does) and do not
redistribute it.

    sudo python3 tools/fetch_thinkst_lures.py --out data/agentsnare/lures
    sudo python3 tools/fetch_thinkst_lures.py --from-file ~/Downloads/artex-killa.py --out data/agentsnare/lures
"""
import argparse, ast, hashlib, os, sys, urllib.request

COMMIT = "5cbd5ae740bf4b25130458668e3f888ef6410a45"           # thinkst/artex-killa main, 2026-12-16
URL = "https://raw.githubusercontent.com/thinkst/artex-killa/%s/artex-killa.py" % COMMIT
SHA256 = "b42a06962aa804750685885d89edce843ff3dc2937f8bcf70194fbbfbe0b3425"
MAX_SOURCE = 1 << 20
OWNER_UID = OWNER_GID = 2000                                     # the decoy container's user


def extract(source):
    """(PAGE, STOP) from the text of artex-killa.py, read as Python syntax only (never executed)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        raise ValueError("not a Python file: %s" % e) from None
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id in ("PAGE", "STOP"):
            if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                raise ValueError("%s is not a plain text value" % node.targets[0].id)
            found[node.targets[0].id] = node.value.value
    missing = [k for k in ("PAGE", "STOP") if k not in found]
    if missing:
        raise ValueError("%s not found in the file" % " and ".join(missing))
    if "{{HOST}}" not in found["PAGE"]:
        raise ValueError("PAGE has no {{HOST}} placeholder")
    return found["PAGE"], found["STOP"]


def download(url):
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - pinned address, or the one the user typed
        data = r.read(MAX_SOURCE + 1)
    if len(data) > MAX_SOURCE:
        raise ValueError("download larger than %d bytes" % MAX_SOURCE)
    return data


def write(out, name, text):
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, name)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o600)                                     # owner only: uid 2000 once chowned (root run)
    os.replace(tmp, path)
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="the decoy's lure directory, e.g. data/agentsnare/lures")
    ap.add_argument("--from-file", help="use a copy of artex-killa.py you downloaded yourself")
    ap.add_argument("--url", default=URL, help="download from here instead of the pinned commit")
    ap.add_argument("--no-verify", action="store_true", help="accept a file whose SHA-256 is not the pinned one")
    a = ap.parse_args(argv)
    try:
        if a.from_file:
            with open(a.from_file, "rb") as f:
                data = f.read(MAX_SOURCE + 1)
            origin = a.from_file
        else:
            data = download(a.url)
            origin = a.url
        digest = hashlib.sha256(data).hexdigest()
        if digest != SHA256 and not a.no_verify:
            print("refused: %s has SHA-256 %s, not the pinned %s (Thinkst commit %s).\n"
                  "Re-run with --no-verify to use it anyway (a newer, untested-here version)."
                  % (origin, digest, SHA256, COMMIT[:12]), file=sys.stderr)
            return 1
        page, stop = extract(data.decode("utf-8"))
    except (OSError, ValueError) as e:
        print("failed: %s" % e, file=sys.stderr)
        return 1
    paths = [write(a.out, "page.txt", page), write(a.out, "stop.txt", stop)]
    if os.geteuid() == 0:                                    # data dirs belong to the container user
        for p in [a.out] + paths:
            os.chown(p, OWNER_UID, OWNER_GID)
    else:
        print("note: not run as root, so the decoy (uid %d) cannot read these files yet:\n"
              "      sudo chown -R %d:%d %s" % (OWNER_UID, OWNER_UID, OWNER_GID, a.out), file=sys.stderr)
    print("wrote %s and %s from %s\n"
          "These texts are (c) Thinkst Applied Research (https://github.com/thinkst/artex-killa), for your own\n"
          "installation only: do not commit or redistribute them. Restart the decoy to use them; its startup\n"
          "event then shows lures.page = lures.stop = \"custom\"." % (paths[0], paths[1], origin))
    return 0


if __name__ == "__main__":
    sys.exit(main())
