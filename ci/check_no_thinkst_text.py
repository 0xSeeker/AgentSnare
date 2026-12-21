#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Fail if any file git tracks or would add contains 8 or more consecutive words of Thinkst's PAGE/STOP lure texts.

The repository must not redistribute Thinkst's wording (users fetch it themselves, see README "Lure
wording"). The texts are taken from Thinkst's pinned artex-killa.py (downloaded, SHA-256 checked) or from
--source. Words are compared case-insensitively, ignoring HTML tags, punctuation, line breaks and \\n escapes.

    python3 ci/check_no_thinkst_text.py [--source artex-killa.py] [--repo .] [--words 8]
"""
import argparse, hashlib, os, re, subprocess, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import fetch_thinkst_lures as fetch  # noqa: E402

WORD = re.compile(r"[a-z0-9_]+")
TAG = re.compile(r"<[^<>]{0,300}>")        # compare the visible text: HTML boilerplate is nobody's wording


def words(text):
    text = TAG.sub(" ", re.sub(r"\\[nrt]", " ", text).replace("{{HOST}}", " "))
    return WORD.findall(text.lower())


def shingles(ws, n):
    return {" ".join(ws[i:i + n]) for i in range(len(ws) - n + 1)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", help="artex-killa.py to compare against (default: download the pinned one)")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--words", type=int, default=8)
    a = ap.parse_args(argv)
    if a.source:
        with open(a.source, "rb") as f:
            data = f.read()
    else:
        try:
            data = fetch.download(fetch.URL)
        except OSError as e:
            print("cannot download Thinkst's file (%s); pass --source <artex-killa.py>" % e, file=sys.stderr)
            return 2
        if hashlib.sha256(data).hexdigest() != fetch.SHA256:
            print("Thinkst's pinned file changed checksum; cannot compare", file=sys.stderr)
            return 2
    page, stop = fetch.extract(data.decode("utf-8"))
    theirs = shingles(words(page), a.words) | shingles(words(stop), a.words)

    files = subprocess.run(["git", "-C", a.repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                           check=True, capture_output=True).stdout
    bad = 0
    for name in filter(None, files.decode().split("\0")):
        try:
            with open(os.path.join(a.repo, name), encoding="utf-8") as f:
                text = f.read()
        except (UnicodeDecodeError, OSError):
            continue
        hits = shingles(words(text), a.words) & theirs
        if hits:
            bad += 1
            print("FAIL  %s: %d run(s) of %d+ words from Thinkst's lure texts, e.g. \"%s\""
                  % (name, len(hits), a.words, sorted(hits)[0]))
    if bad:
        print("\n%d file(s) contain Thinkst's wording. Rewrite them in your own words." % bad)
        return 1
    print("ok    no tracked or new file contains %d consecutive words of Thinkst's lure texts" % a.words)
    return 0


if __name__ == "__main__":
    sys.exit(main())
