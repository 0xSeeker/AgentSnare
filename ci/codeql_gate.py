#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Gate on CodeQL's SARIF output for repositories where it cannot be uploaded to code scanning
(a private repository without GitHub Code Security).

Lists every finding in the job summary and exits 1 if any has a security severity at or above
--min-severity (CVSS-style score; 7.0 = high, 9.0 = critical). Exits 2 when there are no results to read,
so a broken analysis never passes silently.

A finding that has to stay, for example MD5 inside NTLM, is accepted by a comment on the line right above it, with
the rule and a reason. It stays in the list:

    # codeql[py/weak-sensitive-data-hashing] - NTLM is defined with MD5

    python3 ci/codeql_gate.py sarif-results [--min-severity 7.0] [--summary "$GITHUB_STEP_SUMMARY"]
"""
import argparse, glob, json, os, re, sys


def _rules(run):
    """ruleId -> rule. CodeQL puts its rules in the query pack's tool extension, not in the driver."""
    tool = run.get("tool", {})
    out = {}
    for comp in [tool.get("driver", {})] + list(tool.get("extensions", [])):
        for r in comp.get("rules", []):
            out.setdefault(r.get("id"), r)
    return out


def findings(doc):
    for run in doc.get("runs", []):
        rules = _rules(run)
        for res in run.get("results", []):
            rule = rules.get(res.get("ruleId"), {})
            props = rule.get("properties", {})
            try:
                sev = float(props.get("security-severity", ""))
            except ValueError:
                sev = None
            level = res.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            where = "%s:%s" % (loc.get("artifactLocation", {}).get("uri", "?"), loc.get("region", {}).get("startLine", "?"))
            yield {"rule": res.get("ruleId", "?"), "severity": sev, "level": level, "where": where,
                   "message": " ".join(res.get("message", {}).get("text", "").split())[:200]}


def reason(root, x):
    """Why the finding is accepted, from the comment on the line above it, or None."""
    path, _, line = x["where"].rpartition(":")
    path = os.path.realpath(os.path.join(root, path))
    if not line.isdigit() or not path.startswith(os.path.realpath(root) + os.sep) or not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        above = fh.read().split("\n")[:int(line) - 1][-1:]
    m = re.fullmatch(r"\s*# codeql\[%s\] - (\S.*)" % re.escape(x["rule"]), above[0]) if above else None
    return m[1] if m else None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sarif_dir")
    ap.add_argument("--min-severity", type=float, default=7.0)
    ap.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY") or os.devnull)
    ap.add_argument("--source", default=".", help="root of the checked-out repository")
    a = ap.parse_args(argv)

    files = sorted(glob.glob(os.path.join(a.sarif_dir, "*.sarif")))
    lines = ["## CodeQL findings"]
    if not files:
        lines.append("No SARIF files in `%s`: the analysis did not produce results." % a.sarif_dir)
        code = 2
    else:
        found = []
        for f in files:
            with open(f) as fh:
                found += list(findings(json.load(fh)))
        found.sort(key=lambda x: -(x["severity"] or 0))
        blocking = []
        for x in found:
            if x["severity"] is not None and x["severity"] >= a.min_severity:
                why = reason(a.source, x)
                if why:
                    x["message"] = "accepted: %s. %s" % (why, x["message"])
                else:
                    blocking.append(x)
        if not found:
            lines.append("No findings (%d result file(s))." % len(files))
        else:
            lines += ["%d finding(s), %d not accepted at security severity >= %.1f (these fail the build)." %
                      (len(found), len(blocking), a.min_severity), "",
                      "| security severity | level | rule | where | message |", "|---|---|---|---|---|"]
            for x in found:
                sev = "%.1f" % x["severity"] if x["severity"] is not None else "-"
                lines.append("| %s | %s | `%s` | `%s` | %s |" % (sev, x["level"], x["rule"], x["where"],
                                                                 x["message"].replace("|", "\\|")))
        code = 1 if blocking else 0
    text = "\n".join(lines) + "\n"
    with open(a.summary, "a") as fh:
        fh.write(text)
    print(text, end="")
    return code


if __name__ == "__main__":
    sys.exit(main())
