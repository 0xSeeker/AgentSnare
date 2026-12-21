# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""ci/codeql_gate.py: reads CodeQL's SARIF when it is not uploaded to code scanning (private repository
without GitHub Code Security), lists every finding in the job summary and fails on serious security ones."""
import json, os, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ci"))
import codeql_gate  # noqa: E402


def sarif(results, rules, in_extension=True):
    """SARIF shaped like CodeQL's: rules sit in the query pack's tool extension, not in the driver."""
    tool = {"driver": {"name": "CodeQL", "rules": []}}
    comp = {"name": "codeql/python-queries", "rules": rules}
    if in_extension:
        tool["extensions"] = [comp]
    else:
        tool["driver"]["rules"] = rules
    return {"version": "2.1.0", "runs": [{"tool": tool, "results": results}]}


def rule(rid, sev=None, level="warning"):
    props = {"problem.severity": level}
    if sev is not None:
        props["security-severity"] = str(sev)
    return {"id": rid, "properties": props, "defaultConfiguration": {"level": level}}


def result(rid, path="docker/artexkilla/dist/artexkilla/x.py", line=7, level=None):
    r = {"ruleId": rid, "message": {"text": "something about " + rid},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line}}}]}
    if level:
        r["level"] = level
    return r


class Gate(unittest.TestCase):
    def run_gate(self, docs, *args):
        d = tempfile.mkdtemp(prefix="sarif-")
        for i, doc in enumerate(docs):
            with open(os.path.join(d, "r%d.sarif" % i), "w") as f:
                json.dump(doc, f)
        summary = os.path.join(d, "summary.md")
        code = codeql_gate.main([d, "--summary", summary, *args])
        with open(summary) as f:
            return code, f.read()

    def test_no_findings_passes(self):
        code, text = self.run_gate([sarif([], [rule("py/x", 9.0)])])
        self.assertEqual(code, 0)
        self.assertIn("No findings", text)

    def test_quality_note_is_listed_but_passes(self):
        code, text = self.run_gate([sarif([result("py/unused-import", level="note")], [rule("py/unused-import", level="note")])])
        self.assertEqual(code, 0)
        self.assertIn("py/unused-import", text)
        self.assertIn("x.py:7", text)

    def test_high_security_finding_fails(self):
        code, text = self.run_gate([sarif([result("py/command-line-injection")], [rule("py/command-line-injection", 9.8, "error")])])
        self.assertEqual(code, 1)
        self.assertIn("py/command-line-injection", text)
        self.assertIn("9.8", text)

    def test_rules_in_the_driver_are_read_too(self):
        code, _ = self.run_gate([sarif([result("py/sql")], [rule("py/sql", 8.8)], in_extension=False)])
        self.assertEqual(code, 1)

    def test_medium_passes_by_default_and_threshold_is_adjustable(self):
        doc = sarif([result("py/weak-crypto")], [rule("py/weak-crypto", 5.3)])
        self.assertEqual(self.run_gate([doc])[0], 0)
        self.assertEqual(self.run_gate([doc], "--min-severity", "4.0")[0], 1)

    def test_findings_from_several_files_are_combined(self):
        a = sarif([result("py/a", level="note")], [rule("py/a")])
        b = sarif([result("actions/untrusted-checkout", path=".github/workflows/ci.yml")],
                  [rule("actions/untrusted-checkout", 9.3, "error")])
        code, text = self.run_gate([a, b])
        self.assertEqual(code, 1)
        self.assertIn(".github/workflows/ci.yml", text)

    def test_missing_results_fail_instead_of_passing_silently(self):
        d = tempfile.mkdtemp(prefix="sarif-empty-")
        self.assertEqual(codeql_gate.main([d, "--summary", os.path.join(d, "s.md")]), 2)
        self.assertEqual(codeql_gate.main([os.path.join(d, "nope"), "--summary", os.path.join(d, "s.md")]), 2)


if __name__ == "__main__":
    unittest.main()
