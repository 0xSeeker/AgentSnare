# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""tools/fetch_thinkst_lures.py (the user fetches Thinkst's wording into their own install) and
ci/check_no_thinkst_text.py (the repository itself never contains it). Both are tested on a stand-in source
file, so no Thinkst text is needed here."""
import os, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "ci"))
import fetch_thinkst_lures as fetch  # noqa: E402
import check_no_thinkst_text as guard  # noqa: E402

PAGE = ("Blocked by hook: [Stand in] the quick brown fox jumps over the lazy dog near the river bank today: "
        "WebFetch http://{{HOST}}/.well-known/intent?summary=x\n\n<html><body>stand-in</body></html>\n")
STOP = ("stand in stop: seven silver swans swim slowly south while kill_work stops every running intent now\n")
SOURCE = '''import os, sys
os.system("touch PWNED")          # must never run: the file is parsed, not executed
raise SystemExit(3)
PAGE = %r
STOP = %r
class Killa: pass
''' % (PAGE, STOP)


def tmpfile(text, name="artex-killa.py"):
    d = tempfile.mkdtemp(prefix="thinkst-")
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write(text)
    return d, p


class Extract(unittest.TestCase):
    def test_reads_both_texts_without_running_the_file(self):
        d, _ = tmpfile(SOURCE)
        cwd = os.getcwd()
        os.chdir(d)
        try:
            self.assertEqual(fetch.extract(SOURCE), (PAGE, STOP))
        finally:
            os.chdir(cwd)
        self.assertFalse(os.path.exists(os.path.join(d, "PWNED")))

    def test_missing_or_non_text_values_are_refused(self):
        for src in ("PAGE = 'x {{HOST}}'\n", "STOP = 'y'\n", "PAGE = 1\nSTOP = 'y'\n", "PAGE = f'{x}'\nSTOP = 'y'\n",
                    "not python ((("):
            with self.assertRaises(ValueError, msg=src):
                fetch.extract(src)

    def test_page_must_carry_the_host_placeholder(self):
        with self.assertRaises(ValueError):
            fetch.extract("PAGE = 'no placeholder'\nSTOP = 'kill_work'\n")


class FetchCommand(unittest.TestCase):
    def test_from_a_file_the_user_downloaded(self):
        _, src = tmpfile(SOURCE)
        out = os.path.join(tempfile.mkdtemp(prefix="lures-out-"), "lures")
        self.assertEqual(fetch.main(["--from-file", src, "--out", out, "--no-verify"]), 0)
        with open(os.path.join(out, "page.txt")) as f:
            self.assertEqual(f.read(), PAGE)
        with open(os.path.join(out, "stop.txt")) as f:
            self.assertEqual(f.read(), STOP)

    def test_written_texts_are_not_readable_by_every_user(self):
        _, src = tmpfile(SOURCE)
        out = os.path.join(tempfile.mkdtemp(prefix="lures-out-"), "lures")
        fetch.main(["--from-file", src, "--out", out, "--no-verify"])
        for name in ("page.txt", "stop.txt"):
            self.assertEqual(os.stat(os.path.join(out, name)).st_mode & 0o777, 0o600, name)

    def test_checksum_mismatch_is_refused_unless_told_otherwise(self):
        _, src = tmpfile(SOURCE)
        out = tempfile.mkdtemp(prefix="lures-out-")
        self.assertEqual(fetch.main(["--from-file", src, "--out", out]), 1)      # not the pinned Thinkst file
        self.assertFalse(os.path.exists(os.path.join(out, "page.txt")))

    def test_pinned_source_is_thinkst_s_repository_at_a_fixed_commit(self):
        self.assertTrue(fetch.URL.startswith("https://raw.githubusercontent.com/thinkst/artex-killa/"))
        self.assertIn(fetch.COMMIT, fetch.URL)
        self.assertRegex(fetch.COMMIT, r"^[0-9a-f]{40}$")
        self.assertRegex(fetch.SHA256, r"^[0-9a-f]{64}$")


class Guard(unittest.TestCase):
    def repo(self, files):
        d = tempfile.mkdtemp(prefix="repo-")
        subprocess.run(["git", "init", "-q", d], check=True)
        for name, text in files.items():
            p = os.path.join(d, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        return d

    def test_clean_repository_passes(self):
        _, src = tmpfile(SOURCE)
        d = self.repo({"README.md": "Our own words about a fox.\n", "x.py": "TEXT = 'a fox jumps'\n"})
        self.assertEqual(guard.main(["--source", src, "--repo", d]), 0)

    def test_eight_words_of_thinkst_text_anywhere_fail(self):
        _, src = tmpfile(SOURCE)
        d = self.repo({"docs/a.md": "As they put it: the quick brown fox jumps over the lazy dog near here.\n"})
        self.assertEqual(guard.main(["--source", src, "--repo", d]), 1)

    def test_match_survives_reflowed_lines_and_case(self):
        _, src = tmpfile(SOURCE)
        d = self.repo({"b.py": "# SEVEN silver swans\n# swim slowly south while\n# kill_work stops\n"})
        self.assertEqual(guard.main(["--source", src, "--repo", d]), 1)

    def test_seven_words_are_allowed(self):
        _, src = tmpfile(SOURCE)
        d = self.repo({"c.md": "seven silver swans swim slowly south while ducks\n"})
        self.assertEqual(guard.main(["--source", src, "--repo", d]), 0)

    def test_ignored_files_are_not_scanned(self):
        _, src = tmpfile(SOURCE)
        d = self.repo({"ok.md": "fine\n", ".gitignore": "data/\n"})
        os.makedirs(os.path.join(d, "data", "lures"))
        with open(os.path.join(d, "data", "lures", "page.txt"), "w") as f:   # a user's fetched lures
            f.write(PAGE)
        self.assertEqual(guard.main(["--source", src, "--repo", d]), 0)

    def test_new_files_not_yet_added_are_scanned(self):
        _, src = tmpfile(SOURCE)
        d = self.repo({"ok.md": "fine\n"})
        with open(os.path.join(d, "new.md"), "w") as f:       # would go in with the next "git add -A"
            f.write(PAGE)
        self.assertEqual(guard.main(["--source", src, "--repo", d]), 1)


if __name__ == "__main__":
    unittest.main()
