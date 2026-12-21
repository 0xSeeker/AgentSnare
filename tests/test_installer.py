# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Runs tpot/install_tpot_addon.sh --apply against a throw-away copy of a T-Pot tree, with stand-in
docker and sudo commands, so the file handling of the installer is tested without Docker or root."""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
TPOT = os.environ.get("AK_TPOT_SRC")

DOCKER_STUB = """#!/usr/bin/env bash
# stand-in docker: compose version/config succeed, build succeeds, run prints a stock logstash file
case "$1" in
  compose|build) exit 0 ;;
  run) for a in "$@"; do f=$a; done; cat "$AK_TPOT_SRC/docker/elk/logstash/dist/$(basename "$f")" ;;
  *) echo "docker stub: unexpected $*" >&2; exit 1 ;;
esac
"""

SUDO_STUB = """#!/usr/bin/env bash
# stand-in sudo: run unprivileged, dropping the ownership changes only root could make
case "$1" in
  chown) exit 0 ;;
  install) shift; args=(); while (($#)); do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
           exec install "${args[@]}" ;;
  *) exec "$@" ;;
esac
"""


@unittest.skipUnless(TPOT, "set AK_TPOT_SRC to a tpotce checkout")
class InstallerApply(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.tpot = os.path.join(self.d, "tpotce")
        os.mkdir(self.tpot)
        self.compose = os.path.join(self.tpot, "docker-compose.yml")
        shutil.copy(os.path.join(TPOT, "compose", "standard.yml"), self.compose)
        shutil.copy(os.path.join(TPOT, "env.example"), os.path.join(self.tpot, ".env"))
        with open(os.path.join(self.tpot, ".env"), "a") as f:
            f.write("\nAK_PUBLIC_HOST=10.0.0.5:8088\n")
        os.chmod(self.compose, 0o600)
        self.bin = os.path.join(self.d, "bin")
        os.mkdir(self.bin)
        for name, body in (("docker", DOCKER_STUB), ("sudo", SUDO_STUB)):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o700)

    def apply(self):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        return subprocess.run(["bash", os.path.join(REPO, "tpot", "install_tpot_addon.sh"), "--apply", self.tpot],
                              env=env, capture_output=True, text=True, timeout=120)

    def mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_apply_keeps_compose_file_mode(self):
        r = self.apply()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("# ArtexKilla (artex_deception)", open(self.compose).read())
        self.assertEqual(oct(self.mode(self.compose)), oct(0o600))
        self.assertEqual(oct(self.mode(self.compose + ".pre-artexkilla")), oct(0o600))

    def test_reapply_keeps_first_backup(self):
        stock = open(self.compose).read()
        self.assertEqual(self.apply().returncode, 0)
        r = self.apply()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(self.compose + ".pre-artexkilla").read(), stock)


if __name__ == "__main__":
    unittest.main()
