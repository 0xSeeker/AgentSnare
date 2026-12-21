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
echo "$*" >> "$AK_STUB_LOG"
case "$1" in
  compose|build) exit 0 ;;
  ps) printf '%s\n' ${AK_STUB_CONTAINERS:-} ;;
  rm) exit 0 ;;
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
        self.log = os.path.join(self.d, "docker-calls.log")
        self.data = os.path.join(self.tpot, "data")
        self.bin = os.path.join(self.d, "bin")
        os.mkdir(self.bin)
        for name, body in (("docker", DOCKER_STUB), ("sudo", SUDO_STUB)):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o700)

    def apply(self):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], AK_STUB_LOG=self.log,
                   AK_STUB_CONTAINERS=getattr(self, "containers", ""))
        return subprocess.run(["bash", os.path.join(REPO, "tpot", "install_tpot_addon.sh"), "--apply", self.tpot],
                              env=env, capture_output=True, text=True, timeout=120)

    def mode(self, path):
        return stat.S_IMODE(os.stat(path).st_mode)

    def test_apply_keeps_compose_file_mode(self):
        r = self.apply()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("# AgentSnare (agentsnare)", open(self.compose).read())
        self.assertEqual(oct(self.mode(self.compose)), oct(0o600))
        self.assertEqual(oct(self.mode(self.compose + ".pre-agentsnare")), oct(0o600))

    def test_reapply_keeps_first_backup(self):
        stock = open(self.compose).read()
        self.assertEqual(self.apply().returncode, 0)
        r = self.apply()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(open(self.compose + ".pre-agentsnare").read(), stock)


    def make_old_install(self):
        """What the installer left before the rename: compose patched as artexkilla, its backup, the data."""
        import sys
        sys.path.insert(0, os.path.join(REPO, "tpot"))
        import patch_compose
        stock = open(self.compose).read()
        old = (patch_compose.patch(stock).replace(patch_compose.MARK, patch_compose.LEGACY_MARK)
               .replace("# AgentSnare service:", "# ArtexKilla service:").replace("agentsnare", "artexkilla"))
        with open(self.compose, "w") as f:
            f.write(old)
        with open(self.compose + ".pre-artexkilla", "w") as f:
            f.write(stock)
        os.makedirs(os.path.join(self.data, "artexkilla", "cert"))
        with open(os.path.join(self.data, "artexkilla", "honeytoken.json"), "w") as f:
            f.write('{"user": "svc_example1"}\n')
        self.containers = "artexkilla"
        return stock

    def test_upgrade_from_the_old_name_keeps_data_backup_and_honeytoken(self):
        stock = self.make_old_install()
        r = self.apply()
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        with open(os.path.join(self.data, "agentsnare", "honeytoken.json")) as f:
            self.assertEqual(f.read(), '{"user": "svc_example1"}\n')           # same credential after the rename
        self.assertFalse(os.path.exists(os.path.join(self.data, "artexkilla")))
        self.assertTrue(os.path.isdir(os.path.join(self.data, "agentsnare", "cert")))
        new = open(self.compose).read()
        self.assertIn("# AgentSnare (agentsnare)", new)
        self.assertNotIn("artexkilla", new)
        self.assertEqual(open(self.compose + ".pre-agentsnare").read(), stock)   # undo still restores stock
        self.assertFalse(os.path.exists(self.compose + ".pre-artexkilla"))
        self.assertIn("rm -f artexkilla", open(self.log).read())               # old container frees its ports

    def test_upgrade_never_overwrites_existing_new_data(self):
        self.make_old_install()
        os.makedirs(os.path.join(self.data, "agentsnare"))
        with open(os.path.join(self.data, "agentsnare", "honeytoken.json"), "w") as f:
            f.write('{"user": "already_here"}\n')
        r = self.apply()
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        with open(os.path.join(self.data, "agentsnare", "honeytoken.json")) as f:
            self.assertEqual(f.read(), '{"user": "already_here"}\n')
        self.assertTrue(os.path.exists(os.path.join(self.data, "artexkilla", "honeytoken.json")))
        self.assertIn("both", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
