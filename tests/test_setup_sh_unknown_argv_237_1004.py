"""setup.sh: an unknown/extra argument must refuse, not run full setup."""
import os, shutil, subprocess, tempfile, unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / 'scripts/setup.sh'


def _run(argv):
    # Copy the script into a temp tree with every external tool it calls
    # stubbed on PATH, so exercising the argv handling has no side effects.
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / 'scripts').mkdir()
        script = td / 'scripts/setup.sh'
        shutil.copyfile(TARGET, script)
        bindir = td / 'bin'
        bindir.mkdir()
        for tool in ('git', 'python3', 'rg', 'gpg', 'rustup', 'git-lfs'):
            stub = bindir / tool
            stub.write_text('#!/bin/sh\nexit 0\n')
            stub.chmod(0o755)
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + '/usr/bin:/bin')
        return subprocess.run(['bash', str(script), *argv],
                              capture_output=True, text=True, cwd=td,
                              env=env, timeout=60)


class RegressionTests(unittest.TestCase):
    def test_unknown_argv_rejected(self):
        self.assertEqual(_run(['--check']).returncode, 2)


if __name__ == '__main__':
    unittest.main()
