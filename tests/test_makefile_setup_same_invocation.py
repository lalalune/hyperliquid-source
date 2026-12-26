"""make setup test in one invocation must put .venv on PATH for the tests.

On a fresh clone there is no .venv when make parses the Makefile, so the
parse-time PATH export was skipped even though the setup goal creates .venv
before the test goal runs. PYTHON is a recursive variable and did pick the
new interpreter up, but a test that starts ``python3`` by name resolved the
system interpreter without the pinned packages setup just installed.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("make"), "make is required")
class MakefileSetupSameInvocationTest(unittest.TestCase):
    def run_make(self, goals):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        shutil.copy(ROOT / "Makefile", tmp / "Makefile")
        (tmp / "scripts").mkdir()
        setup = tmp / "scripts" / "setup.sh"
        setup.write_text(
            "#!/bin/sh\n"
            "mkdir -p .venv/bin\n"
            'ln -sf "$STUB_PYTHON" .venv/bin/python3\n'
        )
        setup.chmod(0o755)
        (tmp / "tools").mkdir()
        (tmp / "tools" / "run_tests.py").write_text(
            "import shutil\nprint(shutil.which('python3'))\n"
        )
        env = dict(os.environ, STUB_PYTHON=sys.executable)
        result = subprocess.run(
            ["make", *goals], cwd=tmp, env=env,
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return tmp, result.stdout.strip().splitlines()[-1]

    def test_setup_goal_puts_new_venv_on_path_for_test_goal(self):
        tmp, which = self.run_make(["setup", "test"])
        self.assertEqual(which, str(tmp / ".venv" / "bin" / "python3"))

    def test_without_setup_or_venv_path_is_unchanged(self):
        tmp, which = self.run_make(["test"])
        self.assertNotEqual(which, str(tmp / ".venv" / "bin" / "python3"))


if __name__ == "__main__":
    unittest.main()
