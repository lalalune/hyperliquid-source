"""scripts/setup.sh must install the Python packages CI pins, and make must use them.

tools/run_tests.py runs many test files through pytest, and others import
capstone, numpy or pyelftools. CI installs those itself; setup.sh installed
none, so `make test` failed on a fresh clone with "No module named pytest".
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def pins(text):
    return [sorted(re.findall(r'[A-Za-z0-9_.-]+==\S+', line))
            for line in text.splitlines() if 'pip install' in line]


class SetupPythonDepsTests(unittest.TestCase):
    def test_setup_installs_the_packages_ci_pins(self):
        ci = pins((ROOT / '.github/workflows/verify.yml').read_text(encoding='utf-8'))
        setup = pins((ROOT / 'scripts/setup.sh').read_text(encoding='utf-8'))
        self.assertTrue(ci and all(ci))
        self.assertEqual(len(setup), 1)
        for line in ci:
            self.assertEqual(setup[0], line)

    def test_packages_go_to_the_venv_make_uses(self):
        setup = (ROOT / 'scripts/setup.sh').read_text(encoding='utf-8')
        makefile = (ROOT / 'Makefile').read_text(encoding='utf-8')
        self.assertIn('python3 -m venv .venv\n', setup)
        self.assertIn('.venv/bin/python3 -m pip install ', setup)
        self.assertIn('$(wildcard .venv/bin/python3)', makefile)

    def test_venv_bin_on_path_even_before_setup_creates_it(self):
        # The PATH prepend used to sit behind an ifneq evaluated at parse
        # time, so `make setup test` in one invocation ran the runner with
        # the new venv python while tests starting python3 by name still
        # found the system python without the pinned packages.
        makefile = (ROOT / 'Makefile').read_text(encoding='utf-8')
        self.assertIn('export PATH := $(CURDIR)/.venv/bin:$(PATH)', makefile)
        self.assertNotIn('ifneq ($(wildcard .venv/bin/python3),)', makefile)


if __name__ == '__main__':
    unittest.main()
