"""`make setup` must install the Python test dependencies CI pins.

tools/run_tests.py routes function/plain-class test files to pytest and
other tests import capstone/numpy, but setup only ran scripts/setup.sh
(Git LFS, submodules, Rust toolchains). On a fresh clone without those
packages preinstalled, `make setup && make test` failed with
"No module named pytest" even though CI passed, because CI installs the
pinned packages itself. Keep the Makefile pins in lockstep with CI.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def ci_pinned_python_deps():
    workflow = (ROOT / '.github/workflows/verify.yml').read_text()
    match = re.search(r'pip install[^\n]*', workflow)
    if not match:
        raise AssertionError('CI workflow no longer installs Python deps')
    return re.findall(r'([A-Za-z0-9_.-]+==[^\s]+)', match.group(0))


def makefile_setup_recipe():
    lines = (ROOT / 'Makefile').read_text().splitlines()
    recipe = []
    in_setup = False
    for line in lines:
        if line == 'setup:':
            in_setup = True
            continue
        if in_setup:
            if line.startswith('\t'):
                recipe.append(line.strip())
            elif line.strip():
                break
    return recipe


class MakefileSetupPythonDepsTests(unittest.TestCase):
    def test_setup_installs_ci_pinned_python_test_deps(self):
        pins = ci_pinned_python_deps()
        self.assertTrue(pins, 'expected CI to pin Python test dependencies')
        recipe = '\n'.join(makefile_setup_recipe())
        self.assertIn('pip install', recipe)
        for pin in pins:
            self.assertIn(pin, recipe)
        # Deps must stay scoped to the repo-local venv: installing with
        # --user/--break-system-packages mutates the contributor's shared
        # user site and bypasses the externally-managed guard.
        self.assertIn('-m venv .venv', recipe)
        self.assertIn('.venv/bin/python -m pip install', recipe)
        self.assertNotIn('--break-system-packages', recipe)
        self.assertNotIn('--user', recipe)


if __name__ == '__main__':
    unittest.main()
