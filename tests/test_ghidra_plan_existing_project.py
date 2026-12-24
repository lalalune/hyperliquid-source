"""Controls for the existing-Ghidra-project refusal in the import plan.

A Ghidra project is the .gpr file plus its .rep repository directory:
checking only the .gpr let a plan reimport into an existing .rep
repository (project data whose .gpr was moved or deleted), which is
the overwrite the refusal exists to prevent.
"""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import ghidra_plan

SHA = 'a' * 64
NAME = f'hl-node-115-{SHA[:12]}'


class ExistingProjectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ghidra = self.root / 'ghidra'
        (self.ghidra / 'support').mkdir(parents=True)
        (self.ghidra / 'support/analyzeHeadless').write_text('')
        self.project_dir = self.root / 'work/ghidra'
        self.project_dir.mkdir(parents=True)

    def run_main(self):
        out = io.StringIO()
        with mock.patch.object(ghidra_plan, 'ROOT', self.root), \
                mock.patch.object(ghidra_plan, 'locate_ghidra',
                                  lambda: self.ghidra), \
                mock.patch.object(ghidra_plan, 'manifest_item',
                                  lambda root, rel: {'sha256': SHA, 'size': 6}), \
                mock.patch.object(ghidra_plan, 'check', lambda *a: None), \
                mock.patch.object(sys, 'argv',
                                  ['ghidra_plan.py', '--release', '115']), \
                contextlib.redirect_stdout(out):
            ghidra_plan.main()
        return out.getvalue()

    def test_existing_rep_repository_is_refused(self):
        (self.project_dir / (NAME + '.rep')).mkdir()
        with self.assertRaisesRegex(SystemExit, 'Existing Ghidra project'):
            self.run_main()

    def test_existing_gpr_is_refused(self):
        (self.project_dir / (NAME + '.gpr')).write_text('')
        with self.assertRaisesRegex(SystemExit, 'Existing Ghidra project'):
            self.run_main()

    def test_fresh_project_still_plans(self):
        self.assertIn(NAME, self.run_main())


if __name__ == '__main__':
    unittest.main()
