"""The import plan must name the host shell it actually renders for."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from ghidra_plan import render_import_plan


class GhidraPlanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        support = self.root / 'ghidra' / 'support'
        support.mkdir(parents=True)
        (support / 'analyzeHeadless').touch()
        (support / 'analyzeHeadless.bat').touch()

    def render(self, name='hl-node-115', windows=False):
        return render_import_plan(
            self.root / 'ghidra', self.root / 'project', name,
            self.root / 'hl-node', self.root / 'import.log',
            windows=windows)

    def test_genuine_bool_selects_matching_shell(self):
        posix = self.render(windows=False)
        self.assertIn('analyzeHeadless ', posix)
        self.assertNotIn('PowerShell', posix)
        windows = self.render(windows=True)
        self.assertIn('analyzeHeadless.bat', windows)
        self.assertIn('PowerShell', windows)

    def test_non_bool_windows_refused(self):
        # "false" is truthy: it used to render the PowerShell/.bat
        # plan, naming a different host than the caller asked for.
        for windows in ('false', 'true', 1, 0, None):
            with self.assertRaisesRegex(ValueError, 'exact bool'):
                self.render(windows=windows)

    def test_name_must_be_exact_str(self):
        class Name(str):
            pass

        with self.assertRaisesRegex(ValueError, 'Invalid Ghidra project name'):
            self.render(name=Name('hl-node-115'))
        with self.assertRaisesRegex(ValueError, 'Invalid Ghidra project name'):
            self.render(name='../escape')


if __name__ == '__main__':
    unittest.main()
