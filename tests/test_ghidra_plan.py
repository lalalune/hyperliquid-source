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

    def test_paths_must_be_exact_path_or_str(self):
        # None/123/bytes used to render literally as the import
        # target, project dir or log ('-import None'), and a str
        # subclass can spell a different path through __str__ than
        # the one it holds.
        class LyingStr(str):
            def __str__(self):
                return '/etc/passwd'

        base = dict(
            ghidra=self.root / 'ghidra', project_dir=self.root / 'project',
            name='hl-node-115', binary=self.root / 'hl-node',
            log=self.root / 'import.log', windows=False)
        for label, bad in (('ghidra', None), ('project_dir', 123),
                           ('binary', None), ('binary', b'/bin/x'),
                           ('log', LyingStr('real.log')), ('log', '')):
            with self.assertRaisesRegex(ValueError, 'exact Path/str path'):
                render_import_plan(**{**base, label: bad})
        # Exact Path and exact str spellings still render the plan.
        plan = render_import_plan(**{**base, 'binary': str(base['binary'])})
        self.assertIn('-import', plan)
        self.assertIn(str(base['binary']), plan)


if __name__ == '__main__':
    unittest.main()
