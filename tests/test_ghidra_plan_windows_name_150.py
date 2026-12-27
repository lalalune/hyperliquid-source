import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import tempfile
import ghidra_plan as g
class T(unittest.TestCase):
    def plan(self, name, windows):
        with tempfile.TemporaryDirectory() as td:
            home=Path(td); (home/'support').mkdir()
            (home/'support/analyzeHeadless.bat').write_text('')
            (home/'support/analyzeHeadless').write_text('')
            return g.render_import_plan(home, home/'proj', name, home/'bin', home/'log', windows=windows)
    def test_reserved_windows_project_name_refused(self):
        for name in ('CON', 'nul.gpr', 'hl-node.'):
            with self.assertRaises(ValueError):
                self.plan(name, True)
    def test_ordinary_name_still_renders(self):
        self.assertIn('hl-node-115', self.plan('hl-node-115', True))
        self.assertIn('CON', self.plan('CON', False))
if __name__=='__main__': unittest.main()
