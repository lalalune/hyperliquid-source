import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import tempfile
import doctor as d
class T(unittest.TestCase):
    def version(self, text):
        with tempfile.TemporaryDirectory() as td:
            home=Path(td); (home/'Ghidra').mkdir()
            (home/'Ghidra/application.properties').write_text(text)
            return d._ghidra_version(home)
    def test_whitespace_separator_spelling(self):
        self.assertEqual(self.version('application.version 11.4.2\n'),'11.4.2')
    def test_equals_spelling_still_reads(self):
        self.assertEqual(self.version('application.version=11.4.2\n'),'11.4.2')
if __name__=='__main__': unittest.main()
