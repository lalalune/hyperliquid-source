import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import run_tests as r
class T(unittest.TestCase):
    def test_empty_only_selection_is_an_error(self):
        with self.assertRaises(ValueError):
            r.select_files([Path('tests/test_a.py')], only=[])
    def test_named_only_still_selects(self):
        files=[Path('tests/test_a.py'),Path('tests/test_b.py')]
        self.assertEqual(r.select_files(files, only=['test_b.py']), [files[1]])
if __name__=='__main__': unittest.main()
