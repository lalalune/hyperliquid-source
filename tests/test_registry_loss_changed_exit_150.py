import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import contextlib, io
import registry_loss as r
class T(unittest.TestCase):
    def test_changed_only_pair_is_bad(self):
        old={'w1':{'id':'w1','start':1,'end':2}}; new={'w1':{'id':'w1','start':1,'end':3}}
        with contextlib.redirect_stdout(io.StringIO()):
            missing, changed = r.report('a -> b', old, new)
        self.assertEqual((missing, changed), ([], ['w1']))
    def test_identical_pair_is_clean(self):
        rows={'w1':{'id':'w1','start':1,'end':2}}
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(r.report('a -> b', rows, dict(rows)), ([], []))
if __name__=='__main__': unittest.main()
