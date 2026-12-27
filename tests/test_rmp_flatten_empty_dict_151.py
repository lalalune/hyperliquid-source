import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import rmp_signable_window as m
class T(unittest.TestCase):
    def flat(self,node):
        out=[]; m.flatten(node,(),out); return out
    def test_empty_dict_is_a_recorded_leaf(self):
        self.assertNotEqual(self.flat({'a':{}}),self.flat({'a':{'b':{}}}))
        self.assertEqual(self.flat({'a':{}}),[(('a',),{})])
    def test_scalar_leaves_unchanged(self):
        self.assertEqual(self.flat({'a':{'b':1},'c':'x'}),
                         [(('a','b'),1),(('c',),'x')])
if __name__=='__main__': unittest.main()
