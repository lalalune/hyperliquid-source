import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import registry_loss as r
class T(unittest.TestCase):
    def test_one_held_extent_supersedes_one_lost_id(self):
        w=lambda i:{'id':i,'target':'node115','start':16,'end':32}
        parents=[{'a':w('a'),'b':w('b')}]; merged={'c':w('c')}
        sup, real = r.superseded(['a','b'], parents, merged)
        self.assertEqual((len(sup), len(real)), (1, 1))
    def test_two_held_extents_supersede_both(self):
        w=lambda i:{'id':i,'target':'node115','start':16,'end':32}
        sup, real = r.superseded(['a','b'], [{'a':w('a'),'b':w('b')}], {'c':w('c'),'d':w('d')})
        self.assertEqual((sorted(sup), real), (['a','b'], []))
if __name__=='__main__': unittest.main()
