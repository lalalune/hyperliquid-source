import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import build_provenance as b
def rec(n):
    return {'facts':[{'key':'comment','label':'exact','value':'GCC'}]*n}
class T(unittest.TestCase):
    def test_duplicate_drop_is_diff(self):
        removed,added=b.diff(rec(2),rec(1))
        self.assertEqual(len(removed),1); self.assertEqual(added,[])
if __name__=='__main__': unittest.main()
