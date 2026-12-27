import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import peer_comparisons as p
def packet(net_new):
    return {'packets':[{'work_item':'x','net_new':net_new,'rows':[
        {'start':'0x100','end':'0x110','registered_exact':[]},
        {'start':'0x200','end':'0x210','registered_exact':['a']}]}]}
class T(unittest.TestCase):
    def test_matching_range_ok(self):
        self.assertEqual(len(p.validate_overlap(packet(['0x100..0x110']))),2)
    def test_other_range_refused(self):
        with self.assertRaises(ValueError):
            p.validate_overlap(packet(['0x900..0x910']))
if __name__=='__main__': unittest.main()
