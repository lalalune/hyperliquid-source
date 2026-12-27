import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_m=types.ModuleType('elf_index'); _m.sections=lambda d: []; sys.modules.setdefault('elf_index',_m)
_m=types.ModuleType('fde_extents'); _m.eh_frame_records=lambda d: []; sys.modules.setdefault('fde_extents',_m)

import types, unittest
import vault_amount_helper115 as v
def store(entries,cap,head):
    return types.SimpleNamespace(entries=entries,cap=cap,head=head)
class T(unittest.TestCase):
    def test_back_slice_last_zero(self):
        self.assertEqual(v.deque_find(store([(5,50),(0,111),(0,222)],3,2),set()),2)
    def test_back_slice_negative_first(self):
        self.assertEqual(v.deque_find(store([(5,50),(-1,9),(0,222)],3,2),set()),2)
    def test_front_unchanged(self):
        self.assertEqual(v.deque_find(store([(0,111),(0,222),(5,50)],3,0),set()),1)
if __name__=='__main__': unittest.main()
