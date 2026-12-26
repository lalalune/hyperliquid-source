import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_m=types.ModuleType('artifacts'); _m.ROOT=Path("."); sys.modules.setdefault('artifacts',_m)
_m=types.ModuleType('elf_index'); _m.sections=lambda d: []; sys.modules.setdefault('elf_index',_m)
_m=types.ModuleType('fde_extents'); _m.fde_extents=lambda d: []; sys.modules.setdefault('fde_extents',_m)
_m=types.ModuleType('foundation_millis'); _m.decode_export=lambda *a: None; sys.modules.setdefault('foundation_millis',_m)

import unittest
import variant_cursor_static as v
class T(unittest.TestCase):
    def test_negative_disp_not_slot(self):
        texts={0x1000:'mov -0x30(%rsp),%rax',0x1008:'mov %rax,-0x30(%rsp)',0x1010:'mov 0x30(%rsp),%rax'}
        self.assertEqual(v.slot_reads_for(texts,0x20)[0x30],[0x1010])
if __name__=='__main__': unittest.main()
