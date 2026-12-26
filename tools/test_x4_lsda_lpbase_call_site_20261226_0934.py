import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_m=types.ModuleType('elf_index'); _m.sections=lambda d: []; _m.unwind_index=lambda d: []; sys.modules.setdefault('elf_index',_m)
_m=types.ModuleType('fde_extents'); _m.fde_extents=lambda d: []; _m.is_int3_fill=lambda *a: False; sys.modules.setdefault('fde_extents',_m)

import struct, unittest
import x4_drain_reachability_static as x
class T(unittest.TestCase):
    def test_lpbase_relative(self):
        # lpbase enc 0x03 (udata4 abs)=0x1100, ttype omit, cs enc uleb(0x01), len, entry st/ln/lp/act
        raw=bytes([0x03])+struct.pack('<I',0x1100)+bytes([0xff,0x01,4,0x10,5,0x20,0])
        x.sections=lambda d:[{'name':'.gcc_except_table','address':0x2000,'size':len(raw)}]
        x.read=lambda va,d,size=None:(va,raw)
        out=x.parse_lsda(b'',0x2000,0x1000)
        self.assertEqual(out['entries'],[{'start':'0x1110','end':'0x1115','landing_pad':'0x1120','action':0}])
if __name__=='__main__': unittest.main()
