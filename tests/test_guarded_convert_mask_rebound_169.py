import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents','foundation_millis','byte_progress'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections=lambda *a: []
sys.modules['fde_extents'].fde_extents=lambda *a:(None,[],None)
sys.modules['fde_extents'].eh_frame_records=lambda *a: []
sys.modules['foundation_millis'].decode_export=lambda *a:{}
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); sys.modules.setdefault('artifacts',_a)
def load(name):
    root=Path(__file__).resolve().parents[1]
    for cand in (root/'tools', root/'green'/'tools', root/'orig'/'tools'):
        if (cand/(name+'.py')).is_file(): sys.path.insert(0,str(cand)); break
    override=os.environ.get('MODULE_PATH')
    if override:
        spec=importlib.util.spec_from_file_location(name,override); mod=importlib.util.module_from_spec(spec); sys.modules[name]=mod; spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
m=load('guarded_convert_52c80_115')
# differing slots: P = mem[first-24]; Q = mem[P]; field mem[Q+0x58]=0 -> flag 1
MEM={0x1000-24:0x2000, 0x2000:0x3000, 0x3000+0x58:0}
class Owner(dict):
    def __getitem__(self,k):
        m.MASK64=0
        return super().__getitem__(k)
def owner(cls=dict):
    return cls({"mutex_0x9c8":"mu","slot_0xb50":0x1000,"slot_0xb58":0x9999,"slot_0xb68":0x8888})
class T(unittest.TestCase):
    def test_owner_read_rebound_mask_still_selects(self):
        try:
            result=m.guarded_convert(owner(Owner),dict(MEM))
        finally:
            m.MASK64=(1<<64)-1
        self.assertEqual(result,0x3001)
    def test_ordinary_slots_unchanged(self):
        self.assertEqual(m.guarded_convert(owner(),dict(MEM)),0x3001)
if __name__=='__main__': unittest.main()
