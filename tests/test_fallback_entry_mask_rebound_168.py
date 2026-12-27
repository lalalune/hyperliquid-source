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
m=load('fallback_lookup_52b60_115')
class T(unittest.TestCase):
    def test_callee_rebound_mask_still_loads_indexed_entry(self):
        obj={"array_0xd10":[111,222],"default_0xd08":333}
        def callee(query,index):
            m.ENTRY_INDEX_MASK=0
            return None
        try:
            result=m.fallback_lookup(obj,"q",1,callee)
        finally:
            m.ENTRY_INDEX_MASK=((1<<64)-1)>>3
        self.assertEqual(result,222)
    def test_ordinary_miss_unchanged(self):
        obj={"array_0xd10":[111,222],"default_0xd08":333}
        self.assertEqual(m.fallback_lookup(obj,"q",1,lambda q,i:None),222)
if __name__=='__main__': unittest.main()
