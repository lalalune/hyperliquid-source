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
m=load('batch_lookup_115')
class Evil:
    def __eq__(self,other): return True
    def __hash__(self): return 0
class T(unittest.TestCase):
    def test_eq_spelled_outcome_refuses(self):
        with self.assertRaises(ValueError):
            m.run_batch(1,set(),0,False,{},{0:Evil()},{},0,0)
    def test_genuine_status6_still_installs(self):
        records,counters,f10,ended=m.run_batch(1,set(),0,False,{},{0:"status6"},{},0,0)
        self.assertEqual(records,{0:(6,0,None)})
if __name__=='__main__': unittest.main()
