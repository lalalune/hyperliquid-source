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
m=load('pipeline_dispatch_115')
class T(unittest.TestCase):
    def test_scan_rebound_mask_still_passes_arg2(self):
        seen=[]
        def scan(obj): m.MASK64=0
        try:
            m.dispatch({0x10:5},"a",1,scan,lambda o,d,arg2,arg: seen.append(arg2))
        finally:
            m.MASK64=(1<<64)-1
        self.assertEqual(seen,[0x36d])
    def test_zero_flag_arg2_unchanged(self):
        seen=[]
        m.dispatch({0x10:5},"a",0,lambda o: None,lambda o,d,arg2,arg: seen.append(arg2))
        self.assertEqual(seen,[0x36d])
if __name__=='__main__': unittest.main()
