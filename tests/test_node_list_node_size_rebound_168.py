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
m=load('node_list_teardown_5aff0_115')
class T(unittest.TestCase):
    def test_rebound_node_size_still_frees_16(self):
        holder={"nodes":[object()],"begin":0x1000,"count":1,"inline":False}
        old=m.NODE_SIZE; m.NODE_SIZE=999
        try:
            result=m.destroy(holder)
        finally:
            m.NODE_SIZE=old
        self.assertEqual(result,[("free",16),("zero",8),("free_span",8)])
    def test_ordinary_holder_unchanged(self):
        holder={"nodes":[object()],"begin":0x1000,"count":1,"inline":False}
        self.assertEqual(m.destroy(holder),[("free",16),("zero",8),("free_span",8)])
if __name__=='__main__': unittest.main()
