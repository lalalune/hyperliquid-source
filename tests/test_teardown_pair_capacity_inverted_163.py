import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents','foundation_millis','byte_progress'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections=lambda *a: []
sys.modules['fde_extents'].fde_extents=lambda *a:(None,[],None)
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
m=load('teardown_pair_115')
class T(unittest.TestCase):
    def test_inverted_capacity_refused(self):
        with self.assertRaises(ValueError):
            m.release_storage({0x00:0x1000,0x10:0x800})
    def test_normal_window_still_sizes(self):
        self.assertEqual(m.release_storage({0x00:0x1000,0x10:0x1040}),(0x1000,0x40))
        self.assertIsNone(m.release_storage({0x00:0}))
if __name__=='__main__': unittest.main()
