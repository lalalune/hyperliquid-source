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
m=load('advance_max_raise_115')
class Evil:
    def __repr__(self): raise RuntimeError("boom")
class T(unittest.TestCase):
    def test_exploding_repr_refuses_cleanly(self):
        with self.assertRaises(ValueError): m.advance_past({0xD8: 1}, Evil())
        with self.assertRaises(ValueError): m.max_store({0xE0: Evil()}, 1)
    def test_leaves_still_apply(self):
        obj={0xD8: 5, 0xE0: 5}
        m.advance_past(obj, 5); self.assertEqual(obj[0xD8], 6)
        m.max_store(obj, 9); self.assertEqual(obj[0xE0], 9)
if __name__=='__main__': unittest.main()
