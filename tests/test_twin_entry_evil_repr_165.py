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
m=load('twin_entry_sum_getters_115')
class Evil:
    def __repr__(self): raise RuntimeError("boom")
class T(unittest.TestCase):
    def test_exploding_repr_refuses_cleanly(self):
        with self.assertRaises(ValueError): m.leaf_value(Evil())
        with self.assertRaises(ValueError): m.getter_a([{"f10":Evil(),"e50":1}])
        with self.assertRaises(ValueError): m.getter_b([{"f10":0,"e50":Evil()}])
    def test_getters_still_sum(self):
        self.assertEqual(m.leaf_value(0),62)
        self.assertEqual(m.getter_a([{"f10":0,"e50":5}]),62)
        self.assertEqual(m.getter_b([{"f10":0,"e50":5}]),5)
if __name__=='__main__': unittest.main()
