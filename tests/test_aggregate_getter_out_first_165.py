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
m=load('aggregate_sum_getter_115')
class T(unittest.TestCase):
    def test_bad_out_refused_before_outer_walk(self):
        with self.assertRaises(ValueError): m.aggregate_sum_getter({}, {})
        with self.assertRaises(ValueError): m.aggregate_sum_getter({}, [])
    def test_valid_getter_still_stores(self):
        out=[None]
        outer={"field788":{"field30":{"count":1,"groups":[[9,1]]}}}
        self.assertEqual(m.aggregate_sum_getter(outer,out),1)
        self.assertEqual(out,[10])
if __name__=='__main__': unittest.main()
