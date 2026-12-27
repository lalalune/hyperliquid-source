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
m=load('group_stamp_115')
class T(unittest.TestCase):
    def test_beyond_count_group_not_aliased(self):
        beyond=[9,9]; groups=[[0],beyond]
        out=m.apply_group_stamp(1,groups,0,0)
        out["groups"][1][0]=99
        self.assertEqual(beyond,[9,9])
    def test_stamp_path_still_carries_values(self):
        out=m.apply_group_stamp(1,[[0],[9]],0,0)
        self.assertEqual(out["path"],"stamp")
        self.assertEqual(out["groups"][1],[9])
if __name__=='__main__': unittest.main()
