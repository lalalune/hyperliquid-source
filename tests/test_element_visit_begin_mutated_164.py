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
m=load('element_visit_reset_115')
class T(unittest.TestCase):
    def test_visit_rewriting_begin_still_empties(self):
        obj={0x00:9,0x08:0x1000,0x10:0x1180}
        def visit(ptr): obj[0x08]=0x9999
        self.assertEqual(m.element_visit_reset(obj,visit),[0x1000])
        self.assertEqual(obj[0x08],obj[0x10])
        self.assertEqual(obj[0x00],0)
    def test_ordinary_visit_still_works(self):
        obj={0x00:9,0x08:0x1000,0x10:0x1300}; seen=[]
        self.assertEqual(m.element_visit_reset(obj,seen.append),[0x1000,0x1180])
        self.assertEqual((obj[0x08],obj[0x10]),(0x1000,0x1000))
if __name__=='__main__': unittest.main()
