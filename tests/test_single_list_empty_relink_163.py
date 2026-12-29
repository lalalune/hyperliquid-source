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
m=load('single_list_sums_115')
class T(unittest.TestCase):
    def test_empty_relink_clears_chain(self):
        h=m.Header(); m.link(h,[m.Node({"a70":7,"a78":9})])
        self.assertEqual(m.sum_a70(h),7)
        m.link(h,[])
        self.assertEqual(m.sum_a70(h),0)
        self.assertEqual(m.sum_a78(h),0)
    def test_link_still_sums(self):
        h=m.Header(); m.link(h,[m.Node({"a70":3,"a78":4}),m.Node({"a70":5,"a78":6})])
        self.assertEqual((m.sum_a70(h),m.sum_a78(h)),(8,10))
if __name__=='__main__': unittest.main()
