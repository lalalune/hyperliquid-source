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
m=load('distinct_sum_getter_115')
class T(unittest.TestCase):
    def test_head_in_chain_ends_walk(self):
        node={"count":1,"groups":[[(7,10)]]}
        head={"chain":[],"count":1,"groups":[[(9,99)]]}
        head["chain"]=[head,node]
        self.assertEqual(m.distinct_sum(head),0)
        head2={"chain":[],"count":1,"groups":[[(9,99)]]}
        head2["chain"]=[node,head2,{"count":1,"groups":[[(8,50)]]}]
        self.assertEqual(m.distinct_sum(head2),10)
    def test_ordinary_chain_still_sums(self):
        head={"chain":[{"count":1,"groups":[[(7,10),(7,99),(9,1)]]}]}
        self.assertEqual(m.distinct_sum(head),11)
if __name__=='__main__': unittest.main()
