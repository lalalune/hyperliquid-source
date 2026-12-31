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
m=load('seq_time_entry_insert_55670_115')
def holder():
    return m.Holder(m.Node(123), 999, 5)
class T(unittest.TestCase):
    def test_bad_resolver_refuses_before_producer(self):
        events=[]; ran=[]
        def producer(node): ran.append(node); return (77, 3)
        with self.assertRaises(ValueError):
            m.insert(holder(), producer, None, lambda *a: 1, events)
        self.assertEqual(ran, []); self.assertEqual(events, [])
    def test_callable_resolver_still_inserts(self):
        events=[]
        out=m.insert(holder(), lambda node:(None,3), lambda h:42, lambda *a:1, events)
        self.assertEqual(out,1)
        self.assertIn(("resolver_call",999),events)
if __name__=='__main__': unittest.main()
