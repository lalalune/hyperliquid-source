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
m=load('options_string_parser_115')
class T(unittest.TestCase):
    def test_empty_nested_block_is_empty_map(self):
        self.assertEqual(m.parse("{}"),(0,"",{}))
        self.assertEqual(m.parse("{ }"),(0,"",{}))
        self.assertEqual(m.parse("{{}}"),(0,"",{}))
    def test_nonempty_and_bad_still_behave(self):
        self.assertEqual(m.parse("{a=1}"),(0,"",{"a":"1"}))
        self.assertNotEqual(m.parse("{;}")[0],0)
if __name__=='__main__': unittest.main()
