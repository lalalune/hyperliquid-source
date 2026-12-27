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
m=load('ttl_option_maps_115')
class T(unittest.TestCase):
    def test_empty_map_has_no_pack_source(self):
        self.assertEqual(m.pack_source(m.EMPTY_MAP),"none")
        self.assertIsNone(m.entry_for(m.EMPTY_MAP))
    def test_known_and_unknown_still_behave(self):
        self.assertEqual(m.pack_source(0x6509440),"immediate")
        with self.assertRaises(KeyError): m.pack_source(0x1234)
if __name__=='__main__': unittest.main()
