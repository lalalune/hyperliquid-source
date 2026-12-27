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
m=load('map_serializer_7630_115')
def entry(**kw):
    base={"verification":0,"flags":0,"type":21,"name":"a","value":"1","serialize_error":0,"rec_d9_bit0":False,"rec_d9_bit7":False}
    base.update(kw); return base
class T(unittest.TestCase):
    def test_missing_read_fields_refuse(self):
        e=entry(); del e["rec_d9_bit0"]
        with self.assertRaises(ValueError): m.serialize_map([e],opts_plus04=1)
        e=entry(); del e["serialize_error"]
        with self.assertRaises(ValueError): m.serialize_map([e])
    def test_complete_entry_still_serializes(self):
        self.assertEqual(m.serialize_map([entry()]),(0,"a=1; "))
        self.assertEqual(m.serialize_map([{"verification":4}]),(0,""))
if __name__=='__main__': unittest.main()
