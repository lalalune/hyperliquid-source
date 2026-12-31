import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents','foundation_millis','byte_progress'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections=lambda *a: []
sys.modules['fde_extents'].fde_extents=lambda *a:(None,[],None)
sys.modules['fde_extents'].eh_frame_records=lambda *a: []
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
m=load('binary_search_membership_5ad20_115')
class T(unittest.TestCase):
    def test_released_view_refuses_cleanly(self):
        view=memoryview(bytearray(b"a")); view.release()
        with self.assertRaisesRegex(ValueError, "contiguous"):
            m.present([(view, 1)], (b"a", 1))
    def test_live_record_still_present(self):
        self.assertTrue(m.present([(b"a", 1)], (b"a", 1)))
        self.assertFalse(m.present([(b"a", 1)], (b"b", 1)))
if __name__=='__main__': unittest.main()
