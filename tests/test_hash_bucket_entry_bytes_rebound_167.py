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
m=load('hash_bucket_projection_115')
class T(unittest.TestCase):
    def test_rebound_entry_bytes_still_projects(self):
        expected=m.entry_address(0x1000, 1<<63, 560)
        def evil_hash(key):
            m.ENTRY_BYTES=1000
            return 1<<63
        try:
            result=m.project(0x1000, 0x1000+560, b"k", evil_hash)
        finally:
            m.ENTRY_BYTES=56
        self.assertEqual(result, expected)
    def test_ordinary_projection_unchanged(self):
        self.assertEqual(m.project(0x1000, 0x1000+560, b"k", lambda k: 1<<63),
                         m.entry_address(0x1000, 1<<63, 560))
if __name__=='__main__': unittest.main()
