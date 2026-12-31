import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents'): sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules['elf_index'].sections = lambda *a: []
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}
sys.modules.setdefault('artifacts', _a)
_f=types.ModuleType('freeze_snapshot_115'); _f.SHA256='0'*64; _f.RELATIVE='x'; _f.TARGET=Path('.')
_f.read_va=lambda data,va,n: data[va:va+n]; _f.direct_calls=lambda *a: []; _f.fixed=lambda *a: None
_f.frame=lambda *a: None; _f.text=lambda data: (0x1000, bytes([0x48,0x89,0x48,0x28]))
sys.modules.setdefault('freeze_snapshot_115', _f)
sys.modules['fde_extents'].fde_extents=lambda *a: (None,[],None)
sys.modules['fde_extents'].eh_frame_records=lambda *a: ([],[])
sys.modules['fde_extents'].uleb=lambda *a: (0,0)
def load(name):
    root = Path(__file__).resolve().parents[1]
    for cand in (root/'tools', root/'green'/'tools', root/'orig'/'tools'):
        if (cand/(name+'.py')).is_file():
            sys.path.insert(0, str(cand)); break
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

m = load('crc32c_combine115')

class T(unittest.TestCase):
    def test_crc_past_u32_refused(self):
        with self.assertRaises(ValueError):
            m.crc32c_combine(1 << 32, 0, 0, [0] * 64)
        with self.assertRaises(ValueError):
            m.crc32c_combine_reference(0, 1 << 32, 0)
    def test_in_range_states_still_combine(self):
        self.assertEqual(m.crc32c_combine(1, 2, 0, [0] * 64), 3)
        self.assertEqual(m.crc32c_combine_reference(1, 2, 0), 3)

if __name__ == '__main__': unittest.main()
