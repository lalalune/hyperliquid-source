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

m = load('emulated_clock_options_115')

class Wrapped:
    def sleep_for_microseconds(self, us): raise AssertionError(us)
class T(unittest.TestCase):
    def clock(self):
        return m.EmulatedClockOptions(Wrapped(), mock_sleep=True)
    def test_negative_sleep_refused(self):
        c = self.clock()
        with self.assertRaises(ValueError):
            c.sleep_for_microseconds(-5)
        self.assertEqual((c.offset_us, c.sleep_count), (0, 0))
    def test_positive_sleep_still_advances(self):
        c = self.clock()
        c.sleep_for_microseconds(5)
        self.assertEqual((c.offset_us, c.sleep_count), (5, 1))

if __name__ == '__main__': unittest.main()
