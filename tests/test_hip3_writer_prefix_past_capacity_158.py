import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents'): sys.modules.setdefault(_n, types.ModuleType(_n))
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}
sys.modules.setdefault('artifacts', _a)

def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

m = load('hip3_disabled_state_codec_115')

class T(unittest.TestCase):
    def test_prefix_longer_than_capacity_refused(self):
        with self.assertRaises(ValueError): m.recon_writer(0, 2, b'abc')
        with self.assertRaises(ValueError): m.recon_writer(0, -1, b'')
    def test_writer_within_capacity_still_writes(self):
        self.assertEqual(m.recon_writer(0, 8, b''), (b'"Na"', (('escape', b'Na'),), 8))
if __name__ == '__main__': unittest.main()
