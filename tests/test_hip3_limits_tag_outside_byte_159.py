import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents'): sys.modules.setdefault(_n, types.ModuleType(_n))
_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}
sys.modules.setdefault('artifacts', _a)
sys.modules['elf_index'].sections = lambda *a: []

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

m = load('hip3_limits_schema_codec_115')

class T(unittest.TestCase):
    def test_tag_outside_byte_refused(self):
        copy = dict(m.COPIES[0])
        with self.assertRaises(ValueError):
            m.recon_serialize(copy, 0, {0x20: -1, 0x21: 1}, 4096, 5, None)
        with self.assertRaises(ValueError):
            m.recon_serialize(copy, 0, {0x20: 0, 0x21: 256}, 4096, 5, None)
    def test_byte_tags_still_serialize(self):
        out = m.recon_serialize(dict(m.COPIES[0]), 0, {0x20: 0, 0x21: 1}, 4096, 5, None)
        self.assertEqual(out[0], b'\x95'); self.assertEqual(out[2], 6)
if __name__ == '__main__': unittest.main()
