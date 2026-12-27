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

m = load('re015_spot_mark_codec_115')

class T(unittest.TestCase):
    def test_length_past_qword_refused(self):
        with self.assertRaises(ValueError): m.recon_serialize(0, m.MASK, m.MASK)
        with self.assertRaises(ValueError): m.recon_serialize(0, m.MASK + 1, 0)
    def test_valid_tag_still_serializes(self):
        data, grows, end, word = m.recon_serialize(1, 8, 0)
        self.assertEqual(data, bytes([0xa0 | 4]) + b'Mark'); self.assertEqual(end, 5)
if __name__ == '__main__': unittest.main()
