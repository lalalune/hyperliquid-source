import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path
for _n in ('elf_index','fde_extents'): sys.modules.setdefault(_n, types.ModuleType(_n))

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

m = load('re015_chain_codec_115')

class T(unittest.TestCase):
    def test_negative_tag_does_not_wrap_to_mainnet(self):
        with self.assertRaises(ValueError): m.recon_serialize(-1, 8, 0)
        with self.assertRaises(ValueError): m.recon_serialize(4, 8, 0)
    def test_valid_tag_still_serializes(self):
        data, grows, end, word = m.recon_serialize(2, 8, 0)
        self.assertEqual(data, bytes([0xa0|7])+b'Testnet'); self.assertEqual(end, 8)
if __name__ == '__main__': unittest.main()
