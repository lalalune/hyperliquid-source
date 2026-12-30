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

m = load('evm_call_outcome_codec_115')

class T(unittest.TestCase):
    def test_name_past_fixstr_refused(self):
        with self.assertRaises(ValueError):
            m.recon_envelope(1, 0, 64, 0, None, names=(b'Ok', b'x' * 32))
    def test_default_name_still_serializes(self):
        out = m.recon_envelope(1, 0, 8, 0, None)
        self.assertEqual(out[0], b'\xa8OutOfGas'); self.assertEqual(out[2], 9)
if __name__ == '__main__': unittest.main()
