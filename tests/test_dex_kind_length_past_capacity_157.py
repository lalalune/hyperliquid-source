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

m = load('dex_kind_state_codec_115')

class T(unittest.TestCase):
    def test_length_past_capacity_refused(self):
        with self.assertRaises(ValueError):
            m.recon_serialize({'prefix': False}, 0, {0: m.NICHE_MAIN}, 0, 5, None)
    def test_full_vec_still_grows_and_serializes(self):
        data, log, end, result = m.recon_serialize({'prefix': False}, 0, {0: m.NICHE_MAIN}, 0, 0, None)
        self.assertIn(('grow', 0, 1), log); self.assertEqual(result[0], m.OK_WORD)
if __name__ == '__main__': unittest.main()
