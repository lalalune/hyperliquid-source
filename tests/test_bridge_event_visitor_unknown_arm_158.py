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

m = load('bridge_event_name_codec_115')

class T(unittest.TestCase):
    def test_unknown_kind_or_form_refused(self):
        with self.assertRaises(ValueError): m.recon_visitor('bogus', 'result', b'Deposit')
        with self.assertRaises(ValueError): m.recon_visitor('str', 'bogus', b'Deposit')
    def test_known_visitor_still_classifies(self):
        self.assertEqual(m.recon_visitor('str', 'result', b'Deposit'), ('ok', 0, None, False))
if __name__ == '__main__': unittest.main()
