import importlib, importlib.util, json, os, sys, tempfile, types, unittest
from pathlib import Path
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
sys.modules.setdefault('unwind_compare_115', types.SimpleNamespace(
    FIELDS=[], SHA256='0'*64))
m = load('unwind_registry')
class Target:
    fdes = {0x1000: {'lsda': None}}
    def frame(self, va): return {'cfa': b'1234', 'lsda': None}
def import_with(equal):
    tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name)
    ledger = root/'research/work-items/RE-011-i3917-bridge-unwind-objects/records.json'
    ledger.parent.mkdir(parents=True)
    ledger.write_text(json.dumps({'records': [{'start': '0x1000', 'equal': equal}]}))
    try:
        return m.import_ledgers(Target(), root)
    finally:
        tmp.cleanup()
class T(unittest.TestCase):
    def test_wrong_equal_keys_not_attested(self):
        merged = import_with({'cie': True, 'fde_instructions': True, 'other': True})
        self.assertNotIn(0x1000, merged)
    def test_exact_equal_keys_attested(self):
        merged = import_with({'cie': True, 'fde_instructions': True, 'lsda': True})
        self.assertEqual(merged[0x1000]['result'], 'equal')
if __name__ == '__main__': unittest.main()
