import importlib, importlib.util, os, sys, types, unittest
from pathlib import Path

_a=types.ModuleType('artifacts'); _a.ROOT=Path('.'); _a.check=lambda *a:None; _a.manifest_item=lambda *a:{}
_f=types.ModuleType('freeze_snapshot_115'); _f.SHA256='x'; _f.read_va=lambda *a:b''
sys.modules['artifacts']=_a; sys.modules['freeze_snapshot_115']=_f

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

m = load('clearinghouse_fields_115')

class T(unittest.TestCase):
    def test_nan_and_int_key_not_rendered(self):
        with self.assertRaises(ValueError): m.render({'x': float('nan')})
        with self.assertRaises(ValueError): m.render({'x': {1: 2}})
    def test_plain_evidence_still_renders(self):
        self.assertEqual(m.render({'fields':[{'index':0,'name':'meta'}]}),
                         b'{\n  "fields": [\n    {\n      "index": 0,\n      "name": "meta"\n    }\n  ]\n}\n')
if __name__ == '__main__': unittest.main()
