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

m = load('user_state_value_115')

class T(unittest.TestCase):
    def test_lone_surrogate_not_rendered(self):
        with self.assertRaises(ValueError): m.render({'x': '\ud800'})
        with self.assertRaises(ValueError): m.render({'\ud800': 1})
    def test_plain_evidence_still_renders(self):
        self.assertEqual(m.render({'fields': ['u', 'p']}),
                         b'{\n  "fields": [\n    "u",\n    "p"\n  ]\n}\n')
if __name__ == '__main__': unittest.main()
