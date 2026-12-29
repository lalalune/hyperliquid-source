import importlib.util, os, pathlib, unittest
TOOL = "hash_signature_tracker_record_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
from pathlib import Path as _P
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('artifacts', ROOT=_P('/tmp'), check=lambda *a, **k: None,
      manifest_item=lambda *a, **k: {'sha256': ''})
_stub('freeze_snapshot_115', RELATIVE='x', SHA256='x', TARGET=_P('/tmp'),
      direct_calls=lambda *a, **k: [], fixed=lambda *a, **k: None,
      read_va=lambda d, va, s: b'', relative_relocations=lambda d: {},
      rip_target=lambda *a, **k: 0, text=lambda d: (0, b''))
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.render({'a': '\ud800'})
        with self.assertRaises(ValueError):
            m.render({'\ud800': 'x'})
    def test_control(self):
        self.assertIn(b'"a": "x"', m.render({'a': 'x'}))

if __name__ == "__main__":
    unittest.main()
