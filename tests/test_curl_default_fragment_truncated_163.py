import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('curl_options_static')
def body(n):
    b=bytearray(n); b[0x47:0x49]=b'\x48\xb9'; b[0x55:0x57]=b'\x48\xb9'; return b
class T(unittest.TestCase):
    def test_truncated_body_is_refused(self):
        with self.assertRaises(ValueError): m.default_fragment(bytes(body(0x58)))
    def test_whole_body_still_spells_fragment(self):
        b=body(0x5f); frag=b' --max-time 300'
        b[0x57:0x5f]=frag[:8]; b[0x49:0x51]=bytes([frag[7]])+frag[8:]
        self.assertEqual(m.default_fragment(bytes(b)),frag)

if __name__=='__main__': unittest.main()
