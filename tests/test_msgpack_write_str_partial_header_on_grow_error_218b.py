import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m = load('msgpack_write_str_cf5d0_115')
import unittest

class T(unittest.TestCase):
    def test_bad(self):
        buf = m.Buffer(capacity=1)
        def boom(length, additional):
            raise RuntimeError('grow failed')
        with self.assertRaises(RuntimeError):
            m.write_str(buf, b'hello', boom)
        self.assertEqual(buf.length, 0)
        self.assertEqual(buf.bytes(), b'')
        self.assertEqual(buf.grow_requests, [])
    def test_ok(self):
        buf = m.Buffer(capacity=16)
        def never(length, additional):
            raise AssertionError('grow must not run')
        m.write_str(buf, b'hello', never)
        self.assertEqual(buf.bytes(), b'\xa5hello')
