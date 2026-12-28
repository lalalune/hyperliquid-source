import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m = load('zstd_streaming115')
import unittest

def make(cls, closed):
    obj = cls.__new__(cls)
    for name in cls.__slots__:
        setattr(obj, name, None)
    obj.max_output_len = 16
    obj._in_data = None
    obj._in_size = 0
    obj._in_pos = 0
    obj._closed = closed
    return obj

class T(unittest.TestCase):
    def test_bad(self):
        calls = []
        orig = m.compress_stream2
        m.compress_stream2 = lambda *a: calls.append(a) or (0, 0, 0)
        try:
            s = make(m.StreamingCompress, True)
            with self.assertRaises(ValueError):
                s.compress(b'hello', 5, bytearray(16))
            self.assertEqual(calls, [])
            self.assertIsNone(s._in_data)
        finally:
            m.compress_stream2 = orig
    def test_ok(self):
        orig = m.compress_stream2
        m.compress_stream2 = lambda *a: (0, 3, 5)
        try:
            s = make(m.StreamingCompress, False)
            out = bytearray(16)
            self.assertEqual(s.compress(b'hello', 5, out), (0, 3))
        finally:
            m.compress_stream2 = orig
