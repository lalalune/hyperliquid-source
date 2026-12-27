import importlib, importlib.util, os, sys, types, unittest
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

m = load('msgpack_write_str_cf5d0_115')

class T(unittest.TestCase):
    def test_growth_resetting_length_refused(self):
        buf=m.Buffer(0,b''); calls=[0]
        def grow(length, additional):
            calls[0]+=1
            if calls[0]==1:
                buf.capacity=1; buf.data=bytearray(1)
            else:
                buf.capacity=100; buf.data=bytearray(100); buf.length=0
        with self.assertRaises(ValueError): m.write_str(buf, b'x'*40, grow)
    def test_pinned_growth_still_writes_str(self):
        buf=m.Buffer(0,b'')
        self.assertEqual(m.write_str(buf, b'hi', m.pinned_growth(buf)), (2,0))
        self.assertEqual(buf.bytes(), bytes([0xa2])+b'hi')
if __name__ == '__main__': unittest.main()
