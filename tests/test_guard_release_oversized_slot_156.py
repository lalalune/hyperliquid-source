import importlib, importlib.util, os, sys, unittest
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

import struct
m = load('guard_release_5f0b5e0_115')
def slot(size):
    buf = bytearray(size)
    struct.pack_into("<Q", buf, 0, 2)
    buf[8] = 1
    return buf
class T(unittest.TestCase):
    def test_oversized_slot_refused_untouched(self):
        buf, mem = slot(17), bytearray([9, 9, 1, 9])
        with self.assertRaises(ValueError):
            m.guard_release(buf, mem)
        self.assertEqual((buf[8], mem[2]), (1, 1))
    def test_exact_slot_still_releases(self):
        buf, mem = slot(16), bytearray([9, 9, 1, 9])
        self.assertIsNone(m.guard_release(buf, mem))
        self.assertEqual((buf[8], mem[2]), (0, 0))
if __name__ == '__main__': unittest.main()
