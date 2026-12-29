import importlib.util, os, pathlib, unittest
TOOL = "mem_mapping_destructor_d4f70_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import struct
class _Env:
    def __init__(self): self.calls = []
    def munmap(self, ptr, length):
        self.calls.append((ptr, length)); return 0

class T(unittest.TestCase):
    def test_defect(self):
        mem = struct.pack("<QQ", (1 << 64) - 4096, 8192); env = _Env()
        with self.assertRaises(ValueError):
            m.mem_mapping_release(mem, 0, env)
        self.assertEqual(env.calls, [])
    def test_control(self):
        mem = struct.pack("<QQ", 4096, 4096); env = _Env()
        self.assertEqual(m.mem_mapping_release(mem, 0, env), 0)
        self.assertEqual(env.calls, [(4096, 4096)])

if __name__ == "__main__":
    unittest.main()
