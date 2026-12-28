import importlib.util, os, pathlib, unittest
TOOL = "node115_const_hex_avx2_dispatch"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_e = types.ModuleType("elf_index")
_e.sections = lambda data: [{"type": 1, "address": 0x1000, "size": 0x100, "offset": 0, "name": ".text"}]
sys.modules["elf_index"] = _e
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_negative_read_size_refused(self):
        with self.assertRaises(ValueError):
            m._read_va(bytes(256), 0x1000, -1)
    def test_well_formed_control(self):
        self.assertEqual(m._read_va(bytes(range(256)), 0x1000, 4),
                         b"\x00\x01\x02\x03")
