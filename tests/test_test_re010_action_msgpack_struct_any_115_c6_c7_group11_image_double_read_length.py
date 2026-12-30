import importlib.util, os, pathlib, unittest
TOOL = "test_re010_action_msgpack_struct_any_115_c6_c7_group11"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_sib = types.ModuleType("re010_action_msgpack_struct_any_115")
_sib.Fault = type("Fault", (Exception,), {})
_sib.decode = lambda img, va: types.SimpleNamespace(op="mov", w=32, a=("r", 0), b=("i", 0))
sys.modules["re010_action_msgpack_struct_any_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_read_length_validated(self):
        img = m._BufImg(bytes.fromhex("c7 c0 78 56 34 12"))
        for n in (-1, 17, 100, True, 4.0):
            with self.subTest(n=n):
                with self.assertRaises(ValueError):
                    img.read(0x1000, n)

    def test_control(self):
        img = m._BufImg(bytes.fromhex("c7 c0 78 56 34 12"))
        self.assertEqual(img.read(0x1000, 4), bytes.fromhex("c7 c0 78 56"))
        self.assertEqual(len(img.read(0x1000, 16)), 16)
        self.assertEqual(img.read(0x1000, 0), b"")

if __name__ == "__main__":
    unittest.main()
