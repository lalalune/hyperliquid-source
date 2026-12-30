import importlib.util, os, pathlib, unittest
TOOL = "test_re007_json_identifier_reader_115_push_rsp"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
class _PatchedImage:
    pass
_sib = types.ModuleType("re007_json_identifier_reader_115")
_sib.PatchedImage, _sib.Machine, _sib.STACK_TOP = _PatchedImage, object, 0x8000
sys.modules["re007_json_identifier_reader_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_read_bounds_validated(self):
        img = m.CodeImage(bytes.fromhex("5458c3"))
        for va, n in ((m.VA - 8, 16), (m.VA, -1), (m.VA, 100), (m.VA, True), (True, 1), (m.VA, 4.0)):
            with self.subTest(va=va, n=n):
                with self.assertRaises(ValueError):
                    img.read(va, n)
    def test_control(self):
        img = m.CodeImage(bytes.fromhex("5458c3"))
        self.assertEqual(img.read(m.VA, 3), bytes.fromhex("5458c3"))
        self.assertEqual(img.read(m.VA + 3, 0), b"")

if __name__ == "__main__":
    unittest.main()
