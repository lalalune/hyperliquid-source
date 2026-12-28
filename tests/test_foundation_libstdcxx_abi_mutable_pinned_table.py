import importlib.util, os, pathlib, unittest
TOOL = "foundation_libstdcxx_abi"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_section_identity_table_mutable(self):
        with self.assertRaises(TypeError):
            m._SECTION_IDENTITY[".text"] = (1, 6, 0, None, 0)
        with self.assertRaises(TypeError):
            del m._SECTION_IDENTITY[".text"]
    def test_control(self):
        self.assertEqual(len(m._SECTION_IDENTITY), 6)
        self.assertEqual(m._SECTION_IDENTITY[".dynsym"][0], 11)
        self.assertEqual(m._SECTION_IDENTITY[".text"], (1, 6, 0, None, 0))
if __name__ == "__main__": unittest.main()
