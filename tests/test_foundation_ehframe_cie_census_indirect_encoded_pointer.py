import importlib.util, os, pathlib, unittest
TOOL = "foundation_ehframe_cie_census"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        import struct
        with self.assertRaises(m.CheckError):
            m.read_encoded(struct.pack('<i', 16), 0, 0x9b, 0x1000)
    def test_control(self):
        import struct
        self.assertEqual(m.read_encoded(struct.pack('<i', 16), 0, 0x1b, 0x1000), (0x1010, 4))

if __name__ == "__main__":
    unittest.main()
