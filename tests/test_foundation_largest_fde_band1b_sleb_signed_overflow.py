import importlib.util, os, pathlib, unittest
TOOL = "foundation_largest_fde_band1b"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(AssertionError):
            m.sleb(bytes.fromhex('80808080808080808001'), 0)
    def test_control(self):
        self.assertEqual(m.sleb(b'\x78', 0), (-8, 1))
        self.assertEqual(m.uleb(b'\x2a', 0), (42, 1))

if __name__ == "__main__":
    unittest.main()
