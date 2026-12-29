import importlib.util, os, pathlib, unittest
TOOL = "binary_search_membership_5ad20_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.present([(b'a', 1)], (b'a', (1 << 64) + 1))
    def test_control(self):
        self.assertTrue(m.present([(b'a', 1)], (b'a', 1)))

if __name__ == "__main__":
    unittest.main()
