import importlib.util, os, pathlib, unittest
TOOL = "selector_inversion_wrapper_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.selector_inversion_wrapper(
                1, lambda *a: 0, link=1 << 64,
                source=(1, 16, 2, 24))
    def test_control(self):
        seen = []
        def selector(obj, index, rec1, rec2):
            seen.append((obj, index, rec1, rec2))
            return 1
        self.assertEqual(m.selector_inversion_wrapper(
            1, selector, link=0x1000, source=(1, 16, 2, 24)), 0)
        self.assertEqual(seen, [(0x1040, 1, (1, 8), (2, 16))])

if __name__ == "__main__":
    unittest.main()
