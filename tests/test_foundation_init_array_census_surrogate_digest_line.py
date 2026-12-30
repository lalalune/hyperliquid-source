import importlib.util, os, pathlib, unittest
TOOL = "foundation_init_array_census"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(AssertionError):
            m.digest_lines(['\ud800'])
    def test_control(self):
        self.assertEqual(len(m.digest_lines(['slot x'])), 64)

if __name__ == "__main__":
    unittest.main()
