import importlib.util, os, pathlib, unittest
TOOL = "blob_file_report_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_huge_int_refused_not_overflow_crash(self):
        with self.assertRaises(ValueError):
            m.format_double(10 ** 400)
    def test_control(self):
        self.assertEqual(m.format_double(1.5), "1.5")
        self.assertIn("amplification: 0\n", m.report([]))
if __name__ == "__main__":
    unittest.main()
