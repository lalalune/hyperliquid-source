import importlib.util, os, pathlib, unittest
TOOL = "ttl_runtime_methods_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        f = m.TtlCompactionFilter(None, 0, m.Clock(0))
        with self.assertRaises(ValueError):
            f.filter_v3(0, b"k", 3.0, b"1234")
        with self.assertRaises(ValueError):
            f.filter_v2(0, b"k", True, b"1234")
    def test_control(self):
        f = m.TtlCompactionFilter(None, 0, m.Clock(0))
        self.assertEqual(f.filter_v3(0, b"k", m.K_WIDE_COLUMN_ENTITY, b"1234"), (m.KEEP, None, False))
        self.assertEqual(f.filter_v2(0, b"k", m.K_VALUE, b"1234"), (m.KEEP, None, False))

if __name__ == "__main__":
    unittest.main()
