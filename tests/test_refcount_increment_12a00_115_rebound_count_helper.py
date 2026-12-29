import importlib.util, os, pathlib, unittest
TOOL = "refcount_increment_12a00_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_count_helper_forges_increment(self):
        orig_count, orig_max = m._count, m.UINT32_MAX
        m._count = lambda count: 999
        m.UINT32_MAX = 0
        try:
            self.assertEqual(m.refcount_increment(41), 42)
        finally:
            m._count, m.UINT32_MAX = orig_count, orig_max
    def test_well_formed_control(self):
        self.assertEqual(m.refcount_increment(0), 1)
        self.assertEqual(m.refcount_increment(2 ** 32 - 1), 0)
        with self.assertRaises(ValueError):
            m.refcount_increment(True)
