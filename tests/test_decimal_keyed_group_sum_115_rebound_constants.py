import importlib.util, os, pathlib, unittest
TOOL = "decimal_keyed_group_sum_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_rebound_threshold_and_mask(self):
        saved = (m.OVERFLOW_THRESHOLD, m.U64_MAX)
        m.OVERFLOW_THRESHOLD = 1 << 70; m.U64_MAX = 0
        try:
            self.assertEqual(m.parse_decimal_u64(b"18446744073709551616")[0], False)
            self.assertEqual(m.keyed_group_sum(b"1", 1, [[(1, 5)]]), (True, 5))
        finally:
            m.OVERFLOW_THRESHOLD, m.U64_MAX = saved
    def test_control(self):
        self.assertEqual(m.parse_decimal_u64(b"18446744073709551615"), (True, (1<<64)-1, b""))
        self.assertEqual(m.keyed_group_sum(b"1", 1, [[(1, 5), (2, 7)]]), (True, 5))
if __name__ == "__main__": unittest.main()
