import importlib.util, os, pathlib, unittest
TOOL = "decimal_index_group_ratio_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_a_control(self):
        self.assertEqual(m.parse_decimal_u64(b"42"), (True, 42, b""))
        self.assertEqual(m.parse_decimal_u64(b"18446744073709551615"),
                         (True, (1 << 64) - 1, b""))
    def test_z_rebound_threshold(self):
        orig = m.OVERFLOW_THRESHOLD
        m.OVERFLOW_THRESHOLD = 1 << 70
        try:
            ok, value, rest = m.parse_decimal_u64(b"18446744073709551616")
        finally:
            m.OVERFLOW_THRESHOLD = orig
        self.assertFalse(ok)
        self.assertIsNone(value)
if __name__ == "__main__":
    unittest.main()
