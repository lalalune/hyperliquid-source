import importlib.util, os, pathlib, unittest
TOOL = "uint_decimal_string_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_digit_count_missizes_conversion(self):
        # 12345 converts to its five-digit decimal string;
        # rebinding the module-level _digit_count helper to
        # report one digit must not shrink the conversion to a
        # single non-digit character.
        original = m._digit_count
        m._digit_count = lambda value: 1
        try:
            self.assertEqual(m.format_uint(12345), "12345")
            self.assertEqual(m.format_uint(100), "100")
        finally:
            m._digit_count = original
    def test_well_formed_control(self):
        self.assertEqual(m.format_uint(0), "0")
        self.assertEqual(m.format_uint(9), "9")
        self.assertEqual(m.format_uint(10), "10")
        self.assertEqual(m.format_uint(12345), "12345")
        self.assertEqual(m.format_uint((1 << 64) - 1),
                         "18446744073709551615")
        self.assertEqual(m.format_uint(-1),
                         "18446744073709551615")
