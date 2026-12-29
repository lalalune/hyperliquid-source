import importlib.util, os, pathlib, unittest
TOOL = "skiplist_holder_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_mutated_suffix_shifts_rescale_decimal_parse(self):
        orig = dict(m.SUFFIX_SHIFTS)
        m.SUFFIX_SHIFTS["K"] = 0
        m.SUFFIX_SHIFTS["M"] = 0
        try:
            self.assertEqual(m.parse_decimal("1K"), 1024)
            self.assertEqual(m.parse_decimal("2M"), 2 << 20)
        finally:
            m.SUFFIX_SHIFTS.clear(); m.SUFFIX_SHIFTS.update(orig)
    def test_well_formed_control(self):
        self.assertEqual(m.parse_decimal("42"), 42)
        self.assertEqual(m.parse_decimal("3G"), 3 << 30)
        self.assertEqual(m.parse_decimal(" 7k"), 7 << 10)
