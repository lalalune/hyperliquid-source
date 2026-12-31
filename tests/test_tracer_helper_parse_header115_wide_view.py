import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
from array import array  # noqa: E402
import tracer_helper_parse_header115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_wide_view_refused(self):
        with self.assertRaises(ValueError):
            mod.Status(2, memoryview(array("H", [0x6261])))
        with self.assertRaises(ValueError):
            mod.Status(2, memoryview(bytearray(b"abcd")).cast("I"))
    def test_byte_spellings_unchanged(self):
        self.assertEqual(mod.Status(2, b"ab").message, b"ab")
        self.assertEqual(mod.Status(2, memoryview(b"ab")).message, b"ab")
        self.assertEqual(mod.Status(2, bytearray(b"ab")).message, b"ab")
if __name__ == "__main__":
    unittest.main()
