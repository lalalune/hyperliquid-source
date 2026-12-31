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
import xxh3_hashlong_128b115 as mod  # noqa: E402
RAW = bytes((i * 7 + 3) & 255 for i in range(2400))
class T(unittest.TestCase):
    def test_wide_views_refused(self):
        for fmt in ("Q", "H", "I"):
            with self.assertRaises(ValueError):
                mod.hashlong_128b_default(memoryview(RAW).cast(fmt))
        with self.assertRaises(ValueError):
            mod.hashlong_128b_default(memoryview(RAW)[::2])
    def test_byte_spellings_unchanged(self):
        want = mod.hashlong_128b_default(RAW)
        self.assertEqual(mod.hashlong_128b_default(memoryview(RAW)), want)
        self.assertEqual(mod.hashlong_128b_default(bytearray(RAW)), want)
        self.assertEqual(mod.hashlong_128b_with_seed(RAW, 0), want)
    def test_bool_seed_refused(self):
        with self.assertRaises(ValueError):
            mod.hashlong_128b_with_seed(RAW, True)
if __name__ == "__main__":
    unittest.main()
