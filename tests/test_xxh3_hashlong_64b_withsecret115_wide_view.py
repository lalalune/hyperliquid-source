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
import xxh3_hashlong_64b_withsecret115 as mod  # noqa: E402
RAW = bytes((i * 7 + 3) & 255 for i in range(2400))
SEC = bytes((i * 11 + 5) & 255 for i in range(1536))
class T(unittest.TestCase):
    def test_wide_data_and_secret_refused(self):
        with self.assertRaises(ValueError):
            mod.hashlong_64b_with_secret(memoryview(RAW).cast("Q"),
                                         mod.KSECRET)
        with self.assertRaises(ValueError):
            mod.hashlong_64b_with_secret(bytes(300),
                                         memoryview(SEC).cast("Q"))
        with self.assertRaises(ValueError):
            mod.hashlong_64b_with_secret(memoryview(RAW)[::2], mod.KSECRET)
    def test_byte_spellings_unchanged(self):
        want = mod.hashlong_64b_with_secret(RAW, SEC)
        self.assertEqual(
            mod.hashlong_64b_with_secret(memoryview(RAW), memoryview(SEC)),
            want)
        self.assertEqual(
            mod.hashlong_64b_with_secret(bytearray(RAW), bytearray(SEC)),
            want)
if __name__ == "__main__":
    unittest.main()
