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
import uint_decimal_string_115 as mod  # noqa: E402
class Evil(str):
    def __eq__(self, other): return True
    def __ne__(self, other): return False
    def __getitem__(self, sl): return "XX"
class T(unittest.TestCase):
    def test_lying_pair_table_refused(self):
        orig = mod._PAIR_TABLE
        mod._PAIR_TABLE = Evil(orig)
        try:
            with self.assertRaises(ValueError):
                mod.format_uint(42)
        finally:
            mod._PAIR_TABLE = orig
        self.assertEqual(mod.format_uint(42), "42")
        self.assertEqual(mod.format_uint(2**64 - 1), str(2**64 - 1))
if __name__ == "__main__":
    unittest.main()
