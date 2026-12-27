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
import record_string_vector_triple_5ae50_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_holder_cap_none_is_null(self):
        want = [("free_span", (0 - 0x1000) & mod.MASK64)]
        self.assertEqual(
            mod.destroy({"records": [], "begin": 0x1000, "cap": None}),
            want)
        self.assertEqual(
            mod.destroy({"records": [], "begin": 0x1000, "cap": 0}), want)
    def test_vector_cap_none_is_null(self):
        rec = {"v50": {"elems": [], "begin": 0x1000, "cap": None},
                "v38": {"elems": [], "begin": None, "cap": None},
                "v08": {"elems": [], "begin": None, "cap": None}}
        events = mod.destroy({"records": [rec], "begin": 0x2000,
                               "cap": 0x2070})
        self.assertEqual(events[0],
                         ("free_span", (0 - 0x1000) & mod.MASK64))
        self.assertEqual(events[-1], ("free_span", 0x70))
    def test_bad_cap_spellings_still_refused(self):
        for cap in (True, 1.5, "0"):
            with self.assertRaises(ValueError):
                mod.destroy({"records": [], "begin": 0x1000, "cap": cap})
if __name__ == "__main__":
    unittest.main()
