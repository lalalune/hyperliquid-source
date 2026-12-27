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
import copy  # noqa: E402
import node115_lu_miss as mod  # noqa: E402
class T(unittest.TestCase):
    def _rec(self, modes):
        # Minimal record reaching the census check is built by
        # mutating the module's own validated shape via the
        # exhibits/handler pins; instead drive the census arm
        # through a full record assembled from module constants.
        rec = {"answers": [], "args": [], "base_commit": "",
                "binary_bytes": mod.EXPECT_SIZE,
                "binary_sha256": mod.EXPECT_SHA,
                "corrections_to_earlier_packets": [],
                "directory": "", "exhibit_bytes": 246,
                "exhibit_strict": 62, "insert": {}, "modes": [],
                "null_cases": [], "record_layout": {},
                "worker_reentry": {},
                "exhibits": {}, "handler_fde": {
            "start": "0x%x" % mod.HANDLER_FDE[0],
            "end": "0x%x" % mod.HANDLER_FDE[1],
            "size_bytes": mod.HANDLER_FDE[1] - mod.HANDLER_FDE[0],
            "ret": "0x63d97af"},
            "census": {"handler_e8": mod.EXPECT_E8,
                        "handler_e8_modes": modes,
                        "handler_e9": 0, "handler_got": 0,
                        "handler_lea": 0, "rela_dyn_entries": 1},
            "census_e8_sites": ["0x%x" % (0x1000 + i)
                                for i in range(mod.EXPECT_E8)]}
        for name, start, stop, strict in mod.EXCERPTS:
            rec["exhibits"][name] = {"bytes": stop - start,
                "range": ["0x%x" % start, "0x%x" % stop],
                "strict": strict}
        return rec
    def test_negative_mode_refused(self):
        with self.assertRaises(ValueError):
            mod._validate_records(self._rec(
                {"(0, 0)": 1000, "(0, 1)": -832, "(1, 0)": 0}))
    def test_over_total_mode_refused(self):
        with self.assertRaises(ValueError):
            mod._validate_records(self._rec(
                {"(0, 0)": 169, "(0, 1)": -1, "(1, 0)": 0}))
    def test_valid_distribution_passes(self):
        rec = self._rec({"(0, 0)": 100, "(0, 1)": 68, "(1, 0)": 0})
        self.assertIs(mod._validate_records(rec), rec)
if __name__ == "__main__":
    unittest.main()
