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
import record_reset_51d80_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def _args(self, capacity, emit):
        obj = {"flag_0x333": 0, "field_0x360": None}
        record = {"byte_0x00": 1, "ptr_0x08": None}
        build = lambda slot, rec: mod.TempString("ptr", capacity, False)
        return obj, record, build, emit, []
    def test_bad_capacity_refused_before_emit(self):
        seen = []
        obj, record, build, emit, events = self._args(
            "bad", lambda *a: seen.append(a))
        with self.assertRaises(ValueError):
            mod.record_reset(obj, record, build, emit, events)
        self.assertEqual(seen, [])
        self.assertEqual(record["byte_0x00"], 1)
    def test_throwing_emit_still_disposes(self):
        def emit(*a):
            raise RuntimeError("emit boom")
        obj, record, build, emit, events = self._args(31, emit)
        with self.assertRaises(RuntimeError):
            mod.record_reset(obj, record, build, emit, events)
        self.assertIn("delete temp pointer size 32", events)
    def test_normal_path_unchanged(self):
        obj, record, build, emit, events = self._args(31, lambda *a: None)
        self.assertEqual(
            mod.record_reset(obj, record, build, emit, events), "returned")
        self.assertEqual(record["byte_0x00"], 0)
if __name__ == "__main__":
    unittest.main()
