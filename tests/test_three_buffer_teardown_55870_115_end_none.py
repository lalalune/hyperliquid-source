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
import three_buffer_teardown_55870_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_end_none_is_null(self):
        want = [("sized_delete", "A", 0x1000, (0 - 0x1000) & mod.MASK64)]
        self.assertEqual(
            mod.teardown((0x1000, None), (None, None), (None, None), None),
            want)
        self.assertEqual(
            mod.teardown((0x1000, 0), (None, None), (None, None), None),
            want)
    def test_normal_and_bad_ends_unchanged(self):
        self.assertEqual(
            mod.teardown((0x1000, 0x1010), (None, None), (None, None), None),
            [("sized_delete", "A", 0x1000, 16)])
        self.assertEqual(
            mod.teardown((None, None), (0, 0), (None, None), None), [])
        for end in (False, 1.5, "0"):
            with self.assertRaises(ValueError):
                mod.teardown((0x1000, end), (None, None), (None, None), None)
if __name__ == "__main__":
    unittest.main()
