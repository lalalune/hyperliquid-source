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
import shared_release_52490_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_null_refcount_in_pad_panics(self):
        events = []
        with self.assertRaises(mod.CleanupPanic):
            mod.release(mod.Cell(1, None, 0x1000, 7), events, fail="first")
        self.assertTrue(any(e[0] == "cleanup-panic" for e in events))
    def test_destructor_fail_in_pad_still_panics(self):
        events = []
        with self.assertRaises(mod.CleanupPanic):
            mod.release(mod.Cell(1, 1, 0, 0), events,
                        fail={"first", "destructor"})
    def test_normal_release_unchanged(self):
        events = []
        self.assertEqual(mod.release(mod.Cell(1, 2, 0, 0), events),
                         "returned")
        self.assertEqual(mod.release(mod.Cell(2, None), []), "noop")
if __name__ == "__main__":
    unittest.main()
