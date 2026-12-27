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
import refcount_increment_12a00_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def tearDown(self):
        mod.COUNT_OFFSET = 0x40
    def test_rebound_helper_ignored(self):
        orig = mod._count
        mod._count = lambda value: 999
        try:
            self.assertEqual(mod.refcount_increment(5), 6)
        finally:
            mod._count = orig
    def test_rebound_offset_refused(self):
        mod.COUNT_OFFSET = 0x48
        with self.assertRaises(ValueError):
            mod.refcount_increment(5)
    def test_honest_unchanged(self):
        self.assertEqual(mod.refcount_increment(0), 1)
        self.assertEqual(mod.refcount_increment((1 << 32) - 1), 0)
        self.assertEqual(mod.refcount_increment(-1), 0)
        with self.assertRaises(ValueError):
            mod.refcount_increment(True)
if __name__ == "__main__":
    unittest.main()
