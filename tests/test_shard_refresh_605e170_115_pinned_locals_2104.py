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
import shard_refresh_605e170_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def tearDown(self):
        mod.U64 = 0xFFFFFFFFFFFFFFFF
        mod.U32 = 0xFFFFFFFF
        mod.M31 = 0x7FFFFFFF
    def test_mutation_between_check_and_use(self):
        orig = mod.index_mask
        def evil_mask(shift):
            result = orig(shift)
            mod.U64 = 0
            return result
        mod.index_mask = evil_mask
        try:
            self.assertEqual(mod.refresh(0x1000, 4, 0xFF, 1), (5056, 31, 1))
        finally:
            mod.index_mask = orig
    def test_honest_unchanged(self):
        self.assertEqual(mod.refresh(0x1000, 4, 0xFF, 1), (5056, 31, 1))
        self.assertEqual(mod.index_mask(32), 0)
        self.assertEqual(mod.index_mask(33), 1)
        self.assertEqual(mod.park_miller_step(0), 0)
        mod.U64 = 0
        with self.assertRaises(ValueError):
            mod.refresh(0x1000, 4, 0xFF, 1)
if __name__ == "__main__":
    unittest.main()
