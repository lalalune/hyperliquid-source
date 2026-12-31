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
import statistics_shard_record_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_exponent_wraps_mod_32(self):
        self.assertEqual(mod.pick_shard(0xFFFFFFFF, 64), 0)
        self.assertEqual(mod.pick_shard(0xFFFFFFFF, 65), 1)
        self.assertEqual(mod.pick_shard(0xFFFFFFFF, 96), 0)
    def test_small_exponents_unchanged(self):
        self.assertEqual(mod.pick_shard(0xFFFFFFFF, 0), 0)
        self.assertEqual(mod.pick_shard(0xFFFFFFFF, 3), 7)
        self.assertEqual(mod.pick_shard(0xFFFFFFFF, 32), 0)
        self.assertEqual(mod.pick_shard(0xFFFFFFFF, 33), 1)
        with self.assertRaises(ValueError):
            mod.pick_shard(0xFFFFFFFF, True)
if __name__ == "__main__":
    unittest.main()
