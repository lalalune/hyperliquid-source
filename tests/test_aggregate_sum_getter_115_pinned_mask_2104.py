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
import aggregate_sum_getter_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def tearDown(self):
        mod.MASK64 = (1 << 64) - 1
    def test_rebound_mask_ignored(self):
        obj = {"count": 2, "groups": [[5], [6, 7]]}
        mod.MASK64 = 0
        self.assertEqual(mod.aggregate_sum(obj), 18)
        mod.MASK64 = True
        self.assertEqual(mod.aggregate_sum(obj), 18)
    def test_evil_rand_cannot_mutate(self):
        groups = [[5], [6, 7]]
        class Evil:
            def __rand__(self, other):
                groups[1].append(1000)
                return other
        mod.MASK64 = Evil()
        self.assertEqual(mod.aggregate_sum({"count": 2, "groups": groups}), 18)
        self.assertEqual(groups, [[5], [6, 7]])
    def test_honest_unchanged(self):
        self.assertEqual(mod.aggregate_sum({"count": 2, "groups": [[5], [6, 7]]}), 18)
        self.assertEqual(mod.aggregate_sum({"count": 1, "groups": [[-1]]}), (1 << 64) - 1)
        self.assertEqual(mod.aggregate_sum({"count": 0, "groups": []}), 0)
if __name__ == "__main__":
    unittest.main()
