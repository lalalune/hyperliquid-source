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
import deaccum_leaf_115 as mod  # noqa: E402
class Evil(str):
    armed = False
    def __hash__(self): return hash(str(self))
    def __eq__(self, other): return bool(self.armed) and str(self) == other
    def __ne__(self, other): return not self.__eq__(other)
def shadow(record, field, value):
    evil = Evil(field)
    out = {evil: value}
    out.update(record)
    evil.armed = True
    return out
class T(unittest.TestCase):
    def test_gate_shadow_refused(self):
        element = shadow({"b5": 0, "80": 7, "88": 3}, "b5", 1)
        base = {"fb0": 100, "fb8": 50, "fc0": 7}
        with self.assertRaises(ValueError):
            mod.deaccumulate(base, element)
        self.assertEqual(base, {"fb0": 100, "fb8": 50, "fc0": 7})
    def test_counter_shadow_refused(self):
        base = shadow({"fb0": 100, "fb8": 50, "fc0": 7}, "fb0", 999)
        element = {"b5": 1, "80": 7, "88": 3}
        with self.assertRaises(ValueError):
            mod.deaccumulate(base, element)
        self.assertEqual([v for k, v in base.items() if type(k) is str and k == "fb0"], [100])
    def test_honest_unchanged(self):
        base = {"fb0": 100, "fb8": 50, "fc0": 7}
        self.assertTrue(mod.deaccumulate(base, {"b5": 1, "80": 7, "88": 3}))
        self.assertEqual(base, {"fb0": 96, "fb8": 47, "fc0": 6})
        self.assertFalse(mod.deaccumulate(base, {"b5": 0}))
if __name__ == "__main__":
    unittest.main()
