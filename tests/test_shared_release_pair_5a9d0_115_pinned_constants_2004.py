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
import shared_release_pair_5a9d0_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def tearDown(self):
        mod.SENTINEL = 0x100000001
        mod.MASK64 = (1 << 64) - 1
        mod.MASK32 = (1 << 32) - 1
        mod.DESTROY_HELPER = 0x5D35070
    def test_rebound_constants_refused(self):
        mod.SENTINEL = 1
        with self.assertRaises(ValueError):
            mod.release_control(1, True)
        self.tearDown(); mod.MASK32 = 0
        with self.assertRaises(ValueError):
            mod.release_control(2, True)
        self.tearDown(); mod.DESTROY_HELPER = 0x414141
        with self.assertRaises(ValueError):
            mod.release_control(1, True)
        self.tearDown(); mod.MASK64 = (1 << 32) - 1
        with self.assertRaises(ValueError):
            mod.release_counted_array(1, [2], True)
    def test_honest_unchanged(self):
        self.assertEqual(mod.release_control(None, True), [("skip_null",)])
        self.assertEqual(mod.release_control(0x100000001, True),
                         [("zero_count",), ("call_vtable_slot_0x10",),
                          ("call_vtable_slot_0x18",)])
        self.assertEqual(mod.release_control(1, True),
                         [("decrement_plain", 1),
                          ("call_destroy_helper", 0x5D35070)])
        self.assertEqual(mod.release_vector([], True), [])
if __name__ == "__main__":
    unittest.main()
