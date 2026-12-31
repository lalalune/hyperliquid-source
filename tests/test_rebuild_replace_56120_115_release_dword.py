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
import rebuild_replace_56120_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def test_release_wrapped_zero(self):
        ref = mod.Ref("x", 0xffffffff); events = []
        mod.incref(ref, events)
        self.assertEqual(ref.owners, 0)
        mod.release(ref, events)
        self.assertEqual(ref.owners, 0xffffffff)
        self.assertFalse(ref.destroyed)
        self.assertEqual(events, [("incref", "x"), ("release", "x")])
    def test_release_wide_spelling(self):
        ref = mod.Ref("y", 0x100000001); events = []
        mod.release(ref, events)
        self.assertEqual(ref.owners, 0)
        self.assertTrue(ref.destroyed)
        self.assertEqual(events, [("release", "y"), ("destroy", "y")])
    def test_release_ordinary(self):
        ref = mod.Ref("z", 2); events = []
        mod.release(ref, events)
        self.assertEqual((ref.owners, ref.destroyed), (1, False))
        mod.release(ref, events)
        self.assertEqual((ref.owners, ref.destroyed), (0, True))
if __name__ == "__main__":
    unittest.main()
