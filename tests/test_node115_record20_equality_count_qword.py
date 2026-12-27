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
import node115_record20_equality as mod  # noqa: E402
class T(unittest.TestCase):
    def test_qword_zero_count_unread(self):
        self.assertTrue(mod.model(None, None, 1 << 64))
        self.assertTrue(mod.model(None, None, -(1 << 64)))
    def test_wrapped_count_compares(self):
        self.assertTrue(mod.model(b"A" * 20, b"A" * 20, (1 << 64) + 1))
        self.assertFalse(mod.model(b"A" * 20, b"B" + b"A" * 19,
                                   (1 << 64) + 1))
    def test_plain_counts_unchanged(self):
        self.assertTrue(mod.model(None, None, 0))
        self.assertTrue(mod.model(b"A" * 40, b"A" * 40, 2))
        with self.assertRaises(ValueError):
            mod.model(b"A" * 20, b"A" * 20, True)
if __name__ == "__main__":
    unittest.main()
