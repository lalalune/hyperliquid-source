import pathlib, sys, types, unittest, struct
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        if name == "ROOT":
            return pathlib.Path("/tmp")
        if name == "TARGET":
            return pathlib.Path("/tmp/x")
        if name == "SHA256":
            return "0" * 64
        if name == "RELATIVE":
            return "x"
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "artifacts", "freeze_snapshot_115"):
    sys.modules.setdefault(_n, _Stub(_n))
import basic_stats_factory_115 as target
class T(unittest.TestCase):
    def test_empty_pattern_at_end_fails(self):
        for mode in (0, 1, 5):
            self.assertEqual(target.submatch(mode, "", "abc", 3), -1)
    def test_controls(self):
        self.assertEqual(target.submatch(2, "", "abc", 3), 3)
        self.assertEqual(target.submatch(0, "", "abc", 2), 3)
        self.assertEqual(target.submatch(3, "", "abc", 3), -1)
if __name__ == "__main__":
    unittest.main()
