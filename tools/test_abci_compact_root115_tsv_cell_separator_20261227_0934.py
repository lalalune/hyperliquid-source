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
import abci_compact_root115 as target
class T(unittest.TestCase):
    def test_separator_refused(self):
        with self.assertRaises(ValueError):
            target.tsv(["a", "b"], [["x\ty", "z"]])
        with self.assertRaises(ValueError):
            target.tsv(["a", "b"], [["x\ny", "z"]])
        with self.assertRaises(ValueError):
            target.tsv(["a\tb"], [["z"]])
    def test_control(self):
        self.assertEqual(target.tsv(["a", "b"], [["x", 1]]), b"a\tb\nx\t1\n")
if __name__ == "__main__":
    unittest.main()
