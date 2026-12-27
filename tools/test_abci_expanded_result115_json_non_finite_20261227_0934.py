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
import abci_expanded_result115 as target
class T(unittest.TestCase):
    def test_non_finite_refused(self):
        for v in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                target.json_bytes({"x": v})
    def test_finite_unchanged(self):
        out = target.json_bytes({"x": 1.5})
        self.assertIn(b"1.5" if isinstance(out, bytes) else "1.5", out)
if __name__ == "__main__":
    unittest.main()
