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
import tempfile
import abci_block_root115 as target
class T(unittest.TestCase):
    def test_non_finite_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "x.json"
            for v in (float("nan"), float("inf"), float("-inf")):
                with self.assertRaises(ValueError):
                    target.write_json(p, {"x": v})
            target.write_json(p, {"x": 1.5})
            self.assertIn("1.5", p.read_text())
if __name__ == "__main__":
    unittest.main()
