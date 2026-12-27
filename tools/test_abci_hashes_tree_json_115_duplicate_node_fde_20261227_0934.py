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
import abci_hashes_tree_json_115 as target
target.fixed = lambda *a: None
target.rip_target = lambda data, va, prefix, length: dict((v, t) for v, p, l, t in target.REFERENCES)[va]
target.read_va = lambda data, va, n: b"0x" if va == target.EMPTY_HEX else b"000102"
target.direct_calls = lambda data, t: [0x5025add, 0x5025c81] if t == target.NODE else []
class T(unittest.TestCase):
    def test_duplicate_node_fde_refused(self):
        fdes = [{"start": target.NODE, "end": target.NODE + 0x1000},
                {"start": target.NODE, "end": target.NODE + 0x2000}]
        with self.assertRaises(ValueError):
            target.bind(b"x", fdes)
    def test_unique_control(self):
        out = target.bind(b"x", [{"start": target.NODE, "end": target.NODE + 0x1000}])
        self.assertIn("node_writer", out)
if __name__ == "__main__":
    unittest.main()
