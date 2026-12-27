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
import abci_hash_tree_115 as target
target.fixed = lambda *a: None
target.rip_target = lambda data, va, prefix, length: dict((v, t) for v, p, l, t in target.REFERENCES)[va]
target.relative_relocations = lambda data: dict(target.RELOCS)
target.read_va = lambda data, va, n: b"0123456789abcdef" if va == target.HEX_TABLE else b"hash error"
target.slot_calls = lambda data, slot: []
target.direct_calls = lambda data, t: []
def _fdes(extra=()):
    rows = [{"start": lo, "end": hi} for lo, hi in
            (target.TREE, target.GROW, target.DROP_ITER, target.ROOT_HASH)]
    return rows + list(extra)
class T(unittest.TestCase):
    def test_duplicate_selected_fde_refused(self):
        dup = {"start": target.TREE[0], "end": target.TREE[1] + 0x10}
        with self.assertRaises(ValueError):
            target.bind(b"x", _fdes([dup]))
    def test_unique_control(self):
        self.assertIn("tree", target.bind(b"x", _fdes()))
if __name__ == "__main__":
    unittest.main()
