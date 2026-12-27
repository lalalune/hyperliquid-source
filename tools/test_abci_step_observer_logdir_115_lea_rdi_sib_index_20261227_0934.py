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
import abci_step_observer_logdir_115 as target
class T(unittest.TestCase):
    def test_indexed_sib_is_not_stack(self):
        self.assertEqual(target.lea_rdi(bytes.fromhex("488d7c2410"), 0), (16, True))
        self.assertEqual(target.lea_rdi(bytes.fromhex("488d7c0410"), 0), (16, False))
        self.assertEqual(target.lea_rdi(bytes.fromhex("488d7c4410"), 0), (16, False))
if __name__ == "__main__":
    unittest.main()
