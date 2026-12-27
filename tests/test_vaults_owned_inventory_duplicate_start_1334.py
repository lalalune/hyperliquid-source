"""Regression: vaults-owned verify.py extents() must refuse a duplicated start_va."""
import importlib.util, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-vaults-owned-inventory"
sys.modules["capstone"] = types.SimpleNamespace(Cs=object, CS_ARCH_X86=0, CS_MODE_64=0)
sys.modules["capstone.x86"] = types.SimpleNamespace(X86_OP_MEM=0, X86_REG_RIP=0)
sys.modules["x86_115"] = types.SimpleNamespace(load_image=lambda **k: None)
spec = importlib.util.spec_from_file_location("vaults_owned_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class DuplicateStart(unittest.TestCase):
    def test_duplicated_start_refused(self):
        with tempfile.TemporaryDirectory() as t:
            packet = Path(t) / "pkt"; packet.mkdir()
            (packet / "inventory.tsv").write_text("start_va\tend_va\n0x1000\t0x1100\n0x1000\t0x1200\n")
            old = mod.HERE; mod.HERE = Path(t) / "here"
            try:
                with self.assertRaises(ValueError):
                    mod.extents("pkt")
            finally:
                mod.HERE = old
if __name__ == "__main__":
    unittest.main()
