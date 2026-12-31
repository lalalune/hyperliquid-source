"""Regression: vaults closing audit table() must refuse a wrong-width row."""
import importlib.util, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-closing-audit"
sys.modules["capstone"] = types.SimpleNamespace(x86=types.SimpleNamespace())
sys.modules["capstone.x86"] = types.SimpleNamespace()
for _name in ("byte_progress", "elf_index", "unwind_compare_115", "unwind_registry"):
    sys.modules.setdefault(_name, types.SimpleNamespace())
spec = importlib.util.spec_from_file_location("vaults_closing_audit_mod", PACKET / "audit.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class TableWidth(unittest.TestCase):
    def test_short_row_refused(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "functions.tsv").write_text(
                "start\tbytes\tstate\tmasked_fields\tother_outer_operands\tunwind\tlsda_bytes\n0x1000\t16\n")
            old = mod.HERE; mod.HERE = here
            try:
                with self.assertRaises(ValueError):
                    mod.table("functions.tsv")
            finally:
                mod.HERE = old
if __name__ == "__main__":
    unittest.main()
