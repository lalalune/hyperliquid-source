"""Regression: state-file-start uses tables must refuse duplicate rows."""
import importlib.util, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i11358-state-file-start"
sys.modules.setdefault("x86_115", types.SimpleNamespace())
spec = importlib.util.spec_from_file_location("state_file_start_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class CensusExact(unittest.TestCase):
    def test_duplicate_readme_row_refused(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "README.md").write_text("| exchange 1 | `x` | Read |\n| exchange 1 | `x` | Advanced |\n")
            old = mod.HERE; mod.HERE = here
            try:
                with self.assertRaises(SystemExit):
                    mod.uses_of_readme()
            finally:
                mod.HERE = old
    def test_duplicate_source_row_refused(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t); src = root / "src/hl-node/src"; src.mkdir(parents=True)
            (src / "state_start.rs").write_text(
                "pub fn uses() { let exchange = |x| match x { 1 => Use::Read, 1 => Use::Advanced, _ => Use::Kept };"
                " let locus = |x| match x { _ => Use::Kept }; }")
            old = mod.ROOT; mod.ROOT = root
            try:
                with self.assertRaises(SystemExit):
                    mod.uses_of_source()
            finally:
                mod.ROOT = old
if __name__ == "__main__":
    unittest.main()
