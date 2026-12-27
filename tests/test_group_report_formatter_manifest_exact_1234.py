"""Regression: group-report-formatter verify.py must refuse a duplicated/truncated MANIFEST.sha256."""
import hashlib, importlib.util, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-group-report-formatter-115"
spec = importlib.util.spec_from_file_location("group_report_verify_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class ManifestExact(unittest.TestCase):
    def test_duplicate_and_missing_entries_refused(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            # a wrong duplicate first (silently overwritten before) and one entry dropped
            tampered = ["0" * 64 + "  verify.py"] + lines[:-1]
            (here / "MANIFEST.sha256").write_text("\n".join(tampered) + "\n")
            old = mod.PACKET; mod.PACKET = here
            try:
                with self.assertRaises(SystemExit):
                    mod.manifest_entries()
            finally:
                mod.PACKET = old
if __name__ == "__main__":
    unittest.main()
