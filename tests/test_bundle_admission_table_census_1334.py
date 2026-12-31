"""Regression: bundle-admission verify.py must compare exactly blocks/gate/order tables."""
import hashlib, importlib.util, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-bundle-admission"
_tmp = tempfile.TemporaryDirectory(); _here = Path(_tmp.name)
(_here / "orders.rmp").write_bytes(b"raw")
(_here / "blocks.tsv").write_text("a\n"); (_here / "gate.tsv").write_text("b\n")
_blob = b"\x00" * 16
stub = types.SimpleNamespace(BLOCKS=[], blocks=lambda *a: "", gate=lambda *a: "", order=lambda *a: "",
    tables=lambda image, raw: {"blocks.tsv": "a\n", "gate.tsv": "b\n"},
    x=types.SimpleNamespace(load_image=lambda: types.SimpleNamespace(blob=_blob, offset=lambda at: 0),
                            Halt=Exception),
    CANCELS=_here, HERE=_here)
sys.modules["bundles115"] = stub
spec = importlib.util.spec_from_file_location("bundle_admission_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
mod.SHA256 = hashlib.sha256(_blob).hexdigest(); mod.CONTROLS = []
class TableCensus(unittest.TestCase):
    def test_missing_order_table_refused(self):
        with self.assertRaises(SystemExit):
            mod.main()
if __name__ == "__main__":
    unittest.main()
