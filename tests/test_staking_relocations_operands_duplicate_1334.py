"""Regression: operands.py table() must refuse a duplicated field/census offset."""
import importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-vote-and-link-relocations-final"
def _need(ok, what):
    if not ok: raise ValueError(what)
sys.modules["engine"] = types.SimpleNamespace(need=_need)
spec = importlib.util.spec_from_file_location("operands_mod", PACKET / "operands.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class DuplicateOffset(unittest.TestCase):
    def test_duplicated_field_refused(self):
        field = [0, 2, -4, 0x2000, 0x1000, "cls", "read"]
        with tempfile.TemporaryDirectory() as t:
            here = Path(t) / "packet"; here.mkdir()
            (here / "comparison.json").write_text(json.dumps(
                {"records": [{"start": 0x3691520, "fields": [field, field]}]}))
            match = Path(t) / "RE-001-node115-staking-l1-vote"; match.mkdir()
            (match / "census.json").write_text(json.dumps({"records": [{"relocations": [
                {"offset": 0, "target_destination": 0x2000, "check": "constant", "symbol": "x"}]}]}))
            old = mod.HERE; mod.HERE = here
            try:
                with self.assertRaises(ValueError):
                    mod.table()
            finally:
                mod.HERE = old
if __name__ == "__main__":
    unittest.main()
