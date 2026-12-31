"""Regression: abci-list-data verify.py must refuse a results.json census that does not add up."""
import importlib.util, json, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-list-data"
with tempfile.TemporaryDirectory() as _t:
    _stub = Path(_t) / "rerun.py"
    _stub.write_text(
        "def require(ok, text):\n"
        "    if not ok: raise SystemExit('FAIL: ' + text)\n"
        "def check(doc, blob, node, rel=None, decode=True):\n"
        "    return {'objects': 2, 'bytes': 10, 'slots': 1}\n"
        "class Node:\n"
        "    def relocations(self): return {}\n")
    _real = importlib.util.spec_from_file_location
    def _redirect(name, path, *a, **k):
        if name == "rerun_verify":
            return _real(name, _stub)
        return _real(name, path, *a, **k)
    importlib.util.spec_from_file_location = _redirect
    try:
        spec = _real("abci_list_data_mod", PACKET / "verify.py")
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    finally:
        importlib.util.spec_from_file_location = _real
mod.controls = lambda doc, blob, node, rel: 6
class ResultsCensus(unittest.TestCase):
    def test_bogus_kinds_refused(self):
        doc = {"target_sha256": "a" * 64, "records": [
            {"offset": 0, "size": 5, "reached_by": {}}, {"offset": 5, "size": 5, "reached_by": {}}]}
        results = {"target_sha256": "a" * 64, "records": 2, "bytes": 10, "pointer_slots": 1,
                   "kinds": {"x objects": 99, "x bytes": 10}, "owners": {"y objects": 2, "y bytes": 10},
                   "builds": {"z objects": 2, "z bytes": 10}, "extra": 1}
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "records.json").write_text(json.dumps(doc))
            (here / "results.json").write_text(json.dumps(results))
            (here / "data.bin").write_bytes(b"x" * 10)
            old = mod.HERE; mod.HERE = here
            try:
                with self.assertRaises(SystemExit):
                    mod.main()
            finally:
                mod.HERE = old
if __name__ == "__main__":
    unittest.main()
