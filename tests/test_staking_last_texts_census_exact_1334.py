"""Regression: staking-last-texts verify.py must refuse changed record metadata, not only changed bytes."""
import importlib.util, json, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3928-staking-last-texts"
with tempfile.TemporaryDirectory() as _t:
    _stub = Path(_t)
    (_stub / "build.py").write_text("require = lambda ok, msg: None\nliteral = lambda path, data: True\n")
    (_stub / "last.py").write_text(
        "import types\n"
        "data = types.SimpleNamespace(Node=object, check=lambda doc, blob, node, rel: {})\n"
        "data_controls = lambda doc, blob, node, rel: 0\n")
    _real = importlib.util.spec_from_file_location
    def _redirect(name, path, *a, **k):
        if name == "staking_last_texts_build":
            return _real(name, _stub / "build.py")
        if name == "staking_last_verify":
            return _real(name, _stub / "last.py")
        return _real(name, path, *a, **k)
    importlib.util.spec_from_file_location = _redirect
    try:
        spec = _real("staking_last_texts_mod", PACKET / "verify.py")
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    finally:
        importlib.util.spec_from_file_location = _real
class CensusExact(unittest.TestCase):
    def test_changed_metadata_refused(self):
        doc = json.loads((PACKET / "records.json").read_text())
        doc["extra"] = 1
        doc["records"][0]["build"] = "bogus"
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "records.json").write_text(json.dumps(doc))
            (here / "data.bin").write_bytes(b"x" * 60)
            old = mod.HERE; mod.HERE = here
            try:
                with self.assertRaises(SystemExit):
                    mod.main()
            finally:
                mod.HERE = old
if __name__ == "__main__":
    unittest.main()
