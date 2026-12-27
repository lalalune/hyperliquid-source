"""Regression: exchange-parallel-user-flags replay must refuse a tampered records header/referents/offsets."""
import hashlib, importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-parallel-user-flags"
sys.modules.setdefault("byte_progress", types.SimpleNamespace(compare=lambda *a: {}))
spec = importlib.util.spec_from_file_location("exchange_parallel_user_flags_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class CensusExact(unittest.TestCase):
    def test_tampered_header_and_referents_refused(self):
        model = {"address": "0x1000", "bytes": 2, "body_sha256": hashlib.sha256(b"ab").hexdigest(),
                  "fields": [], "cfi": "", "lsda": "", "augmentation": None, "source_offset": 0, "extra": 1}
        rec = {"target_sha256": "0" * 64, "models": [model],
                "referents": [{"symbol": "bogus", "target": "0x0", "basis": "x"}]}
        old_doc, old_compare = mod.DOC, mod.compare
        mod.DOC = {"cases": [{"address": "0x1000"}]}
        mod.compare = lambda node, c, f: {k: model[k] for k in
                        ("address", "bytes", "body_sha256", "fields", "cfi", "lsda", "augmentation")}
        try:
            with self.assertRaises(SystemExit):
                mod.replay(None, rec, [{}])
        finally:
            mod.DOC, mod.compare = old_doc, old_compare
    def test_swapped_offsets_refused(self):
        models = [{"address": hex(0x1000 + 2 * i), "bytes": 2, "source_offset": 2 - 2 * i,
                    "body_sha256": hashlib.sha256(b).hexdigest(), "fields": [], "cfi": "", "lsda": "",
                    "augmentation": None} for i, b in enumerate((b"ab", b"cd"))]
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            (here / "records.json").write_text(json.dumps({"target_sha256": mod.SHA, "models": models, "referents": []}))
            (here / "bodies.bin").write_bytes(b"cdab")
            old = mod.HERE; mod.HERE = here
            try:
                with self.assertRaises(SystemExit):
                    mod.load()
            finally:
                mod.HERE = old
if __name__ == "__main__":
    unittest.main()
