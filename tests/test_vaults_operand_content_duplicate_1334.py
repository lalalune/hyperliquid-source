"""Regression: vaults-operand current.py relocations() must refuse a duplicated offset/address."""
import importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-vaults-operand-content"
sys.modules["content"] = types.SimpleNamespace(EQ="eq", EXT="ext", LTO="lto", NONE="none", OK={"eq"},
                                               PATH="path", tailpath=lambda p: p, Image=object)
spec = importlib.util.spec_from_file_location("vaults_operand_current_mod", PACKET / "current.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class DuplicateRelocation(unittest.TestCase):
    def test_duplicated_offset_refused(self):
        with tempfile.TemporaryDirectory() as t:
            w = Path(t)
            for name, doc in (("RE-010-node115-vault-clone-51d10d0",
                               {"records": [{"start": 0x1000}],
                                "functions": [{"relocations": [{"offset": 0}, {"offset": 0}]}]}),
                              ("RE-010-node115-exchange-state-clones", {"models": []})):
                (w / name).mkdir(); (w / name / "records.json").write_text(json.dumps(doc))
            old = mod.W; mod.W = w
            try:
                with self.assertRaises(ValueError):
                    mod.relocations()
            finally:
                mod.W = old
if __name__ == "__main__":
    unittest.main()
