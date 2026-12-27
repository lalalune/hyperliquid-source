"""Regression: unwind-sweep-abci verify.py must refuse a duplicated compiled.jsonl start."""
import importlib.util, json, sys, tempfile, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-abci-list"
sys.modules.setdefault("unwind_registry", types.SimpleNamespace(uc=types.SimpleNamespace(), require=lambda ok, *a: None))
spec = importlib.util.spec_from_file_location("unwind_sweep_abci_mod", PACKET / "verify.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class CompiledExact(unittest.TestCase):
    def test_duplicate_start_refused(self):
        with tempfile.TemporaryDirectory() as t:
            here = Path(t)
            rows = [{"start": 0x1000, "build": "a"}, {"start": 0x1000, "build": "b"}]
            (here / "compiled.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
            old = mod.HERE; mod.HERE = here
            try:
                with self.assertRaises(SystemExit):
                    mod.compiled()
            finally:
                mod.HERE = old
if __name__ == "__main__":
    unittest.main()
