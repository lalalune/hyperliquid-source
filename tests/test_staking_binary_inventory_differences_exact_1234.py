"""Regression: staking-binary-inventory-differences checks.py differ() must refuse a duplicated differences.tsv start."""
import importlib.util, sys, types, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-staking-binary-inventory"
stub = types.SimpleNamespace(
    Decider=object, ME="me", ROOT=ROOT,
    read=lambda name: [{"starts": "0x1000", "here": "other"}, {"starts": "0x1000", "here": "me"}],
    differences=lambda saved: ({"0x1000"}, set()))
sys.modules["inventory"] = stub
spec = importlib.util.spec_from_file_location("staking_binary_inventory_differences_mod", PACKET / "checks.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
class DifferExact(unittest.TestCase):
    def test_duplicate_start_refused(self):
        with self.assertRaises(SystemExit):
            mod.differ([])
if __name__ == "__main__":
    unittest.main()
