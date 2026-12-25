"Offline checks of RE-001-node115-alt-dec25-linked-library-fields."
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-alt-dec25-linked-library-fields"
spec = importlib.util.spec_from_file_location("alt_dec25_linked_fields", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AltDec25LinkedLibraryFields(unittest.TestCase):
    def test_prediction_comparison_and_controls(self):
        result, rejected = verify.verify(self_test=True)
        self.assertEqual({k: result[k] for k in ("windows", "bytes", "fields", "gain", "whole")},
                         {"windows": 1493, "bytes": 1270630, "fields": 7190, "gain": 27672, "whole": 148})
        self.assertEqual(sum(rejected.values()), 10178)


if __name__ == "__main__":
    unittest.main()
