import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11387-json-dependency-lock"
spec = importlib.util.spec_from_file_location("i11387_json_lock", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class JsonDependencyLock(unittest.TestCase):
    def test_pins_and_linked_body_non_regression(self):
        doc = json.loads((PACKET / "records.json").read_text())
        totals = verify.verify(doc)
        self.assertEqual(set(totals), {"library/", "native/"})

    def test_corruption_controls(self):
        self.assertEqual(verify.self_test(), 5)


if __name__ == "__main__":
    unittest.main()
