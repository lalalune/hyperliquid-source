import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-owner-corrections-2"


class AllocOwnerCorrections2(unittest.TestCase):
    def test_registry_owners_and_proofs_hold(self):
        out = subprocess.run([sys.executable, str(PACKET / "correct.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("total 18 windows 10821 bytes; 0 changed in this run", out.stdout)
        self.assertIn("withdrawn 0x5863ab0 1455 bytes, registered as action-dispatch", out.stdout)

    def test_rows_are_distinct_and_named(self):
        doc = json.loads((PACKET / "owners.json").read_text(encoding='utf-8'))
        starts = [r["start"] for r in doc["corrections"]]
        self.assertEqual(len(starts), len(set(starts)))
        self.assertFalse(set(starts) & set(h["start"] for h in doc["held"] + doc["withdrawn"]))
        for r in doc["corrections"]:
            self.assertIn(r["dependency"], ["rust-alloc", "rust-core"])
            self.assertTrue(r["function"])

    def test_log_matches_a_fresh_check(self):
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertIn("6 changed in this run", log)
        self.assertTrue(log.rstrip().endswith("0 changed in this run; every quote found in its packet"))


if __name__ == "__main__":
    unittest.main()
