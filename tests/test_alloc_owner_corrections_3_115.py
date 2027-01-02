import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-owner-corrections-3"


class AllocOwnerCorrections3(unittest.TestCase):
    def test_registry_owners_and_proofs_hold(self):
        out = subprocess.run([sys.executable, str(PACKET / "correct.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("total 4 windows 1764 bytes; 0 changed in this run", out.stdout)

    def test_rows_are_distinct_and_named(self):
        doc = json.loads((PACKET / "owners.json").read_text(encoding='utf-8'))
        starts = [r["start"] for r in doc["corrections"]]
        self.assertEqual(len(starts), len(set(starts)))
        self.assertFalse(set(starts) & set(h["start"] for h in doc["held"]))
        for r in doc["corrections"]:
            self.assertEqual(r["dependency"], "rust-alloc")
            self.assertTrue(r["function"])

    def test_symbols_name_each_bridge_window(self):
        text = (PACKET / "symbols.txt").read_text(encoding='utf-8')
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        for line in text.splitlines():
            self.assertIn(line, log)
        self.assertEqual(len(text.splitlines()), 3)

    def test_log_matches_a_fresh_check(self):
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertIn("4 changed in this run", log)
        self.assertTrue(log.rstrip().endswith("0 changed in this run; every quote found in its packet\nexit 0"))


if __name__ == "__main__":
    unittest.main()
