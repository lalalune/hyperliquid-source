"""RE-002 #11364: the 13 call-site windows re-derive from node #115 and the negative controls are rejected."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-002-i11364-callsite-windows"


class CallsiteWindows115Test(unittest.TestCase):
    def test_static_verify(self):
        proc = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("13/13 windows re-derived, 7 settled, 6/6 negative controls rejected", proc.stdout)

    def test_records_match_the_bulk_ledger(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        ledger = (ROOT / "research/work-items/RE-002-node115-unwind-comparison/results.tsv").read_text().splitlines()
        disputed = sorted(f"0x{row.split()[0]}" for row in ledger[1:] if row.split()[1] == "call-site-ranges")
        self.assertEqual(sorted(r["start"] for r in doc["windows"]), disputed)
        self.assertEqual(sorted(r["class"] for r in doc["windows"]), [1] * 7 + [2] * 5 + [3])


if __name__ == "__main__":
    unittest.main()
