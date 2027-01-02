import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-reference-inventory"


class AllocReferenceInventory(unittest.TestCase):
    def test_fresh_scan_equals_committed_output(self):
        out = subprocess.run([sys.executable, str(PACKET / "inventory.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("inventory.py: OK", out.stdout)

    def test_every_function_is_backed(self):
        s = json.loads((PACKET / "summary.json").read_text(encoding='utf-8'))
        self.assertEqual(s["functions"], 1793)
        self.assertEqual(s["one_complete_fde"], 1793)
        self.assertNotIn("unreferenced", s["by_class"])
        self.assertEqual(s["by_class"]["called"]["functions"], 1732)
        self.assertEqual(sum(v["functions"] for v in s["by_class"].values()), 1793)


if __name__ == "__main__":
    unittest.main()
