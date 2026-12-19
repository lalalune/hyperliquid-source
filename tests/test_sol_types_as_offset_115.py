"""alloy_sol_types::utils::as_offset rebuilt from alloy-sol-types 1.6.1 matches node #115 (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-sol-types-as-offset"


class SolTypesAsOffset115Test(unittest.TestCase):
    def test_verify_and_registry(self):
        done = subprocess.run([sys.executable, str(PACKET / "census.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("1 window(s), 119 bytes, all relocation-qualified", done.stdout)
        doc = json.loads((PACKET / "census.json").read_text())
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        mine = {w["start"]: w for w in reg if w["id"].startswith("node115-solas-")}
        self.assertIn("Ok tag byte +110 = 0x0c", done.stdout)
        self.assertEqual(sorted(mine), sorted(r["start"] for r in doc["records"]))
        self.assertFalse([w["id"] for w in reg if w["start"] in mine and not w["id"].startswith("node115-solas-")])
        self.assertTrue(all(w["dependency"] == "vendored-crates" for w in mine.values()))


if __name__ == "__main__":
    unittest.main()
