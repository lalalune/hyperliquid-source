"""MIT. Static check of RE-006-node115-link-cgu-a-twins."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-link-cgu-a-twins"


class LinkCguATwins(unittest.TestCase):
    def test_records_reproduce(self):
        r = subprocess.run([sys.executable, str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_claims(self):
        pairs = json.loads((PKT / "records.json").read_text(encoding='utf-8'))["pairs"]
        self.assertEqual([p["structural_diff_lines"] for p in pairs], [44, 44])
        self.assertEqual([p["cgu_a_registered"] for p in pairs],
                         [["node115-re006-oblinka-23cd2d0"], ["node115-re006-oblinka-23cd700"]])
        self.assertEqual([p["cgu_a_callers"] for p in pairs], [["0x23ebea0"], ["0x23f0a80"]])


if __name__ == "__main__":
    unittest.main()
