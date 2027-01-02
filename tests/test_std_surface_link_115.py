import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-node115-std-surface-link"


class StdSurfaceLink115(unittest.TestCase):
    def run_script(self, *args):
        proc = subprocess.run([sys.executable, "-B", str(PKT / args[0]), *args[1:]], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc.stdout

    def test_windows_and_bit_controls(self):
        self.assertIn("VERIFIED 17 windows, 4286 bytes; 17 one-bit controls rejected", self.run_script("census.py", "--verify"))

    def test_corrected_labels_are_registered(self):
        self.assertIn("CHECKED 16", self.run_script("labels.py", "--check"))

    def test_no_contradicted_reference_is_registered(self):
        doc = json.loads((PKT / "census.json").read_text(encoding='utf-8'))
        for record in doc["records"]:
            for row in record["resolution"]:
                self.assertTrue(row["outcome"] == "equal" or row["detail"].startswith(("thread-local", "zero-fill")), record["id"])
        self.assertTrue(any(row["contradiction"] for row in doc["not_registered"]))


if __name__ == "__main__":
    unittest.main()
