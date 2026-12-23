import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-orderbook-retracement-json-115"


class OrderbookRetracementJson(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"], capture_output=True, text=True
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count("control rejected"), 7)
        self.assertIn("orderbook: 3 windows, 2832 bytes, 2621 raw-equal, 0 differences", run.stdout)
        self.assertIn("vendored-crates: 3 windows, 2736 bytes, 2538 raw-equal, 0 differences", run.stdout)


if __name__ == "__main__":
    unittest.main()
