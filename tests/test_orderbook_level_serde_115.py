import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-level-serde"


class OrderbookLevelSerde(unittest.TestCase):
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
        self.assertIn("orderbook: 2 windows, 2004 bytes", run.stdout)
        self.assertIn("vendored-crates: 1 windows, 929 bytes", run.stdout)

    def test_windows_match_records(self):
        windows = json.loads((PACKET / "windows.json").read_text())["windows"]
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(w["id"], w["start"], w["end"]) for w in windows], [(r["id"], r["start"], r["end"]) for r in records])
        self.assertEqual([w.get("dependency") for w in windows], [r["dependency"] for r in records])


if __name__ == "__main__":
    unittest.main()
