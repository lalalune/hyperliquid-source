"""Offline node #115 fee-history receipt-copy evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-fee-receipt-copy-115"


class FeeReceiptCopy115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-fee-receipt-copy-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'collect.rs', 'offline.log', 'rebuild.py', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_static_replay(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py")],
                             check=True, text=True, capture_output=True)
        self.assertIn("322 equal outside 8 fields equal unwind, 1 of 124", run.stdout)
        self.assertIn("531 equal outside 9 fields equal unwind, 1 of 35", run.stdout)

    def test_exceptional_prefix_cleanup(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["dependency"], "rust-alloc")
        self.assertEqual(doc["new_starts"], [0x234ae90])
        self.assertEqual(doc["caller"]["site"], 0x2a20d44)
        outer, logs, rows_drop, logs_drop, one_drop = doc["records"]
        self.assertEqual((outer["units"], logs["units"]), (3, 1))
        self.assertEqual(outer["relocations"][3]["reference"], logs["start"])
        self.assertEqual(outer["relocations"][5]["reference"], rows_drop["start"])
        self.assertEqual(rows_drop["relocations"][2]["reference"], logs_drop["start"])
        self.assertEqual(logs_drop["relocations"][2]["reference"], one_drop["start"])
        self.assertIn([190, 13, 322, 0], outer["source_frame"]["sites"])
        self.assertIn([330, 10, 348, 1], outer["source_frame"]["sites"])


if __name__ == "__main__":
    unittest.main()
