"""Replay node #115 request store bindings without compiling or running the node."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-request-store-115"


class RequestStore115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-request-store-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'store.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_static_replay(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py")],
                             check=True, text=True, capture_output=True)
        self.assertIn("455 equal outside 13 fields equal unwind, 1 of 51", run.stdout)
        self.assertIn("507 byte swapped-table build", run.stdout)

    def test_cleanup_bindings(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["snapshot_start"], 0x232ae70)
        snapshot, context, store, first, second = doc["records"]
        self.assertEqual([r["start"] for r in [first, second]], [0x22fc9b0, 0x29f5570])
        for owner, cleanup in [(snapshot, first), (store, second)]:
            fields = [f for f in owner["relocations"] if "Table" in f["symbol"]]
            self.assertEqual([f["reference"] for f in fields], [cleanup["start"]] * 2)
        self.assertEqual(context["relocations"][0]["reference"], snapshot["start"])
        self.assertEqual(doc["swapped_tables"]["comparison"]["non_relocation_difference_offsets"],
                         [22, 31, 71, 92, 107, 134, 143, 183, 204, 219])


if __name__ == "__main__":
    unittest.main()
