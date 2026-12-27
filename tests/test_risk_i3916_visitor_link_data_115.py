"""RE-007 #3916: risk literal sections and one jump table from frozen visitor-link compiler output equal #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-visitor-link-data"
sys.path.insert(0, str(PACKET))
import frozen  # noqa: E402


class RiskVisitorLinkData115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'frozen.py', 'offline.log', 'placed.bin', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "frozen.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(done.stdout, (PACKET / "offline.log").read_text())

    def test_records(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["source_sha256"], hashlib.sha256((ROOT / frozen.SRC).read_bytes()).hexdigest())
        mine = [r for r in doc["sections"] if r["registered"]]
        self.assertEqual((len(mine), sum(r["size"] for r in mine)), (55, 806))
        self.assertTrue(all(r["equal"] and r["covered_by"] is None and r["risk_only"] for r in mine))
        differs = [r["address"] for r in doc["sections"] if not r["equal"]]
        self.assertEqual(differs, ["0x7c8a4b"])
        shard = json.loads((ROOT / frozen.SHARD).read_text())["data_windows"]
        self.assertEqual([w["address"] for w in shard], [int(r["address"], 16) for r in mine])
        self.assertEqual({w["component"] for w in shard}, {"risk"})

    def test_control(self):
        node = frozen.jt.Node()
        r = [r for r in json.loads((PACKET / "records.json").read_text())["sections"] if r["registered"]][0]
        body = (PACKET / "placed.bin").read_bytes()[r["source_offset"]:r["source_offset"] + r["size"]]
        a = int(r["address"], 16)
        self.assertEqual(node.read(a, r["size"]), body)
        self.assertNotEqual(node.read(a - 1, r["size"]), body)


if __name__ == "__main__":
    unittest.main()
