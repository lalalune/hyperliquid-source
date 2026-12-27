"""RE-007 #3916: ten risk jump tables equal the cells computed from compiled case offsets; altered bytes are refused."""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-jump-tables"
sys.path.insert(0, str(PACKET))
import jt  # noqa: E402


class RiskJumpTables115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-jump-tables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'consumers.json', 'jt.py', 'offline.log', 'placed.bin', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_check(self):
        done = subprocess.run([sys.executable, str(PACKET / "jt.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(done.stdout, (PACKET / "offline.log").read_text())

    def test_shard(self):
        rows = json.loads((PACKET / "records.json").read_text())["tables"]
        shard = json.loads((ROOT / jt.SHARD).read_text())["data_windows"]
        self.assertEqual(len(shard), 10)
        self.assertEqual({w["component"] for w in shard}, {"risk"})
        self.assertEqual(sum(w["size"] for w in shard), 9336)
        self.assertTrue(all(r["equal"] and r["consumer_bytes_differing_outside_relocations"] == 0 for r in rows))
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(jt.SHARD, reg["shards"])

    def test_control(self):
        node = jt.Node()
        r = json.loads((PACKET / "records.json").read_text())["tables"][0]
        start, table = int(r["consumer"], 16), int(r["table"], 16)
        arms = list(r["case_offsets"])
        arms[1] += 1
        placed = struct.pack("<%di" % len(arms), *[start + a - table for a in arms])
        self.assertNotEqual(placed, node.read(table, 4 * len(arms)))


if __name__ == "__main__":
    unittest.main()
