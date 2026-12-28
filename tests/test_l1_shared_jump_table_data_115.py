"""RE-001 #3914: l1-shared jump tables equal the cells computed from compiled case offsets; altered bytes are refused."""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-jump-table-data"
sys.path.insert(0, str(PACKET))
import jt  # noqa: E402


class L1SharedJumpTableData115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-l1-shared-jump-table-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'consumers.json', 'jt.py', 'offline.log', 'placed.bin', 'records.json', 'replay_names.py', 'trialsel_local.sh', 'uncovered.py'])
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
        self.assertEqual(len(shard), 24)
        self.assertEqual({w["component"] for w in shard}, {"l1-shared"})
        self.assertEqual(sum(w["size"] for w in shard), 12312)
        tagged = {w["address"] for w in shard if w.get("dependency") == "vendored-crates"}
        self.assertEqual(tagged, {0x5d196c, 0x7bf50c, 0x7bf520, 0x7bf5b8, 0x7bf5cc, 0x7bf5e0})
        self.assertEqual(len([w for w in shard if "dependency" in w]), 6)
        # GOTTPOFF to local-exec TLS relaxations (one at 0x1ed22b0, five in 0x40b9cd0), documented by RE-001-json-agent-1ed1180
        known = {"0x1ed1180": 2, "0x40b9cd0": 10}
        self.assertTrue(all(r["equal"] and r["consumer_bytes_differing_outside_relocations"] == known.get(r["consumer"], 0) for r in rows))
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
