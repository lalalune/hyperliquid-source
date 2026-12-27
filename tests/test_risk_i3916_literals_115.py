"""RE-007 #3916: 37 relocation-free literal sections read only by risk code equal their compiled sections."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-literals"
sys.path.insert(0, str(PACKET))
import lit  # noqa: E402


class RiskLiterals115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-literals/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'consumers.json', 'lit.py', 'offline.log', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_check(self):
        done = subprocess.run([sys.executable, str(PACKET / "lit.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(done.stdout, (PACKET / "offline.log").read_text())

    def test_records(self):
        rows = json.loads((PACKET / "records.json").read_text())["sections"]
        self.assertEqual(len(rows), 49)
        self.assertTrue(all(r["equal"] and r["size"] >= lit.MIN for r in rows))
        mine = [r for r in rows if r["registered"]]
        self.assertEqual((len(mine), sum(r["size"] for r in mine)), (37, 711))
        for r in mine:
            self.assertTrue(r["readers"] and all(x["component"] == "risk" for x in r["readers"]), r["address"])
            self.assertIsNone(r["covered_by"])
        self.assertEqual(sum(r["covered_by"] is not None for r in rows), 10)
        shard = json.loads((ROOT / lit.SHARD).read_text())["data_windows"]
        self.assertEqual([w["address"] for w in shard], [int(r["address"], 16) for r in mine])
        self.assertIn(lit.SHARD, json.loads((ROOT / "research/data-windows.json").read_text())["shards"])

    def test_control(self):
        node = lit.jt.Node()
        r = [r for r in json.loads((PACKET / "records.json").read_text())["sections"] if r["registered"]][0]
        body = (PACKET / "compiled.bin").read_bytes()[r["source_offset"]:r["source_offset"] + r["size"]]
        a = int(r["address"], 16)
        self.assertEqual(node.read(a, r["size"]), body)
        self.assertNotEqual(node.read(a + 1, r["size"]), body)
        self.assertNotEqual(bytes([body[0] ^ 1]) + body[1:], node.read(a, r["size"]))


if __name__ == "__main__":
    unittest.main()
