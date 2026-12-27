"""RE-001 #3906: empty std HashMap tables in .data.rel.ro read by foundation code; altered bytes are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-empty-hash-tables"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class FoundationEmptyHashTables115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'offline.log', 'records.json', 'tables.py', 'targets.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "tables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])

    def test_counts(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["tables"]), 6)
        self.assertEqual(records["refused"], [])
        shard = json.loads((ROOT / "research/data-windows/foundation-empty-hash-tables.json").read_text())
        self.assertEqual(sum(w["size"] for w in shard["data_windows"]), 192)
        self.assertTrue(all(w["dependency"] == "rust-std" for w in shard["data_windows"]))

    def test_controls(self):
        records = json.loads((PACKET / "records.json").read_text())
        probe = (ROOT / records["probe"]).read_bytes()[records["probe_offset"]:records["probe_offset"] + 32]
        row = records["tables"][0]
        va, relocs = int(row["address"], 16), row["relocations"]
        node = bytes(32)
        dynamic = dict([(va, (8, 0x450150))])
        self.assertTrue(byte_progress.compare_data(probe, node, relocs, dynamic, va)["raw_equal"])
        bad = bytearray(probe)
        bad[8] ^= 0x01
        self.assertFalse(byte_progress.compare_data(bytes(bad), node, relocs, dynamic, va)["relocation_qualified"])
        with self.assertRaises(Exception):
            byte_progress.compare_data(probe, node, relocs, dict([(va, (8, 0x1234))]), va)
        with self.assertRaises(Exception):
            byte_progress.compare_data(probe, node, [], dynamic, va)


if __name__ == "__main__":
    unittest.main()
