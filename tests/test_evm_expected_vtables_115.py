"""RE-011 #3918: evm dyn Expected vtables equal their rebuilt ones; altered inputs are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3918-evm-expected-vtables"
SHARD = ROOT / "research/data-windows/fp-evm-expected-vtables.json"


class EvmExpectedVtables115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'discover.py', 'nodes.tsv', 'offline.log', 'ours.elf', 'rebuild.log', 'records.json', 'vtables.bin', 'vtables.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        log = (PACKET / "offline.log").read_text()
        start = log.index("$ python3 research/work-items/RE-011-i3918-evm-expected-vtables/vtables.py\n")
        body = log[start:].split("\n", 1)[1]
        self.assertEqual(done.stdout, body[:body.index("$ overlaps.py")])

    def test_toolchain(self):
        elf = (PACKET / "ours.elf").read_bytes()
        self.assertIn(b"rustc version 1.95.0", elf)

    def test_records_and_shard(self):
        records = json.loads((PACKET / "records.json").read_text())
        rows = records["vtables"]
        self.assertEqual(len(rows), 114)
        self.assertEqual(records["negative_controls"], dict(flipped_slot_byte=0, shorter_text=0, size_word_8=0,
                                                            extra_drop_relocation=0, unchanged=1))
        for r in rows:
            self.assertEqual(r["node_words"][:3], [0, 0, 1], r["address"])
            self.assertEqual(r["node_dynamic_relocations"], {"24": r["slot_target"]}, r["address"])
            self.assertEqual(r["node_sha256"], r["ours_sha256"], r["address"])
        shard = json.loads(SHARD.read_text())["data_windows"]
        new = [r for r in rows if not r["already_registered"]]
        self.assertEqual(len(shard), 48)
        self.assertEqual([w["address"] for w in shard], [int(r["address"], 16) for r in new])
        self.assertTrue(all(w["component"] == r["component"] for w, r in zip(shard, new)))


if __name__ == "__main__":
    unittest.main()
