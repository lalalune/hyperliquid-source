"""Recheck the rust-core part 05 reply niche-drop windows against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-p05-reply-niche-drops"
SHARD = ROOT / "research/byte-windows/rust-core-p05-reply-niche-drops.json"


class P05ReplyNicheDrops(unittest.TestCase):
    def test_saved_bodies(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("ok 6 functions 212 bytes", run.stdout)

    def test_shard_lists_the_records(self):
        proof = json.loads((PACKET / "bindings.json").read_text())
        wins = {(w["start"], w["end"]) for w in json.loads(SHARD.read_text())["windows"]}
        self.assertEqual(wins, {(r["start"], r["end"]) for r in proof["records"]})

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['./README.md', './bindings.json', './offline.log', './probe/Cargo.lock', './probe/Cargo.toml', './probe/base/Cargo.toml', './probe/base/src/lib.rs', './probe/exch/Cargo.toml', './probe/exch/src/lib.rs', './rebuilt.hex', './verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
