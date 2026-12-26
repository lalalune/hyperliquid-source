"""Recheck the saved Peekable drop-glue windows (rust-core part 02) against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-rust-core-p02-drops"
SHARD = ROOT / "research/byte-windows/rust-core-p02-drops.json"


class PeekableDrops(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, str(PACKET / "census.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_shard_lists_the_census_windows(self):
        census = json.loads((PACKET / "census.json").read_text())
        shard = json.loads(SHARD.read_text())
        wins = [(w["start"], w["end"]) for w in census["windows"]]
        kept = [(w["start"], w["end"]) for w in shard["windows"]]
        self.assertTrue(kept and set(kept) <= set(wins), "shard must list census windows only")
        others = set()
        for f in (ROOT / "research/byte-windows").glob("*.json"):
            if f != SHARD:
                others |= set((w["start"], w["end"]) for w in json.loads(f.read_text()).get("windows", []))
        self.assertEqual(set(wins) - set(kept), set(wins) & others - set(kept),
                         "each census window left out of the shard is registered by an earlier entry")

    def test_manifest(self):
        import hashlib
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'build.sh', 'census.json', 'census.py', 'crate/bin/Cargo.toml', 'crate/bin/src/main.rs', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/rustc-wrap.sh', 'crate/up/Cargo.toml', 'crate/up/src/lib.rs', 'offline.log', 'plan.json', 'README.md'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
