"""Recheck the saved MessagePack map-reader windows state-type drop glue with the io::Error pointer ABI (foundation part 06) against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-p06-state-drops-ptr"
SHARD = ROOT / "research/byte-windows/p06-state-drops-ptr.json"


class SeqMapReaders(unittest.TestCase):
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
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'build.sh', 'census.json', 'census.py', 'harness/a/Cargo.toml', 'harness/a/src/lib.rs', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/k/Cargo.toml', 'harness/k/src/kinds.rs', 'harness/k/src/lib.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'README.md'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
