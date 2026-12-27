"""Recheck the saved agent-tracker drop-glue windows of rust-core part 05 against node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-p05-state-drops"


class P05StateDrops(unittest.TestCase):
    def test_saved_bodies(self):
        run = subprocess.run([sys.executable, str(PACKET / "replay.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_registry_lists_the_census_windows(self):
        census = json.loads((PACKET / "census.json").read_text())
        wins = {(w["start"], w["end"]) for w in census["windows"]}
        mine = set()
        for f in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(f.read_text()).get("windows", []):
                if w["id"].startswith("node115-p05-state-drops-"):
                    mine.add((w["start"], w["end"]))
        self.assertTrue(wins)
        self.assertEqual(mine, wins)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/fam.rs', 'harness/l/src/lib.rs', 'harness/l/src/misc.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/serde_bytes/Cargo.toml', 'harness/serde_bytes/LICENSE-APACHE', 'harness/serde_bytes/LICENSE-MIT', 'harness/serde_bytes/src/bytearray.rs', 'harness/serde_bytes/src/bytebuf.rs', 'harness/serde_bytes/src/bytes.rs', 'harness/serde_bytes/src/de.rs', 'harness/serde_bytes/src/lib.rs', 'harness/serde_bytes/src/ser.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'replay.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
