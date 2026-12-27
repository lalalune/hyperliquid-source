import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-funding-tracker-json-reader"
TARGET = ROOT / "artifacts/node/115/hl-node"


class FundingTrackerJsonReaderTests(unittest.TestCase):
    def test_manifest_and_records(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'harness-second/Cargo.lock', 'harness-second/Cargo.toml', 'harness-second/b/Cargo.toml', 'harness-second/b/src/main.rs', 'harness-second/l/Cargo.toml', 'harness-second/l/src/access.rs', 'harness-second/l/src/agents.rs', 'harness-second/l/src/book.rs', 'harness-second/l/src/bridge.rs', 'harness-second/l/src/exch.rs', 'harness-second/l/src/lib.rs', 'harness-second/l/src/oracle_hip3.rs', 'harness-second/l/src/records.rs', 'harness-second/l/src/seqel.rs', 'harness-second/l/src/small.rs', 'harness-second/l/src/spot_evm.rs', 'harness-second/l/src/trackers.rs', 'harness-second/l/src/vecseq.rs', 'harness-second/l/src/votes.rs', 'harness-second/u/Cargo.toml', 'harness-second/u/src/lib.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'rebuild.py', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=2, bytes=32742, relocations=525))
        self.assertEqual([r["start"] for r in rec["records"]], [0x1F228C0, 0x40D5A00])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK:", out)


if __name__ == "__main__":
    unittest.main()
