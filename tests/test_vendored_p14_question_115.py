"""Replay RE-002-node115-part-vendored-crates-14-question against node #115 (#11389)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-14-question"


class QuestionAnyInner(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-part-vendored-crates-14-question/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/rows.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'packet.py', 'plan.json', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, str(PACKET / "packet.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("1 functions, 10396 bytes, 9829 raw-equal, from 1 compiled bodies", run.stdout)
        self.assertIn("negative controls rejected: 4/4", run.stdout)
        plan = json.loads((PACKET / "plan.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        windows = json.loads((ROOT / plan["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(r["start"], r["end"]) for r in records])


if __name__ == "__main__":
    unittest.main()
