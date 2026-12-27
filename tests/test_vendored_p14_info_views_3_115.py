"""Replay RE-002-node115-part-vendored-crates-14-info-views-3 against node #115 (#11389)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-part-vendored-crates-14-info-views-3"


class InfoViews3(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-part-vendored-crates-14-info-views-3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'amount.Cargo.toml', 'amount.rs', 'bodies.bin', 'libviews.rs', 'offline.log', 'packet.py', 'plan.json', 'records.json', 'views.Cargo.toml', 'views.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, str(PACKET / "packet.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("2 functions, 1274 bytes, 1200 raw-equal, from 2 compiled bodies", run.stdout)
        self.assertIn("negative controls rejected: 4/4", run.stdout)
        plan = json.loads((PACKET / "plan.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        windows = json.loads((ROOT / plan["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(r["start"], r["end"]) for r in records])


if __name__ == "__main__":
    unittest.main()
