"""Check RE-008-i3928-staking-delegate-rewards-115 against node #115."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-delegate-rewards-115"
SHARD = ROOT / "research/byte-windows/staking-delegate-rewards.json"


class StakingDelegateRewardsTests(unittest.TestCase):
    def test_saved_body_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--static"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("2108/2108 outside 17 relocations", run.stdout)
        self.assertIn("controls rejected: 2108 byte changes, 17 destinations", run.stdout)
        self.assertIn("unwind: 61 frame program bytes, 7 call sites, 2 action bytes", run.stdout)
        self.assertIn(run.stdout, (PACKET / "offline.log").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-staking-delegate-rewards-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'base/l1_map.rs', 'base/lib.rs', 'bodies.bin', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_registered_window(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(r["start"], r["end"]) for r in records])
        self.assertEqual({w["component"] for w in windows}, {"staking"})
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("bodies.bin", "records.json"):
            path = f"research/work-items/RE-008-i3928-staking-delegate-rewards-115/{name}"
            self.assertEqual(pins[path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
