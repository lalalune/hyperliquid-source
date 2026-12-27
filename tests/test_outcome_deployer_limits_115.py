"""Outcome deployer limits 0x2f175e0 in node 115 (issue 3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-outcome-deployer-limits"


class OutcomeDeployerLimits(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-outcome-deployer-limits/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-i3920-outcome-deployer-limits/README.md', 'research/work-items/RE-007-i3920-outcome-deployer-limits/bodies.bin', 'research/work-items/RE-007-i3920-outcome-deployer-limits/build.py', 'research/work-items/RE-007-i3920-outcome-deployer-limits/census.json', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/Cargo.lock', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/Cargo.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/b/Cargo.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/b/src/main.rs', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/rust-toolchain.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/st/Cargo.toml', 'research/work-items/RE-007-i3920-outcome-deployer-limits/harness/st/src/lib.rs', 'research/work-items/RE-007-i3920-outcome-deployer-limits/offline.log', 'research/work-items/RE-007-i3920-outcome-deployer-limits/plan.json', 'tests/test_outcome_deployer_limits_115.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), want, name)

    def test_stored_window(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("1 windows 530 bytes 519 raw-equal", run.stdout)
        self.assertIn("0x2f175e0 530 info-api 519", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        self.assertEqual({w["component"] for w in rows}, {"info-api"})


if __name__ == "__main__":
    unittest.main()
