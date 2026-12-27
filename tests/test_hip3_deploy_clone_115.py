"""Derived Clone of Hip3DeployAction at 0x3d1f0b0 (issue 3923)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-hip3-deploy-clone-115"


class Hip3DeployClone(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-hip3-deploy-clone-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'clones.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/action_traits_crate/Cargo.lock', 'harness/action_traits_crate/Cargo.toml', 'harness/action_traits_crate/src/bytes.rs', 'harness/action_traits_crate/src/deploy.rs', 'harness/action_traits_crate/src/hex.rs', 'harness/action_traits_crate/src/lib.rs', 'harness/action_traits_crate/src/outcome.rs', 'harness/action_traits_crate/src/payloads.rs', 'harness/action_traits_crate/src/types.rs', 'harness/action_traits_crate/src/unvalidated.rs', 'harness/action_traits_crate/src/user.rs', 'harness/action_traits_crate/src/validator.rs', 'harness/action_traits_crate/src/vote_global.rs', 'harness/src/main.rs', 'normdiff.py', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertNotIn("target", Path(name).parts, name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "clones.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(EXPECT, run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        for row, w in zip(rows, stored):
            self.assertEqual((row["component"], row.get("dependency")), (w["component"], w["dependency"]))


EXPECT = "1 windows 6223 bytes 5783 raw-equal 1 bodies"

if __name__ == "__main__":
    unittest.main()
