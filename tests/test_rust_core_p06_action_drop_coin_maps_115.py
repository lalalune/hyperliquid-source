"""Recheck the node 115 window of rust-core part 6 for the Action drop with three coin-map destructors out of line (0x38f74f0)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-action-drop-coin-maps"
SHARD = ROOT / "research/byte-windows/rust-core-p06-action-drop-coin-maps.json"


class RustCoreP06ActionDropCoinMaps(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (PKT / "offline.log").read_text())
        self.assertIn("raw 3682 fixed 3640", run.stdout)

    def test_shard(self):
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x38F74F0, 0x38F84FC)])
        self.assertEqual([(w["component"], w.get("dependency")) for w in shard], [("action-wire", None)])
        self.assertIn("Action", shard[0]["label"])

    def test_build_is_repo_relative(self):
        for name in ("build.sh", "run.sh", "retain.rs", "check.py"):
            self.assertNotIn("/home/", (PKT / name).read_text())
        self.assertIn("users::dispose::<Coin, Option<u64>>", (PKT / "retain.rs").read_text())


if __name__ == "__main__":
    unittest.main()
