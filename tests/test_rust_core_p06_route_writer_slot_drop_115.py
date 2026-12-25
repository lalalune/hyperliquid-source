"""Recheck the node 115 window of rust-core part 6 for the EVM route writer slot drop (0x3d09a90)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-route-writer-option-drop"
SHARD = ROOT / "research/byte-windows/rust-core-p06-route-writer-slot-drop.json"


class RustCoreP06RouteWriterSlotDrop(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 370 bytes 289 raw-equal", run.stdout)

    def test_shard_matches_census(self):
        census = json.loads((PKT / "census.json").read_text())
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x3D09A90, 0x3D09C02)])
        self.assertEqual([(w["start"], w["end"]) for w in census["windows"]], [(0x3D09A90, 0x3D09C02)])
        self.assertEqual([(w["component"], w["dependency"]) for w in shard], [("storage", "rust-core")])
        self.assertIn("stand-in enum", shard[0]["label"])

    def test_build_is_repo_relative(self):
        self.assertIn("codegen-units = 16", (PKT / "probe/Cargo.toml").read_text())
        for name in ("Cargo.toml", "base/Cargo.toml", "evm/Cargo.toml", "hl/Cargo.toml"):
            self.assertNotIn("/home/", (PKT / "probe" / name).read_text())


if __name__ == "__main__":
    unittest.main()
