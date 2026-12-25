"""Recheck the node 115 window of rust-core part 6 for the margin-table pair result drop (0x3f2eef0)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-margin-pair-result-drop"
SHARD = ROOT / "research/byte-windows/rust-core-p06-margin-pair-result-drop.json"


class RustCoreP06MarginPairResultDrop(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 326 bytes 300 raw-equal", run.stdout)

    def test_shard_matches_census(self):
        census = json.loads((PKT / "census.json").read_text())
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x3F2EEF0, 0x3F2F036)])
        self.assertEqual([(w["start"], w["end"]) for w in census["windows"]], [(0x3F2EEF0, 0x3F2F036)])
        self.assertEqual([(w["component"], w["dependency"]) for w in shard], [("foundation", "rust-core")])
        self.assertIn("MarginTableId(NonZeroU32) is a stand-in", shard[0]["label"])

    def test_build_uses_repo_sources(self):
        self.assertIn("codegen-units=16", (PKT / "build.sh").read_text())
        toml = (PKT / "harness/Cargo.toml").read_text()
        self.assertNotIn("/home/", toml)
        self.assertIn("../../../../src/node115-risk-margin-table-serde", toml)


if __name__ == "__main__":
    unittest.main()
