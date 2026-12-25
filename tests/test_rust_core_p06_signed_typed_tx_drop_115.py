"""Recheck the node 115 window of rust-core part 6 for the signed EIP-4844 typed transaction drop (0x3f2ed20)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-signed-typed-tx-drop"
SHARD = ROOT / "research/byte-windows/rust-core-p06-signed-typed-tx-drop.json"


class RustCoreP06SignedTypedTxDrop(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 455 bytes 402 raw-equal", run.stdout)

    def test_shard_matches_census(self):
        census = json.loads((PKT / "census.json").read_text())
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x3F2ED20, 0x3F2EEE7)])
        self.assertEqual([(w["start"], w["end"]) for w in census["windows"]], [(0x3F2ED20, 0x3F2EEE7)])
        self.assertEqual([(w["component"], w["dependency"]) for w in shard], [("foundation", "vendored-crates")])
        self.assertIn("alloy-consensus 2.1.1", shard[0]["label"])

    def test_build_is_repo_relative(self):
        self.assertIn("codegen-units = 16", (PKT / "probe/Cargo.toml").read_text())
        self.assertIn("bytes-1.11.1", (PKT / "probe/Cargo.toml").read_text())
        for name in ("Cargo.toml",):
            self.assertNotIn("/home/", (PKT / "probe" / name).read_text())


if __name__ == "__main__":
    unittest.main()
