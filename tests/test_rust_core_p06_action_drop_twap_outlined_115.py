"""Recheck the node 115 window of rust-core part 6 for the Action drop with the TwapOrder details drop out of line (0x3b61b60)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-action-drop-twap-outlined"
SHARD = ROOT / "research/byte-windows/rust-core-p06-action-drop-twap-outlined.json"


class RustCoreP06ActionDropTwapOutlined(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 1592 bytes 1453 raw-equal", run.stdout)

    def test_shard_matches_census(self):
        census = json.loads((PKT / "census.json").read_text())
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x3B61B60, 0x3B62198)])
        self.assertEqual([(w["start"], w["end"]) for w in census["windows"]], [(0x3B61B60, 0x3B62198)])
        self.assertEqual([(w["component"], w.get("dependency")) for w in shard], [("action-wire", None)])
        self.assertIn("TwapOrder details drop out of line", shard[0]["label"])

    def test_build_is_repo_relative(self):
        probe = (PKT / "probe.sh").read_text()
        self.assertIn("drop_in_place::<types::TwapDetailsWire>", probe)
        for name in ("build.sh", "probe.sh"):
            self.assertNotIn("/home/", (PKT / name).read_text())


if __name__ == "__main__":
    unittest.main()
