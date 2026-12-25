"""Recheck the six node #115 driftsort_main windows of rust-core part 6."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-driftsort-main"
SHARD = ROOT / "research/byte-windows/rust-core-p06-driftsort-main.json"


class RustCoreP06DriftsortMain(unittest.TestCase):
    def test_saved_bodies_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("windows 6 bytes 1598 raw equal 1392", run.stdout)

    def test_shard_tags_and_labels(self):
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(shard), 6)
        for w in shard:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "rust-core"))
            self.assertIn("layout stand-in row types", w["label"])

    def test_probes_pin_their_unit_counts(self):
        census = json.loads((PKT / "census.json").read_text())
        self.assertEqual({w["probe"]: w["codegen_units"] for w in census["windows"]}, {"s16": 8, "s56": 8, "s88": 4})
        self.assertIn("OnceLock<String>", (PKT / "probe/s88.rs").read_text())


if __name__ == "__main__":
    unittest.main()
