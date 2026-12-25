"""Recheck the node #115 drop-glue windows of rust-core part 6 rebuilt with the vendored-p05 JSON harness."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-p05-drops"
SHARD = ROOT / "research/byte-windows/rust-core-p06-p05-drops.json"


class RustCoreP06P05Drops(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 12 windows 3235 bytes 2926 raw-equal", run.stdout)

    def test_windows_stay_in_scope_and_match_the_shard(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "rust-core"))

    def test_labels_mark_stand_in_types(self):
        for w in json.loads(SHARD.read_text())["windows"]:
            self.assertIn("vendored-p05 harness types", w["label"])
            self.assertNotIn("p05_json::", w["label"])

    def test_build_pins_serde_json_152_and_both_unit_counts(self):
        self.assertIn("CODEGEN_UNITS=4", (PKT / "build.sh").read_text())
        self.assertIn("--features second", (PKT / "build.sh").read_text())
        self.assertIn("CODEGEN_UNITS=16", (PKT / "build.sh").read_text())
        harness = PKT.parent / "RE-001-node115-foundation-p07-cgu4-slice-drops/harness/Cargo.toml"
        self.assertIn("serde_json-1.0.152", harness.read_text())


if __name__ == "__main__":
    unittest.main()
