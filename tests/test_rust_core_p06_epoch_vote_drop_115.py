"""Recheck the node #115 EpochVote drop-glue windows of rust-core part 6."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-epoch-vote-drop"
SHARD = ROOT / "research/byte-windows/rust-core-p06-epoch-vote-drop.json"


class RustCoreP06EpochVoteDrop(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 5 windows 2600 bytes 2351 raw-equal", run.stdout)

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

    def test_build_and_harness_change(self):
        self.assertIn("CODEGEN_UNITS=16", (PKT / "build.sh").read_text())
        self.assertIn("serde_json-1.0.152", (PKT / "harness/Cargo.toml").read_text())
        self.assertIn("std::ptr::drop_in_place::<EpochVote> as unsafe fn(_)", (PKT / "harness/l/src/lib.rs").read_text())


if __name__ == "__main__":
    unittest.main()
