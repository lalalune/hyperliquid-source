"""Recheck the node #115 stand-in windows of rust-core part 6 (rayon StackJob drops, Option<Vec> drop, [T; 2] Debug)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-rust-core-p06-rayon-standins"
SHARD = ROOT / "research/byte-windows/rust-core-p06-rayon-standins.json"


class RustCoreP06RayonStandins(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 167 bytes 151 raw-equal", run.stdout)

    def test_windows_stay_in_scope_and_match_the_shard(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
            self.assertEqual(w["component"], "foundation")

    def test_labels_mark_stand_in_types(self):
        for w in json.loads(SHARD.read_text())["windows"]:
            self.assertIn("layout stand-in types", w["label"])
            self.assertNotIn("p05_json::", w["label"])

    def test_only_the_debug_formatter_is_registered(self):
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["dependency"]) for w in shard], [(0x4234460, "rust-core")])

    def test_build_pins_versions_and_units(self):
        self.assertIn("codegen-units=16", (PKT / "build.sh").read_text())
        toml = (PKT / "harness/Cargo.toml").read_text()
        self.assertIn("rayon = \"=1.10.0\"", toml)
        self.assertIn("rayon-core = \"=1.12.1\"", toml)


if __name__ == "__main__":
    unittest.main()
