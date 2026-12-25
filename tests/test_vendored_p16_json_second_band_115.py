"""Recheck the node #115 second-band JSON readers of vendored-crates part 16."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-vendored-p16-json-second-band"


class VendoredP16JsonSecondBand(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 4 windows 3285 bytes", run.stdout)

    def test_windows_stay_in_scope_and_match_the_shard(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p16-json-second-band.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
            self.assertEqual(w["dependency"], "vendored-crates")

    def test_owner_override(self):
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p16-json-second-band.json").read_text())["windows"]
        comp = {w["start"]: (w["component"], w["dependency"]) for w in shard}
        self.assertEqual(set(comp.values()), {("foundation", "vendored-crates")})
        plan = json.loads((PKT / "plan.json").read_text())
        self.assertFalse(set(int(a, 16) for a in plan["skip"]) & set(comp))

    def test_labels_name_the_recorded_harness_record(self):
        names = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in (PKT / "names.tsv").read_text().splitlines()[1:]}
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p16-json-second-band.json").read_text())["windows"]
        for w in shard:
            self.assertRegex(w["label"], "harness (record|symbol)")
            self.assertTrue(names[w["start"]])

    def test_build_reuses_the_vendored_p05_harness_with_feature_second(self):
        text = (PKT / "build.sh").read_text()
        self.assertIn("--features second", text)
        self.assertIn("../RE-001-node115-vendored-p05-json-access/harness/Cargo.toml", text)


if __name__ == "__main__":
    unittest.main()
