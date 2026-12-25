"""Recheck the node #115 second-band JSON readers (other parts, batch b) found by foundation part 7."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-foundation-p07-json-second-band-b"


class FoundationP07JsonSecondBandB(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 8 windows 35676 bytes", run.stdout)

    def test_windows_stay_in_scope_and_match_the_shard(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads((ROOT / "research/byte-windows/foundation-p07-json-second-band-b.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
        owners = {int(r["start"], 16): r for r in json.loads((PKT / "plan.json").read_text())["owners"]}
        names = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in (PKT / "names.tsv").read_text().splitlines()[1:]}
        for w in census["windows"]:
            o = owners[w["start"]]
            if (w["component"], w["dependency"]) == ("foundation", "vendored-crates"):
                self.assertNotIn("::" + o["type"] + "<", names[w["start"]].replace(">", "<"))
            else:
                self.assertEqual((w["component"], w["dependency"]), (o["component"], None))
                self.assertIn("::" + o["type"], names[w["start"]])

    def test_labels_name_the_recorded_harness_record(self):
        names = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in (PKT / "names.tsv").read_text().splitlines()[1:]}
        shard = json.loads((ROOT / "research/byte-windows/foundation-p07-json-second-band-b.json").read_text())["windows"]
        for w in shard:
            self.assertIn("harness record", w["label"])
            self.assertTrue(names[w["start"]])

    def test_build_reuses_the_vendored_p05_harness_with_feature_second(self):
        text = (PKT / "build.sh").read_text()
        self.assertIn("--features second", text)
        self.assertIn("../RE-001-node115-vendored-p05-json-access/harness/Cargo.toml", text)


if __name__ == "__main__":
    unittest.main()
