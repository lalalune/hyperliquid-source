"""Recheck the node #115 second-band JSON readers of foundation part 7 that need newtype map fields."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-foundation-p07-json-newtype-maps"


class FoundationP07JsonNewtypeMaps(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 2 windows 9821 bytes", run.stdout)

    def test_windows_stay_in_scope_and_match_the_shard(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads((ROOT / "research/byte-windows/foundation-p07-json-newtype-maps.json").read_text())["windows"]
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
        shard = json.loads((ROOT / "research/byte-windows/foundation-p07-json-newtype-maps.json").read_text())["windows"]
        for w in shard:
            self.assertIn("harness record", w["label"])
            self.assertTrue(names[w["start"]])

    def test_build_uses_the_packet_harness_with_feature_second(self):
        text = (PKT / "build.sh").read_text()
        self.assertIn("--features second", text)
        self.assertIn("/harness/Cargo.toml", text)

    def test_harness_differs_from_p05_only_by_the_newtype_map_fields(self):
        base = ROOT / "research/work-items/RE-001-node115-vendored-p05-json-access/harness"
        mine = PKT / "harness"
        changed = sorted(str(p.relative_to(mine)) for p in sorted(mine.rglob("*")) if p.is_file()
                         and p.read_bytes() != (base / p.relative_to(mine)).read_bytes())
        # p05 has since gained row types of its own in vecseq.rs; this packet's copy adds nothing to that file.
        if "l/src/vecseq.rs" in changed:
            theirs = iter((base / "l/src/vecseq.rs").read_text().splitlines())
            self.assertTrue(all(line in theirs for line in (mine / "l/src/vecseq.rs").read_text().splitlines()))
            changed.remove("l/src/vecseq.rs")
        self.assertEqual(changed, ["l/src/lib.rs", "l/src/oracle_hip3.rs", "l/src/votes.rs"])
        for name in ("StandingMap", "SubDeployerMap", "KeywordValues", "KeywordHints"):
            self.assertIn("pub struct " + name + "(pub L1Map<", "".join((mine / f).read_text() for f in changed))


if __name__ == "__main__":
    unittest.main()
