""" Recheck the two L1Map byte-sequence row visitors registered by foundation part 7."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-foundation-p07-fam-a-bytes-rows"
SHARD = ROOT / "research/byte-windows/foundation-p07-fam-a-bytes-rows.json"
TAB = chr(9)


def rows(name):
    return [l.split(TAB) for l in (PKT / name).read_text().splitlines()[1:]]


class FoundationP07FamABytesRows(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 2 windows 2206 bytes", run.stdout)

    def test_shard_matches_census_and_scope(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(r[0], 16), int(r[1], 16)) for r in rows("scope.tsv"))
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in shard:
            self.assertEqual(scope[w["start"]], w["end"])
            self.assertEqual((w["component"], w.get("dependency")), ("foundation", None))

    def test_labels_and_names(self):
        names = dict((int(r[0], 16), r[2]) for r in rows("names.tsv"))
        for w in json.loads(SHARD.read_text())["windows"]:
            self.assertIn("Rows<fam_a_decode::User, fam_a_decode::book::BookUserState<", names[w["start"]])
            self.assertIn("market of this copy not established", w["label"])

    def test_build_reuses_the_newtype_maps_harness(self):
        text = (PKT / "build.sh").read_text()
        self.assertIn("RE-008-fam-a-order-decoders/build.sh", text)


if __name__ == "__main__":
    unittest.main()
