""" Recheck the chrono NaiveDate serde_json serialize window (0x46f3a10) registered by foundation part 7."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-foundation-p07-naivedate-collect-str"
SHARD = ROOT / "research/byte-windows/foundation-p07-naivedate-serialize.json"
TAB = chr(9)


def rows(name):
    return [l.split(TAB) for l in (PKT / name).read_text().splitlines()[1:]]


class FoundationP07NaiveDateSerialize(unittest.TestCase):
    def test_saved_body_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 343 bytes 287 raw-equal", run.stdout)

    def test_shard_matches_census_and_scope(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(r[0], 16), int(r[1], 16)) for r in rows("scope.tsv"))
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x46f3a10, 0x46f3b67)])
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in shard:
            self.assertEqual(scope[w["start"]], w["end"])
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
            self.assertIn("NaiveDate as Serialize", w["label"])

    def test_names_and_pinned_profile(self):
        names = dict((int(r[0], 16), r[2]) for r in rows("names.tsv"))
        self.assertEqual(names[0x46f3a10], "<chrono::naive::date::NaiveDate as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>>>")
        toml = (PKT / "harness/Cargo.toml").read_text()
        self.assertIn("codegen-units = 1\n", toml)
        self.assertIn("chrono-0.4.38", toml)
        self.assertIn("Serializer<&mut Vec<u8>>>", (PKT / "harness/src/main.rs").read_text())


if __name__ == "__main__":
    unittest.main()
