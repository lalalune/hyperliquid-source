"""Recheck the DayHistory rmp Serialize window 0x3c46f60 of part vendored-crates-p16."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-vendored-p16-dayhistory"
SHARD = ROOT / "research/byte-windows/vendored-crates-p16-dayhistory.json"


class VendoredP16DayHistory(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 475 bytes 429 raw-equal", run.stdout)

    def test_window_scope_and_owner(self):
        census = json.loads((PKT / "census.json").read_text())
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(0x3c46f60, 0x3c4713b)])
        self.assertEqual([(w["start"], w["end"]) for w in census["windows"]], [(0x3c46f60, 0x3c4713b)])
        self.assertEqual((shard[0]["component"], shard[0].get("dependency")), ("abci", None))
        self.assertIn("DayHistory", shard[0]["label"])

    def test_patches_apply_once(self):
        plan = json.loads((PKT / "plan.json").read_text())
        for b in plan["builds"]:
            harness = (ROOT / b["manifest"]).parent
            vendors = {v["to"]: ROOT / v["from"] for v in b.get("vendor", [])}
            for p in b["patch"]:
                head, _, rest = p["file"].partition("/")
                src = vendors[head] / rest if head in vendors else harness / p["file"]
                self.assertEqual(src.read_text().count(p["old"]), 1, p["file"])

    def test_v0_name(self):
        rows = (PKT / "names.tsv").read_text().splitlines()[1:]
        self.assertEqual(len(rows), 1)
        self.assertIn("<app::DayHistory as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter>>", rows[0])


if __name__ == "__main__":
    unittest.main()
