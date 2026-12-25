"""Recheck the VoteGlobalAction ModifyReferrer decoder of part vendored-crates-p16."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-vendored-p16-modify-referrer"
SHARD = ROOT / "research/byte-windows/vendored-crates-p16-modify-referrer.json"


class VendoredP16ModifyReferrer(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 3585 bytes 3272 raw-equal", run.stdout)

    def test_window_in_scope_and_owner(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
        # The type is first-party, so the window has no dependency tag (tag-moves.tsv of RE-001-node115-function-owners).
        self.assertEqual({w["start"]: (w["component"], w.get("dependency")) for w in shard}, {0x3f9f670: ("action-wire", None)})
        self.assertIn("ModifyReferrer", shard[0]["label"])

    def test_patch_applies_once_to_the_harness(self):
        plan = json.loads((PKT / "plan.json").read_text())
        for b in plan["builds"]:
            src = (ROOT / b["manifest"]).parent / b["patch"]["file"]
            self.assertEqual(src.read_text().count(b["patch"]["old"]), 1)

    def test_v0_name_is_the_vote_decoder(self):
        rows = (PKT / "names.tsv").read_text().splitlines()[1:]
        self.assertEqual(len(rows), 1)
        self.assertIn("VoteGlobalAction", rows[0])
        self.assertIn("struct_variant", rows[0])


if __name__ == "__main__":
    unittest.main()
