"""Recheck the two JSON readers of the patched vendored-p05 harness of part vendored-crates-p16."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-vendored-p16-p05-patched-readers"
SHARD = ROOT / "research/byte-windows/vendored-crates-p16-p05-patched-readers.json"


class VendoredP16P05PatchedReaders(unittest.TestCase):
    def test_saved_body_verifies(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 2613 bytes 2392 raw-equal", run.stdout)

    def test_window_in_scope_and_owner(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
        self.assertEqual({w["start"]: (w["component"], w.get("dependency")) for w in shard}, {0x3fcae20: ("foundation", "vendored-crates")})
        self.assertIn("OracleSnapshot", shard[0]["label"])

    def test_patch_applies_once_to_the_harness(self):
        plan = json.loads((PKT / "plan.json").read_text())
        for b in plan["builds"]:
            for p in b["patch"]:
                src = (ROOT / b["manifest"]).parent / p["file"]
                self.assertEqual(src.read_text().count(p["old"]), 1)

    def test_v0_names(self):
        rows = (PKT / "names.tsv").read_text().splitlines()[1:]
        self.assertEqual(len(rows), 1)
        self.assertIn("SeqVisitor<(p05_json::Time, p05_json::oracle_hip3::OracleSnapshot)>", rows[0])


if __name__ == "__main__":
    unittest.main()
