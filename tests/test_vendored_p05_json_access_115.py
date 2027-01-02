"""Recheck the node #115 JSON access packet of vendored-crates part 5."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-001-node115-vendored-p05-json-access"


class VendoredP05JsonAccess(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified", run.stdout)

    def test_windows_stay_in_scope_and_match_the_shard(self):
        census = json.loads((PKT / "census.json").read_text(encoding='utf-8'))
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text(encoding='utf-8').splitlines()[1:])
        shard = json.loads((ROOT / "research/byte-windows/vendored-p05-json-access.json").read_text(encoding='utf-8'))["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
            self.assertIsNotNone(w["dependency"])

    def test_harness_uses_only_vendored_crates(self):
        self.assertNotIn("registry+", (PKT / "harness/Cargo.lock").read_text(encoding='utf-8'))


if __name__ == "__main__":
    unittest.main()
