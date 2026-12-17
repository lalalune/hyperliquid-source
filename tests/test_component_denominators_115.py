import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-component-denominators"


class ComponentDenominators115Test(unittest.TestCase):
    def test_verify_denominators_and_negative_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--repo", str(ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_all_23_components_have_positive_disjoint_denominators(self):
        rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        self.assertEqual(rec["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(rec["components"]), len(comps))
        self.assertEqual([r["component"] for r in rec["components"]], [c["id"] for c in comps])
        for row in rec["components"]:
            self.assertGreater(row["first_party_disjoint_fdes"], 0)
            self.assertGreaterEqual(row["first_party_inclusive_fdes"], row["first_party_disjoint_fdes"])
            self.assertGreaterEqual(row["first_party_disjoint_fdes"], row["byte_window_first_party_fdes"])


if __name__ == "__main__":
    unittest.main()
