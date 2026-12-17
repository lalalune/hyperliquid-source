import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-vtable-residual-attribution"


class VtableResidualAttribution115Test(unittest.TestCase):
    def test_verify_and_negative_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--repo", str(ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_residual_reduced_and_conservation_holds(self):
        rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        gp = rec["global_partition"]
        self.assertEqual(
            gp["assigned_first_party_disjoint_fdes"]
            + gp["dependency_and_sysroot_closed_fdes"]
            + gp["remaining_residual_fdes"],
            gp["total_fdes"],
        )
        self.assertGreater(rec["residual_resolved_fdes"], 20000)
        self.assertLess(gp["remaining_residual_fdes"], 12000)


if __name__ == "__main__":
    unittest.main()
