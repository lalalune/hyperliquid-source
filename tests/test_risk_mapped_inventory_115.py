import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-risk-mapped-inventory"


class RiskMappedInventory115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertEqual({line.split(None, 1)[1].strip() for line in mf.read_text().splitlines() if line.strip()}, {'README.md', 'excluded_caller_inliners.tsv', 'inventory.tsv', 'offline.log', 'records.json', 'verify.py'})

    def test_verify_self_test_and_union_coverage(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: unified=", proc.stdout)
        self.assertIn("controls=6/6 rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        sc = rec["source_counts"]
        self.assertEqual(sc["closure_observed_source_files"], 14)
        self.assertEqual(sc["closure_verified_locations"], 82)
        self.assertEqual(sc["closure_total_fdes"], 124)
        self.assertGreaterEqual(sc["registered_risk_windows"], 650)
        self.assertGreaterEqual(sc["unified_distinct_fdes"], 800)
        self.assertGreaterEqual(sc["unified_non_panicking_fdes"], 700)
        self.assertGreaterEqual(sc["excluded_caller_inliners_total"], 40)
        self.assertTrue(all(rec["core_required_checks"].values()))
        lcr = rec["location_census_reconciliation"]
        self.assertEqual(lcr["total_closure_location_fdes"], 117)
        self.assertEqual(
            lcr["owned_in_unified_risk"]
            + lcr["registered_sibling_inliners_total"]
            + lcr["unassigned_caller_inliners_excluded"],
            117,
        )
        res = rec["dec11_open_items_resolution"]
        self.assertEqual(res["impl_outcome_0x3bf2be0"]["status"], "mapped_in_unified_risk")
        self.assertEqual(res["spot_dusting_ref_0x46ef710"]["owning_component"], "action-wire")
        self.assertTrue(res["no_work_index_dependency"])


if __name__ == "__main__":
    unittest.main()
