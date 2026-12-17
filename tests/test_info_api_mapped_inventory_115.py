import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-015-node115-info-api-mapped-inventory"


class InfoApiMappedInventory115Test(unittest.TestCase):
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
        self.assertGreaterEqual(checked, 5)

    def test_verify_self_test_and_union_coverage(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: owned=", proc.stdout)
        self.assertIn("controls=7/7 rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        self.assertIsNone(rec["total_function_windows_for_identity"])
        sc = rec["source_counts"]
        self.assertEqual(sc["closure_location_fdes"], 131)
        self.assertEqual(sc["registered_extent_mismatches"], 0)
        self.assertGreaterEqual(sc["registered_info_api_windows"], 417)
        self.assertGreaterEqual(sc["unified_owned_fdes"], 560)
        self.assertGreaterEqual(sc["owned_nonpanic_fdes"], 400)
        ba = rec["binary_anchors"]
        self.assertEqual(ba["locations_verified"], 43)
        self.assertEqual(ba["info_request_variants_verified"], 55)
        self.assertEqual(len(ba["jump_tables"]), 5)
        self.assertTrue(all(v["in_owned_set"] for v in rec["key_entrypoints_verified"].values()))

    def test_progress_counters_and_gate_evidence_match_registry(self) -> None:
        progress = json.loads((ROOT / "research/progress.json").read_text())
        components = progress["components"] if "components" in progress else progress
        row = components["info-api"]
        coverage = json.loads(
            (ROOT / "research/catalogue/byte-coverage.json").read_text()
        )["components"]["info-api"]
        self.assertEqual(row["raw_equal_bodies"], coverage["raw_equal_windows"])
        self.assertEqual(
            row["normalized_only_bodies"],
            coverage["windows"] - coverage["raw_equal_windows"],
        )
        self.assertEqual(
            row["raw_equal_bodies"] + row["normalized_only_bodies"],
            coverage["windows"],
        )
        for packet in (
            "RE-015-node115-info-api-mapped-inventory",
            "RE-015-node115-info-api-behavior-emulation",
        ):
            evidence = f"research/work-items/{packet}/README.md"
            self.assertIn(evidence, row["evidence"])
            self.assertTrue((ROOT / evidence).is_file())


if __name__ == "__main__":
    unittest.main()
