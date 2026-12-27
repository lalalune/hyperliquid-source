import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-foundation-mapped-inventory"


class FoundationMappedInventory115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-mapped-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'excluded_caller_inliners.tsv', 'inventory.tsv', 'records.json', 'verify.py', 'vtables.tsv'])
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
        self.assertGreaterEqual(checked, 6)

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
        self.assertIsNone(rec["identity_denominator"]["total_function_windows"])
        sc = rec["source_counts"]
        self.assertEqual(sc["base_source_files_in_rodata"], 33)
        self.assertEqual(sc["base_panic_location_structs"], 247)
        self.assertEqual(sc["legacy_base_location_referencing_fdes"], 839)
        self.assertEqual(sc["base_location_owned_fdes"] + sc["excluded_caller_inliner_fdes"], 839)
        self.assertGreaterEqual(sc["excluded_caller_inliner_fdes"], 100)
        self.assertGreaterEqual(sc["registered_fp_foundation_windows"], 4300)
        self.assertGreaterEqual(sc["registered_fp_location_free"], 3500)
        self.assertGreaterEqual(sc["unified_distinct_fdes"], 6500)
        self.assertGreaterEqual(sc["vtable_drr_slots"], 500)
        self.assertEqual(sc["subsystem_entrypoints"], 20)
        self.assertEqual(sc["implementation_paths_count"], 52)


if __name__ == "__main__":
    unittest.main()
