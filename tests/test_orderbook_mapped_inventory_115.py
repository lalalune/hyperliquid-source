import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-mapped-inventory"


class OrderbookMappedInventory115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-orderbook-mapped-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'external_books_rs_callers.tsv', 'inventory.tsv', 'offline.log', 'records.json', 'verify.py'])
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
        self.assertIn("PASS: unified_owned=", proc.stdout)
        self.assertIn("locations=35/35", proc.stdout)
        self.assertIn("controls=6/6 rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        self.assertIsNone(rec["total_function_windows_for_identity"])
        sc = rec["source_counts"]
        self.assertEqual(sc["closure_core_book_slab_fdes"], 36)
        self.assertEqual(sc["closure_extra_business_fdes"], 4)
        self.assertGreaterEqual(sc["registered_orderbook_windows"], 507)
        self.assertGreaterEqual(sc["unified_owned_distinct_fdes"], 700)
        self.assertGreaterEqual(sc["excluded_external_books_rs_callers"], 80)
        self.assertEqual(rec["location_census"]["total_locations"], 35)
        self.assertFalse(rec["order_wire_reconciliation"]["l1_src_order_wire_rs_in_rodata"])
        self.assertTrue(all(rec["key_nonpanic_orderbook_checks"].values()))


if __name__ == "__main__":
    unittest.main()
