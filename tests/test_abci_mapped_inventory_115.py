import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-node115-abci-mapped-inventory"


class AbciMappedInventory115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'inventory.tsv', 'offline.log', 'records.json', 'verify.py'])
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
        self.assertEqual(sc["observed_source_files"], 4)
        self.assertEqual(sc["location_records"], 57)
        self.assertEqual(sc["closure_fdes"], 41)
        self.assertGreaterEqual(sc["registered_abci_windows"], 1970)
        self.assertGreaterEqual(sc["nonpanic_src_cited_fdes"], 100)
        self.assertGreaterEqual(sc["unified_distinct_fdes"], 2400)
        self.assertTrue(all(rec["named_nonpanic_checks"].values()))


if __name__ == "__main__":
    unittest.main()
