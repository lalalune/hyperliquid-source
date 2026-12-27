import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-owned-inventory"


class DexRegistryOwnedInventory115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-owned-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'inventory.tsv', 'offline.log', 'records.json', 'verify.py'])
        checked = 0
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                digest, rel = line.split(None, 1)
                self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
                checked += 1
        self.assertGreaterEqual(checked, 5)

    def test_records_reconcile_with_progress_and_closure(self) -> None:
        rec = json.loads((PKT / "records.json").read_text())
        wr = rec["window_reconciliation"]
        self.assertEqual(wr["windows_exact_fde_extent"], wr["registered_dex_registry_windows"])
        self.assertEqual(wr["windows_also_registered_by_other_component"], [])
        self.assertEqual(wr["first_party_windows"] + wr["dependency_helper_windows"],
                         wr["registered_dex_registry_windows"])
        self.assertEqual(rec["location_fdes"]["total"], 373)
        self.assertEqual(rec["location_fdes"]["total_bytes"], 1177785)
        classes = rec["location_fdes"]["by_class"]
        self.assertEqual(sum(classes.values()), 373)
        self.assertGreater(classes["unattributed"], 0, "open residual must stay visible")

    def test_verify_self_test_and_controls(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PKT / "verify.py"), "--self-test"], cwd=ROOT,
                              capture_output=True, text=True, check=True)
        self.assertIn("PASS: registered_windows=", proc.stdout)
        self.assertIn("controls=9/9 rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
