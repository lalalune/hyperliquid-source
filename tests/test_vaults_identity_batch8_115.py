"""Offline tests for RE-007-node115-vaults-identity-batch-8 (9 FDEs, +7,155 B)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "research/work-items/RE-007-node115-vaults-identity-batch-8"


class TestVaultsIdentityBatch8(unittest.TestCase):
    def test_verify_and_controls(self):
        out = subprocess.check_output(
            [sys.executable, "-B", str(PKG / "verify.py"), "--verify"],
            cwd=ROOT,
            text=True,
        )
        self.assertIn("PASS RE-007-node115-vaults-identity-batch-8: 9 FDEs, 7155 B", out)

    def test_zero_registry_deps_and_registration(self):
        lock_txt = (PKG / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_txt)
        rec = json.loads((PKG / "records.json").read_text())
        fp = json.loads((ROOT / "research/byte-windows/fp-vaults.json").read_text())
        fp_by_id = {w["id"]: w for w in fp["windows"]}
        for w in rec["windows"]:
            self.assertIn(w["id"], fp_by_id)
            self.assertEqual(fp_by_id[w["id"]]["start"], w["start"])
            self.assertEqual(fp_by_id[w["id"]]["end"], w["end"])


if __name__ == "__main__":
    unittest.main()
