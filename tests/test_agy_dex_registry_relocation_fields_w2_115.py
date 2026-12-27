"""Tests for RE-001-node115-agy-dex-registry-relocation-fields-w2 (0x2beecd0 audited operand placement)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-dex-registry-relocation-fields-w2"


class TestAgyDexRegistryRelocationFieldsW2(unittest.TestCase):
    def test_verify_self_test(self):
        out = subprocess.check_output(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            text=True,
        )
        self.assertIn("SELF-TEST PASS: 1 window (1990/1990 B raw-equal, 26 relocations audited, 7/7 controls rejected)", out)

    def test_manifest_sha256(self):
        subprocess.check_call(["sha256sum", "-c", "MANIFEST.sha256"], cwd=str(PKT), stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
