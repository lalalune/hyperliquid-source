"""Offline verification tests for RE-012-i3929-hl-node-integrated-executable (RR-06, node #115)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-i3929-hl-node-integrated-executable"


class TestI3929HlNodeIntegratedExecutable115(unittest.TestCase):
    def test_verify_and_negative_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)
        self.assertIn("PASS: RR-06 integrated executable verified", res.stdout)
        self.assertIn("SELF-TEST PASS: 6/6 negative corruption controls rejected", res.stdout)

    def test_manifest_hashes(self) -> None:
        res = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=str(PKT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)


if __name__ == "__main__":
    unittest.main()
