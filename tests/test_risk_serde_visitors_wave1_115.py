"""Regression tests for RE-007-i3916-risk-serde-visitors-wave1 (node #115)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research" / "work-items" / "RE-007-i3916-risk-serde-visitors-wave1"


class RiskSerdeVisitorsWave1Test(unittest.TestCase):
    def test_verify_offline_and_controls(self):
        r = subprocess.run(
            [sys.executable, str(PKT / "verify.py")],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("6 FDEs, 4699/4699 B relocation-qualified", r.stdout)
        self.assertIn("18/18 negative controls rejected", r.stdout)

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-serde-visitors-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'register.py', 'verify.py'])
        subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=PKT, capture_output=True, text=True, check=True,
        )


if __name__ == "__main__":
    unittest.main()
