import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK_ITEM = ROOT / "research/work-items/RE-007-i3916-risk-margin-table-serde-wave2"


class RiskMarginTableSerdeWave2Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        manifest = WORK_ITEM / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-margin-table-serde-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'register.py', 'verify.py'])
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            expected, name = line.split(None, 1)
            p = WORK_ITEM / name.lstrip("*")
            self.assertTrue(p.is_file(), f"missing manifest entry: {name}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"sha256 mismatch for {name}")

    def test_verify_offline_and_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, str(WORK_ITEM / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("VERIFY_OK: 12 FDEs, 7174 B", res.stdout)
        self.assertIn("NEGATIVE_CONTROLS_OK: 36/36 rejected", res.stdout)


if __name__ == "__main__":
    unittest.main()
