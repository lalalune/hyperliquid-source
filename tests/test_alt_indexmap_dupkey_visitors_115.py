import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors"


class TestAltIndexMapDupkeyVisitors115(unittest.TestCase):
    def test_manifest_and_offline_lock(self):
        manifest = PKT / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text(encoding='utf-8').splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"checksum mismatch for {rel}")
        lock = (PKT / "harness/Cargo.lock").read_text(encoding='utf-8')
        self.assertNotIn("registry+", lock)

    def test_verify_and_negative_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("controls=6", proc.stdout)


if __name__ == "__main__":
    unittest.main()
