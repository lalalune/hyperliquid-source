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
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in lines}, {'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/allocator-api2/Cargo.toml', 'harness/allocator-api2/src/lib.rs', 'harness/crate_a/Cargo.toml', 'harness/crate_a/src/lib.rs', 'harness/crate_a/src/main.rs', 'harness/crate_a/src/vn.rs', 'harness/crate_b/Cargo.toml', 'harness/crate_b/src/lib.rs', 'harness/crate_b/src/main.rs', 'harness/crate_b/src/vn.rs', 'verify.py'})
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"checksum mismatch for {rel}")
        lock = (PKT / "harness/Cargo.lock").read_text()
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
