import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-006-node115-orderbook-fde-wave2"


class TestOrderbookFdeWave2Node115(unittest.TestCase):
    def test_manifest_and_zero_registry_lockfile(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-orderbook-fde-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            expected, rel = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA mismatch for {rel}")
        lock_txt = (PACKET / "harness" / "Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_txt, "RR-03 violation: crates.io registry entry in Cargo.lock")

    def test_verify_self_test(self):
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: windows=21/21, bytes=13703", proc.stdout)
        self.assertIn("controls=6/6 rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
